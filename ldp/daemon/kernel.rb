#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
#
# This file is part of LDP4R.
#
# LDP4R is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# LDP4R is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with LDP4R.  If not, see <http://www.gnu.org/licenses/>.
#++

module LDP
  module Daemon
    # ldp4rd's routes in the kernel: the label routes and IPv4 overlays
    # LDP::Lsr wants, written through a netlink port. The rules are
    # routescope docs/design/ldp.md, "The kernel":
    #
    # - **Overlays are never replaced.** Every write is one the kernel
    #   refuses when the route is not ours: a delete qualified by
    #   protocol 193, or an exclusive add. A change at the same key
    #   (table, prefix, metric) is a delete then an add, and the IGP's
    #   route carries the prefix between them; the event gives that gap.
    #   A change of key is an add at the new key, then a delete of the
    #   old. A delete answering "No such process" does not stop the add.
    # - **A refused add is not retried in a loop.** It is kept, shown as
    #   key_taken (naming the protocol at the key) or kernel (with the
    #   kernel's answer), and tried again when the overlay Lsr wants
    #   changes, or on retry (clear.neighbor).
    # - **Label routes stay in the block.** Linux selects a label route
    #   by its incoming label in the namespace and never compares its
    #   protocol, on a replace or a delete (net/mpls/af_mpls.c,
    #   mpls_route_add and mpls_route_del). So the block, exclusive to
    #   ldp4rd, is the only guard: a write outside it raises, whatever
    #   asked for it. Inside it, and only there, a change is one
    #   replace: mpls_route_update swaps the new route into the label's
    #   slot with one rcu_assign_pointer, where a delete then an add
    #   would leave the slot empty between them. Overlays never get
    #   this exception.
    # - **After a crash**, start deletes what protocol 193 left: label
    #   routes in the block, and overlays. A label route in the block of
    #   another protocol is a misconfiguration, refused naming it.
    #
    # The port answers nil when the kernel took the write, else the
    # errno's name, such as :EEXIST or :ESRCH:
    #
    #   add_route(prefix:, metric:, next_hops:)   protocol 193, CREATE|EXCL, main table
    #   delete_route(prefix:, metric:)            qualified by protocol 193
    #   route_protocol(prefix:, metric:)          the protocol at a key, or nil
    #   set_label(label, next_hops)
    #   delete_label(label)
    #   routes        [{ prefix:, metric:, protocol: }], the main table
    #   label_routes  [{ label:, protocol: }]
    class Kernel
      class Error < StandardError; end

      PROTO = 193

      # A write, for the event stream: kind :forwarding.
      Note = Struct.new(:level, :message, :data)

      attr_reader :block

      # netlink  the port
      # block    the label block, a Range
      # clock    a callable answering monotonic seconds, to measure the
      #          gap of a same-key change
      # gap_hook a test hook, nil but in tests: called with the prefix in
      #          a same-key change, after the delete and before the add,
      #          so a test can hold the gap open (GapHold, docs/daemon.md)
      def initialize(netlink:, block:, clock: -> { 0.0 }, gap_hook: nil)
        @netlink = netlink
        @block = block
        @clock = clock
        @gap_hook = gap_hook
        @overlays = {}  # prefix => { metric:, next_hops: } as in the kernel
        @labels = {}    # label => next_hops as in the kernel
        @refused = {}   # prefix or label => { want:, reason:, ... }
        @stale = {}     # [prefix, metric] => { answer:, next_hops: }: an old key of ours not deleted
        @stale_due = false
      end

      # Clears protocol 193's leftovers, after taking the namespace's
      # lock. Answers the notes.
      def start
        foreign = @netlink.label_routes.select { @block.cover?(_1[:label]) && _1[:protocol] != PROTO }
        unless foreign.empty?
          raise Error, "label route #{foreign.map { "#{_1[:label]} (protocol #{_1[:protocol]})" }.join(', ')} " \
                       "in the block #{@block.first}-#{@block.last} is another writer's: the blocks overlap"
        end

        notes = []
        @netlink.label_routes.each do |r|
          next unless @block.cover?(r[:label]) && r[:protocol] == PROTO

          @netlink.delete_label(r[:label])
          notes << Note.new(:info, "leftover label route #{r[:label]} deleted", { label: r[:label] })
        end
        @netlink.routes.each do |r|
          next unless r[:protocol] == PROTO

          @netlink.delete_route(prefix: r[:prefix], metric: r[:metric])
          notes << Note.new(:info, "leftover overlay #{r[:prefix]} metric #{r[:metric]} deleted", { prefix: r[:prefix], metric: r[:metric] })
        end
        notes
      end

      # Writes what changed between what the kernel has and what Lsr
      # wants (Lsr#label_routes and Lsr#overlays). Answers the notes.
      def apply(label_routes, overlays)
        notes = []
        want = label_routes.to_h { |label, r| [label, r[:next_hops]] }
        (want.keys | @labels.keys | refused_labels).sort.each { notes.concat(label(_1, want[_1])) }
        wanted = overlays.select { _2[:installed] }.transform_values { { metric: _1[:metric], next_hops: _1[:next_hops] } }
        (wanted.keys | @overlays.keys | refused_overlays).sort.each { notes.concat(overlay(_1, wanted[_1])) }
        notes.concat(delete_stale) if @stale_due
        notes
      end

      # Forgets what the kernel refused, so the next apply tries again,
      # old keys not deleted too.
      def retry
        @refused.clear
        @stale_due = true
      end

      # Old keys of ours the kernel would not delete, with its answer.
      def stale = @stale.transform_values { _1[:answer] }

      # Lsr's overlays as the kernel has them: a row Lsr installs but the
      # kernel refused says why.
      def overlays(rows)
        rows.to_h do |prefix, row|
          r = @refused[prefix]
          next [prefix, row] unless row[:installed] && r

          [prefix, { installed: false, reason: r[:reason] }.merge(r.slice(:protocol, :answer))]
        end
      end

      def installed_overlays = @overlays.transform_values(&:dup)
      def installed_labels = @labels.dup
      def refused = @refused.transform_values { _1.except(:want) }

      private

      def refused_labels = @refused.keys.grep(Integer)
      def refused_overlays = @refused.keys.grep(String)

      def label(label, hops)
        raise Error, "label #{label} is outside the block #{@block.first}-#{@block.last}" unless @block.cover?(label)

        if @labels[label] == hops
          # What the kernel has already: the FEC gone with nothing
          # installed, or the old next hops back after a refusal.
          @refused.delete(label)
          return []
        end
        # Refused already, a write or a delete: not again in a loop.
        return [] if @refused.key?(label) && @refused[label][:want] == hops

        @refused.delete(label)
        if hops.nil?
          answer = @netlink.delete_label(label)
          # The kernel answers 0 for an empty slot (measured); ENOENT is
          # as good. Anything else leaves the route in the slot, so the
          # writer keeps it, to delete on retry.
          if answer && answer != :ENOENT
            @refused[label] = { want: nil, reason: :kernel, answer: answer }
            return [Note.new(:warn, "label route #{label} not deleted: #{answer}", { label: label, answer: answer })]
          end
          @labels.delete(label)
          return [Note.new(:info, "label route #{label} deleted#{" (#{answer})" if answer}", { label: label })]
        end

        answer = @netlink.set_label(label, hops)
        if answer
          # A refused write leaves the slot as it was: Linux builds the
          # new route before it swaps it in (af_mpls.c, measured in
          # test/interop/kernel_test.rb). So an old route stays in
          # @labels, and goes when its FEC does.
          @refused[label] = { want: hops, reason: :kernel, answer: answer }
          return [Note.new(:warn, "label route #{label} refused: #{answer}", { label: label, answer: answer })]
        end
        old = @labels[label]
        @labels[label] = hops
        [Note.new(:info, "label route #{label} #{old ? 'changed' : 'added'}", { label: label, old: old, next_hops: hops }.compact)]
      end

      def overlay(prefix, want)
        have = @overlays[prefix]
        if have == want
          # What the kernel has already.
          @refused.delete(prefix)
          return []
        end
        # Refused already, a write or a delete: not again in a loop.
        return [] if @refused.key?(prefix) && @refused[prefix][:want] == want

        @refused.delete(prefix)
        # A key we kept, ours, is the one wanted: resolved first, or the
        # add would meet our own route as another protocol's.
        return take_back(prefix, want, have) if want && @stale.key?([prefix, want[:metric]])

        if want.nil?
          answer = delete(prefix, have[:metric])
          # ESRCH: no route of ours at the key, so nothing to keep.
          # Anything else leaves ours there: kept, to delete on retry.
          if answer && answer != :ESRCH
            @refused[prefix] = { want: nil, reason: :kernel, answer: answer }
            return [Note.new(:warn, "overlay #{prefix} not removed: #{answer}", { prefix: prefix, answer: answer })]
          end
          @overlays.delete(prefix)
          return [Note.new(:info, "overlay #{prefix} removed", { prefix: prefix, old: have })]
        end
        return add(prefix, want, :added) if have.nil?

        if have[:metric] == want[:metric]
          # The same key: the IGP's route carries the prefix between the
          # delete and the add.
          started = @clock.call
          answer = delete(prefix, have[:metric])
          if answer && answer != :ESRCH
            # Ours is still there, with the old next hops: kept, and the
            # change waits for retry.
            @refused[prefix] = { want: want, reason: :kernel, answer: answer }
            return [Note.new(:warn, "overlay #{prefix} not changed: #{answer}", { prefix: prefix, answer: answer })]
          end
          @overlays.delete(prefix)
          @gap_hook&.call(prefix)
          notes = add(prefix, want, :changed, old: have)
          notes.first.data[:gap] = @clock.call - started
          notes
        else
          # A new key: added before the old one goes, so no gap. The old
          # goes even when the new is refused.
          @overlays.delete(prefix)
          notes = add(prefix, want, :changed, old: have)
          notes + forget_old(prefix, have, delete(prefix, have[:metric]))
        end
      end

      # The IGP wants a key whose route of ours was kept after a refused
      # delete. What was kept is only a record: the kernel may have lost
      # the route since (an interface down takes its routes), or another
      # protocol may hold the key. So it is never taken back from the
      # record. It is written again, a delete qualified by protocol 193
      # then an exclusive add, as a same-key change: the kernel's answers
      # say what is there. What we had at another key still carries the
      # prefix meanwhile, and goes after.
      def take_back(prefix, want, have)
        key = [prefix, want[:metric]]
        kept = @stale.delete(key)
        answer = delete(prefix, want[:metric])
        # ESRCH: none of ours at the key any more, so the add decides.
        if answer && answer != :ESRCH
          @stale[key] = kept
          @refused[prefix] = { want: want, reason: :kernel, answer: answer }
          return [Note.new(:warn, "overlay #{prefix} not changed: #{answer}", { prefix: prefix, answer: answer })]
        end
        @overlays.delete(prefix)
        notes = add(prefix, want, :changed, old: have)
        return notes unless have && have[:metric] != want[:metric]

        notes + forget_old(prefix, have, delete(prefix, have[:metric]))
      end

      # An old key's delete: gone, or ESRCH, none of ours there. Anything
      # else leaves ours in the kernel, kept to delete on retry.
      def forget_old(prefix, old, answer)
        metric = old[:metric]
        if answer && answer != :ESRCH
          @stale[[prefix, metric]] = { answer: answer, next_hops: old[:next_hops] }
          return [Note.new(:warn, "overlay #{prefix} metric #{metric} not removed: #{answer}",
                           { prefix: prefix, metric: metric, answer: answer })]
        end
        @stale.delete([prefix, metric])
        []
      end

      def delete_stale
        @stale_due = false
        @stale.to_a.flat_map do |(prefix, metric), kept|
          # Never the key the overlay is at now.
          if @overlays[prefix]&.dig(:metric) == metric
            @stale.delete([prefix, metric])
            next []
          end

          forget_old(prefix, { metric: metric, next_hops: kept[:next_hops] }, delete(prefix, metric))
        end
      end

      # A delete qualified by protocol 193. "No such process" means no
      # route of ours is at the key: gone already, or another protocol's.
      def delete(prefix, metric)
        @netlink.delete_route(prefix: prefix, metric: metric)
      end

      def add(prefix, want, how, old: nil)
        answer = @netlink.add_route(prefix: prefix, metric: want[:metric], next_hops: want[:next_hops])
        data = { prefix: prefix, metric: want[:metric], next_hops: want[:next_hops], old: old }.compact
        if answer.nil?
          @overlays[prefix] = want
          return [Note.new(:info, "overlay #{prefix} #{how}", data)]
        end

        if answer == :EEXIST
          protocol = @netlink.route_protocol(prefix: prefix, metric: want[:metric])
          @refused[prefix] = { want: want, reason: :key_taken, protocol: protocol }
          return [Note.new(:warn, "overlay #{prefix} not installed: metric #{want[:metric]} is protocol #{protocol}'s",
                           data.merge(reason: :key_taken, protocol: protocol))]
        end

        @refused[prefix] = { want: want, reason: :kernel, answer: answer }
        [Note.new(:warn, "overlay #{prefix} not installed: #{answer}", data.merge(reason: :kernel, answer: answer))]
      end

      # A test hook, not configuration: with LDP4R_TEST_GAP_HOLD=DIR in
      # ldp4rd's environment, a same-key overlay change writes DIR/held
      # with the prefix after its delete, then blocks opening the FIFO
      # DIR/release until the test writes to it, before its add. So a test
      # sees the gap open as long as it needs, every time, with no sleep
      # (routescope docs/design/ldp.md, Tests, "the gap forced"). The FIFO
      # arms it: the test makes it to hold the next change, and removes it
      # to let changes through; with no FIFO the hook does nothing.
      class GapHold
        ENV_NAME = 'LDP4R_TEST_GAP_HOLD'

        # The hook for +env+, or nil when the variable is not set.
        def self.from_env(env = ENV)
          dir = env[ENV_NAME].to_s
          dir.empty? ? nil : new(dir)
        end

        def initialize(dir)
          @dir = dir
        end

        def call(prefix)
          return unless File.pipe?(File.join(@dir, 'release'))

          File.write(File.join(@dir, 'held.tmp'), "#{prefix}\n")
          File.rename(File.join(@dir, 'held.tmp'), File.join(@dir, 'held'))
          # Opening a FIFO for reading blocks until a writer opens it.
          File.open(File.join(@dir, 'release'), 'r', &:read)
          File.delete(File.join(@dir, 'held'))
        end
      end
    end
  end
end
