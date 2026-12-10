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

require 'ldp/lsr'
require 'ldp/daemon/config'
require 'ldp/daemon/events'
require 'ldp/daemon/kernel'

module LDP
  module Daemon
    # ldp4rd without sockets or threads: the part a test runs on a manual
    # clock, as bfd4r's Core. The program wraps it with the event loop,
    # the API, the sockets and netlink.
    #
    # Each input goes to the Lsr with the clock's time. Core publishes
    # what the Lsr says happened, has the kernel follow the Lsr's
    # forwarding when it changes, and answers what is left for the
    # sockets: Lsr::SendHello, Connect, Send and Close.
    #
    #   core = Core.new(config: c, netlink: n, clock: clock)
    #   core.start
    #   core.receive('10.1.0.2', octets)
    #   core.tick if core.next_due <= clock.now
    class Core
      SOCKET_ACTIONS = [Lsr::SendHello, Lsr::SendTargetedHello, Lsr::Secure, Lsr::Connect, Lsr::Send, Lsr::Close].freeze

      # Lsr's events, as the stream's kinds.
      KIND = {
        adjacency_up: :adjacency, adjacency_down: :adjacency, targeted_ignored: :adjacency,
        session: :session, session_created: :session, session_deleted: :session, no_session: :session, duplicate_connection: :session,
        label_bound: :label, label_unbound: :label, label_received: :label, label_withdrawn: :label,
        label_released: :label, labels_sent: :label, labels_exhausted: :label,
        finding: :finding
      }.freeze
      WARN = %i[adjacency_down targeted_ignored no_session duplicate_connection labels_exhausted finding].freeze

      attr_reader :config, :lsr, :kernel, :events, :clock

      # gap_hook: Kernel's test hook (Kernel::GapHold), nil but in tests.
      def initialize(config:, netlink:, clock:, events: nil, gap_hook: nil)
        @config = config
        @clock = clock
        @lsr = Lsr.new(**config.lsr_options)
        @kernel = Kernel.new(netlink: netlink, block: config.labels, clock: -> { clock.now }, gap_hook: gap_hook)
        @events = events || Events.new(clock: -> { clock.wall })
      end

      def now = @clock.now

      # Clears protocol 193's leftovers, then starts discovery. ldp4rd
      # calls it once it holds the namespace's lock.
      def start
        publish_notes(@kernel.start)
        handle(@lsr.start(now), forwarding: true)
      end

      def receive_hello(interface, source, octets, ttl: nil) = handle(@lsr.receive_hello(interface, source, octets, now, ttl: ttl))
      def connected(address) = handle(@lsr.connected(address, now))
      def accepted(address) = handle(@lsr.accepted(address, now))

      # True, and on the stream, when address holds a connection already:
      # the new one is to be closed, the held one kept.
      def duplicate?(address)
        return false unless @lsr.holds_connection?(address)

        handle(@lsr.duplicate(address))
        true
      end
      def receive(address, octets) = handle(@lsr.receive(address, octets, now))
      def closed(address) = handle(@lsr.closed(address, now))

      # The kernel's routes, as Lsr::Route, from its dump and then each
      # change.
      def update_routes(routes) = handle(@lsr.update_routes(routes, now))

      def next_due = @lsr.next_due

      def tick = handle(@lsr.tick(now))

      # clear.neighbor: closes one session, or all, and tries again what
      # the kernel refused (routescope docs/design/ldp.md).
      def clear_neighbor(peer = nil)
        @kernel.retry
        handle(@lsr.clear(now, peer), forwarding: true)
      end

      # show.neighbors: every session.
      def neighbors
        @lsr.sessions.values.map do |s|
          h = s.to_hash
          h.merge(uptime: h[:operational_since] && (now - h[:operational_since]))
        end
      end

      # show.discovery: every Hello adjacency.
      def discovery
        @lsr.adjacencies.values.map do |a|
          { type: a[:type], interface: a[:interface], peer: a[:peer], source: a[:source],
            transport_address: a[:transport_address], hold_time: a[:hold_time],
            expires_in: a[:expires_at] && [a[:expires_at] - now, 0].max }
        end
      end

      # show.bindings: every FEC, its labels, and why it has no overlay
      # when it has none.
      def bindings
        overlays = @kernel.overlays(@lsr.overlays)
        withdrawn = @lsr.labels.select { _2[:withdrawn].any? }
        @lsr.bindings.to_h do |prefix, b|
          waiting = withdrawn.select { _2[:fec] == prefix }.map { |l, r| { label: l, peers: r[:withdrawn] } }
          [prefix, b.merge(overlay: overlays[prefix], waiting_for_release: waiting.empty? ? nil : waiting).compact]
        end
      end

      # show.labels: the routes as the Lsr wants them and as written.
      def labels
        { label_routes: { wanted: @lsr.label_routes, kernel: @kernel.installed_labels },
          overlays: { wanted: @kernel.overlays(@lsr.overlays), kernel: @kernel.installed_overlays },
          refused: @kernel.refused, free_labels: @lsr.free_labels }
      end

      # show.interfaces
      def interfaces
        @config.interfaces.map do |name, address|
          { name: name, address: address, hello_interval: @config.hello_interval, hello_hold_time: @config.hello_hold_time,
            adjacencies: @lsr.adjacencies.count { _2[:interface] == name } }
        end
      end

      # show.configuration
      # The file, its keys redacted: the API answers anyone in the
      # namespace.
      def configuration = @config.shown

      private

      # Publishes the Lsr's events, has the kernel follow its forwarding,
      # and answers the socket actions.
      def handle(actions, forwarding: false)
        actions.each do |a|
          next unless a.is_a?(Lsr::Event)

          forwarding = true if a.kind == :forwarding
          publish(a)
        end
        publish_notes(@kernel.apply(@lsr.label_routes, @lsr.overlays)) if forwarding
        actions.select { |a| SOCKET_ACTIONS.any? { a.is_a?(_1) } }
      end

      def publish(event)
        kind = KIND[event.kind] or return
        d = event.data
        @events.publish(kind, message(event.kind, d), level: WARN.include?(event.kind) ? :warn : :info,
                                                      peer: d[:peer], data: d.merge(event: event.kind))
      end

      def publish_notes(notes)
        notes.each { @events.publish(:forwarding, _1.message, level: _1.level, data: _1.data) }
      end

      def message(kind, d)
        case kind
        when :adjacency_up then "adjacency #{d[:peer]} up #{where(d)}"
        when :adjacency_down then "adjacency #{d[:peer]} down #{where(d)}: #{d[:reason]}"
        when :duplicate_connection then "duplicate connection from #{d[:address]} closed: #{d[:reason]}"
        when :targeted_ignored then "targeted hello from #{d[:source]} ignored: #{d[:reason]}"
        when :session then "#{d[:peer]} #{d[:from]} -> #{d[:to]}: #{d[:reason]}"
        when :finding then "finding from #{d[:peer] || d[:from]}: #{Array(d[:findings]).join('; ')}"
        else "#{kind.to_s.tr('_', ' ')} #{d.except(:peer).map { "#{_1} #{_2}" }.join(', ')}".strip
        end
      end

      def where(d) = d[:type] == :targeted ? "targeted from #{d[:source]}" : "on #{d[:interface]}"
    end
  end
end
