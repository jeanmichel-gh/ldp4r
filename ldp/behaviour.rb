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

module LDP
  # The faults a single PDU cannot show: a peer that misbehaves over
  # time (routescope docs/design/ldp.md, "LDP::Fault and
  # LDP::Behaviour"). A Behaviour is that peer. It runs a correct Lsr
  # inside and changes what the Lsr sends, or adds to it, as its script
  # says. It answers the calls an Lsr does, so whatever runs Lsrs (the
  # tests' TestNet, later ldp4r-sim) runs it the same.
  #
  #   peer = Behaviour.new(:silent_session, lsr_id: '10.0.0.2', interfaces: { 'e0' => '10.1.0.2' })
  #   peer.start(now)
  #   peer.receive(address, octets, now)
  #   peer.tick(peer.next_due)
  #
  # A script's timing counts from the moment the peer's first session
  # becomes Operational, as after, in seconds.
  class Behaviour
    # name: [what the peer does, what RFC 5036 expects of us, the
    # section]
    SCRIPTS = {
      silent_hellos: ['stops its Hellos, keeps the session',
                      'the adjacency goes after the hold time, then the session, with a Notification', '5036 2.5.5'],
      silent_session: ['stops sending on the TCP connection',
                       'the KeepAlive timer expires and the session is closed', '5036 2.5.6'],
      nak_init: ['rejects each Initialization',
                 'our retries wait 15 s, then longer, to at least 2 minutes', '5036 2.5.3'],
      label_churn: ['withdraws and maps its labels again every few seconds',
                    'our label route follows; the counts show each change', '5036 A.1.2, A.1.5'],
      wrong_label: ['maps a label for a FEC whose next hop it is not',
                    'kept under liberal retention, not used', '5036 2.6.2.2'],
      address_withdraw: ['withdraws the address that makes it a route\'s next hop',
                         'the labelled route goes back to the IGP\'s', '5036 3.5.5.1, 3.5.6'],
      no_end_of_lib: ['announces Unrecognized Notification, never sends End-of-LIB',
                      'recorded; what IGP sync waits on is the fault matrix\'s question', '5919 4.1']
    }.freeze

    attr_reader :name, :lsr

    # after    seconds from Operational to the script's first act
    # period   label_churn: seconds between a Withdraw and its Mapping
    # fec      wrong_label: the prefix it maps, a label from its block
    # address  address_withdraw: the address it withdraws; its first
    #          interface's when not given
    # lsr      an Lsr already running, for ldp4r-sim's /api/behave; see
    #          adopt
    # Everything else is the Lsr's.
    def initialize(name, after: 1.0, period: 2.0, fec: '10.0.0.77/32', address: nil, lsr: nil, **lsr_options)
      raise ArgumentError, "unknown behaviour #{name.inspect}, one of #{SCRIPTS.keys.join(', ')}" unless SCRIPTS.key?(name)

      @name = name
      @after = after
      @period = period
      @fec = fec
      @lsr = lsr || Lsr.new(**lsr_options)
      @address = address || @lsr.interfaces.values.first
      @up_at = nil
      @events = []
      @silent = false
      # nak_init: a framer per connection, beside the Lsr's own, so an
      # Initialization is seen whole however TCP cuts it.
      @framers = {}
    end

    def description = SCRIPTS[@name][0]
    def expect = SCRIPTS[@name][1]
    def rfc = "RFC #{SCRIPTS[@name][2]}"

    def transport_address = @lsr.transport_address
    def interfaces = @lsr.interfaces
    def sessions = @lsr.sessions
    def bindings = @lsr.bindings

    def start(now) = outgoing(@lsr.start(now), now)
    def update_routes(routes, now) = outgoing(@lsr.update_routes(routes, now), now)
    def receive_hello(*args, **opts) = outgoing(@lsr.receive_hello(*args, **opts), args.last)
    def connected(address, now) = outgoing(@lsr.connected(address, now), now)
    def accepted(address, now) = outgoing(@lsr.accepted(address, now), now)
    def closed(address, now)
      @framers.delete(address)
      outgoing(@lsr.closed(address, now), now)
    end

    # nak_init: an Initialization is answered with Session Rejected and
    # the connection closes (2.5.3); the Lsr inside never sees it. TCP
    # may cut it anywhere, so a framer per connection, beside the Lsr's
    # own, sees it whole: a partial one waits in both, and what follows
    # it in the same read goes with the connection.
    def receive(address, octets, now)
      if @name == :nak_init
        framer = @framers[address] ||= Framer.new
        init = (framer << octets).find { _1.is_a?(PDU) && _1.messages.any?(Message::Initialization) }
        if init
          @framers.delete(address)
          return refuse(init, address, now)
        end
      end
      outgoing(@lsr.receive(address, octets, now), now)
    end

    def next_due
      [@lsr.next_due, @events.first&.first].compact.min
    end

    # Takes over an Lsr whose session may be Operational already: the
    # script counts its after from now.
    def adopt(now)
      return [] unless @up_at.nil? && @lsr.sessions.values.any?(&:operational?)

      @up_at = now
      script_events
      []
    end

    def tick(now)
      out = []
      while (event = @events.first) && event[0] <= now
        @events.shift
        out.concat(event[1].call(now))
      end
      out.concat(@lsr.next_due && @lsr.next_due <= now ? @lsr.tick(now) : [])
      outgoing(out, now)
    end

    private

    # What the script does to the Lsr's actions, and the events it sets
    # when the first session comes up.
    def outgoing(actions, now)
      if @up_at.nil? && actions.any? { _1.is_a?(Lsr::Event) && _1.kind == :session && _1.data[:to] == :operational }
        @up_at = now
        script_events
      end
      actions.filter_map do |a|
        case a
        when Lsr::SendHello then next nil if @name == :silent_hellos && @silent
        when Lsr::Send
          next nil if @name == :silent_session && @silent
          next drop_end_of_lib(a) if @name == :no_end_of_lib
        end
        a
      end
    end

    def refuse(pdu, address, now)
      nak = PDU.new(ldp_id: @lsr.ldp_id, messages: [{ type: :notification, message_id: 1,
                                                      status: { code: :session_rejected_advertisement_mode } }])
      [Lsr::Send.new(pdu.ldp_id, address, nak), Lsr::Close.new(pdu.ldp_id, address, 'Initialization refused')] +
        outgoing(@lsr.closed(address, now), now)
    end

    def drop_end_of_lib(send)
      keep = send.pdu.messages.reject { _1.is_a?(Message::Notification) && _1.status&.code_name == :end_of_lib }
      return nil if keep.empty?
      return send if keep.size == send.pdu.messages.size

      Lsr::Send.new(send.peer, send.address, PDU.new(ldp_id: send.pdu.ldp_id, messages: keep))
    end

    def say(now, messages)
      @lsr.sessions.values.select(&:operational?).flat_map do |s|
        s.send_messages(messages, now).map { Lsr::Send.new(s.peer_id, s.peer_address, _1.pdu) }
      end
    end

    def at(t, &block)
      @events << [t, block]
      @events.sort_by!(&:first)
    end

    def script_events
      t = @up_at + @after
      case @name
      when :silent_hellos, :silent_session
        at(t) do
          @silent = true
          []
        end
      when :label_churn
        churn(t)
      when :wrong_label
        at(t) { say(_1, [{ type: :label_mapping, fec: [{ prefix: @fec }], label: 31_999 }]) }
      when :address_withdraw
        at(t) { say(_1, [{ type: :address_withdraw, address_list: [@address] }]) }
      end
    end

    # A Withdraw of each label it advertises, then the same Mappings a
    # period later, and again.
    def churn(t)
      at(t) do |now|
        local = @lsr.bindings.filter_map { |prefix, b| [prefix, b[:local_label]] if b[:local_label] }
        out = say(now, local.map { |p, l| { type: :label_withdraw, fec: [{ prefix: p }], label: l } })
        at(now + @period) do |later|
          churn(later + @period)
          say(later, local.map { |p, l| { type: :label_mapping, fec: [{ prefix: p }], label: l } })
        end
        out
      end
    end
  end
end
