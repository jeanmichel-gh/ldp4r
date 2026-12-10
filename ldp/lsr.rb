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

require 'ipaddr'
require 'ldp/session'

module LDP
  # The router: its Hello adjacencies (RFC 5036 2.4.1, 2.5.5), one
  # Session per peer, the peers' addresses (3.5.5.1), and the label
  # information base, in Downstream Unsolicited with liberal retention
  # (2.6.2.2) and independent or ordered control (2.6.1).
  #
  # It has no socket, thread or clock of its own. It is told the time
  # with each call and answers with actions: Hellos and PDUs to send,
  # connections to open and close, and events. It takes the IGP's routes
  # as input, and answers the label routes and labelled IP routes it
  # wants in the kernel (label_routes, overlays); writing them is the
  # daemon's.
  #
  #   lsr = Lsr.new(lsr_id: '10.0.0.3', transport_address: '10.88.0.3',
  #                 interfaces: { 'ldp0' => '10.88.0.3' })
  #   lsr.start(now)                                  # => [SendHello]
  #   lsr.receive_hello('ldp0', '10.88.0.2', octets, now)
  #   lsr.connected('10.88.0.2', now)                 # the active side
  #   lsr.accepted('10.88.0.2', now)                  # the passive side
  #   lsr.receive('10.88.0.2', octets, now)
  #   lsr.update_routes([Lsr::Route.new(...)], now)
  #   lsr.tick(lsr.next_due)
  class Lsr
    # A Hello PDU to send out of interface, to 224.0.0.2 port 646, with
    # TTL 1 (RFC 5036 2.4.1, RFC 6720 2.2).
    SendHello = Struct.new(:interface, :pdu) do
      def to_s = "hello on #{interface}"
    end

    # A Targeted Hello to address, port 646 (RFC 5036 2.4.2).
    SendTargetedHello = Struct.new(:address, :pdu) do
      def to_s = "targeted hello to #{address}: #{pdu}"
    end

    # Open a TCP connection to address port 646 for peer.
    Connect = Struct.new(:peer, :address) do
      def to_s = "connect to #{peer} at #{address}"
    end

    # Send a PDU on the connection to address.
    Send = Struct.new(:peer, :address, :pdu) do
      def to_s = "send #{peer}: #{pdu.messages.map(&:name).join(', ')}"
    end

    # Close the connection to address.
    Close = Struct.new(:peer, :address, :reason) do
      def to_s = "close #{peer || address}: #{reason}"
    end

    # How the TCP connection with the peer at address is protected, for
    # the sockets to set before any segment: password, the TCP MD5 key
    # (RFC 5036 2.9.2, RFC 2385), or nil; min_ttl, 255 when GTSM is
    # enforced (RFC 6720 2.3, RFC 5082 3), or nil. Sent when a session
    # is made and whenever either changes, ahead of its Connect.
    Secure = Struct.new(:peer, :address, :password, :min_ttl) do
      def to_s = "secure #{peer} at #{address}: #{password ? 'md5' : 'no md5'}, #{min_ttl ? "min TTL #{min_ttl}" : 'no GTSM'}"

      # Never the key itself, in a log or an event.
      def inspect = "#<Secure #{self}>"
    end

    # Something to log or tell a subscriber.
    Event = Struct.new(:kind, :data) do
      def to_s = "#{kind} #{data}"
    end

    # A route of the IGP, as read from the kernel. next_hops are NextHop;
    # a next hop with no via is a connected route.
    Route = Struct.new(:prefix, :metric, :protocol, :next_hops, :table) do
      def initialize(prefix:, metric: 0, protocol: nil, next_hops: [], table: 254)
        super(prefix, metric, protocol, next_hops, table)
      end

      def connected? = next_hops.none?(&:via)
    end

    NextHop = Struct.new(:via, :dev, :weight) do
      def initialize(via: nil, dev: nil, weight: 1)
        super(via, dev, weight)
      end
    end

    # RFC 5036 3.5.2: a Hold Time of 0 means 15 s for a Link Hello, and
    # 0xffff means infinite.
    LINK_HOLD_DEFAULT = 15
    TARGETED_HOLD_DEFAULT = 45
    INFINITE = 0xffff
    IMPLICIT_NULL = 3
    MAIN = 254
    # The kernel's protocol for ldp (iproute2's rt_protos.d/frr.conf):
    # our own overlays, never a FEC's route.
    PROTO_LDP = 193
    # isis and ospf, as the kernel names them.
    IGP_PROTOCOLS = [187, 188].freeze

    attr_reader :lsr_id, :ldp_id, :transport_address, :interfaces, :control, :sessions, :adjacencies,
                :peer_addresses

    # lsr_id              the router ID; the LDP Identifier is lsr_id:0
    # transport_address   in every Hello (2.5.2)
    # interfaces          name => its IPv4 address
    # addresses           more of our addresses, such as the loopback.
    #                     Announced with the interfaces' (3.5.5.1); each
    #                     is a /32 FEC we are the egress for, as is the
    #                     transport address
    # hello_interval,     seconds; the hold time we propose
    # hello_hold_time
    # keepalive_time      what each session proposes
    # control             :independent or :ordered (2.6.1)
    # labels              the label block
    # fecs                :host, only /32 prefixes, or :all
    # igp_protocols       the routes that may get an overlay
    # policy              the receive policy
    # gtsm                set G in Link Hellos, and enforce GTSM with a
    #                     peer that sets it too (RFC 6720 2.2: on unless
    #                     configured otherwise)
    # passwords           LSR ID => its TCP MD5 key. With any, Hellos
    #                     from an LSR without one are ignored (RFC 5036
    #                     2.9.2)
    # targeted            addresses to send Targeted Hellos to, with R
    #                     set (2.4.2, 3.5.2)
    # accept_targeted     take Targeted Hellos from any address, and
    #                     answer one with R set (3.5.2, 3.5.2.1)
    # targeted_hold_time  the hold time we propose in Targeted Hellos
    def initialize(lsr_id:, transport_address: lsr_id, interfaces: {}, addresses: [], hello_interval: 5,
                   hello_hold_time: 15, keepalive_time: 180, control: :independent, labels: 24_000..31_999,
                   fecs: :host, igp_protocols: IGP_PROTOCOLS, policy: :rfc, gtsm: true, passwords: {}, targeted: [],
                   accept_targeted: false, targeted_hold_time: TARGETED_HOLD_DEFAULT)
      raise ArgumentError, "control is :independent or :ordered, not #{control.inspect}" unless %i[independent ordered].include?(control)
      raise ArgumentError, "fecs is :host or :all, not #{fecs.inspect}" unless %i[host all].include?(fecs)

      @lsr_id = lsr_id
      @ldp_id = "#{lsr_id}:0"
      @transport_address = transport_address
      @interfaces = interfaces.dup
      @addresses = (interfaces.values + addresses + [transport_address]).uniq
      @own = ([transport_address] + addresses).uniq
      @hello_interval = hello_interval
      @hello_hold_time = hello_hold_time
      @keepalive_time = keepalive_time
      @control = control
      @block = labels
      @free = labels.to_a
      @fec_filter = fecs
      @igp_protocols = igp_protocols
      @policy = policy
      @gtsm = gtsm
      @passwords = passwords.transform_keys(&:to_s).freeze
      @targets = targeted.map(&:to_s).uniq.freeze
      @accept_targeted = accept_targeted
      @targeted_hold_time = targeted_hold_time
      # Addresses we answer, as asked by R, while their adjacency lives.
      @answering = {}
      @hello_at = nil
      @adjacencies = {}
      @sessions = {}
      @strays = {}
      @peer_addresses = Hash.new { |h, k| h[k] = [] }
      @routes = {}
      # prefix => the label we advertise for it now
      @local = {}
      # label => { fec:, holders: [peers], withdrawn: [peers yet to release] }
      @reserved = {}
      # prefix => { peer => label }, every peer's (liberal retention)
      @remote = Hash.new { |h, k| h[k] = {} }
      @forwarding = [{}, {}]
    end

    # Start sending Hellos.
    def start(now)
      hellos(now)
    end

    # A Hello from the UDP socket of interface. ttl is the received TTL.
    # A Targeted Hello may come on any socket, and interface is then
    # not its adjacency's: it is the peer's, by address (2.4.2).
    def receive_hello(interface, source, octets, now, ttl: nil)
      # 3.5.1.2.1: a malformed discovery PDU is silently discarded. One
      # shorter than the header does not decode: Validation names it
      # from the octets, and PDU.new keeps refusing it.
      if octets.bytesize < PDU::HEADER
        found = Validation.check(octets, transport: :udp)
        return [Event.new(:finding, { from: source, interface: interface, findings: found.map(&:to_s) })]
      end

      pdu = PDU.new(octets)
      found = Validation.check(pdu, transport: :udp, ttl: ttl, no_password: no_password?(pdu.ldp_id))
      out = found.empty? ? [] : [Event.new(:finding, { from: source, interface: interface, findings: found.map(&:to_s) })]
      return out unless found.all? { %i[record use_first ignore_tlv].include?(_1.action) }

      hello = pdu.messages.find { _1.is_a?(Message::Hello) } or return out
      peer = pdu.ldp_id
      return out if peer == @ldp_id

      common = hello.common_hello
      address = hello.transport_address&.address || source
      targeted = common.targeted?
      if targeted
        # 3.5.2.1: acceptable when we accept Targeted Hellos, or send
        # them to this address.
        unless @accept_targeted || target?(source, address)
          return out << Event.new(:targeted_ignored, { peer: peer, source: source,
                                                       reason: 'not configured to accept Targeted Hellos from it' })
        end

        # 3.5.2, R: answer with Targeted Hellos of our own.
        if common.request_targeted? && !target?(source, address) && !@answering.key?(source)
          @answering[source] = true
          out << targeted_hello(source)
        end
      end
      # 3.5.2: the smaller of the two hold times, 0 meaning the default.
      theirs = common.hold_time
      theirs = (targeted ? TARGETED_HOLD_DEFAULT : LINK_HOLD_DEFAULT) if theirs.zero?
      hold = [theirs, targeted ? @targeted_hold_time : @hello_hold_time].min
      key = targeted ? [:targeted, peer] : [interface, peer]
      fresh = !@adjacencies.key?(key)
      # RFC 6720 2.1: G means something in a Link Hello only.
      @adjacencies[key] = { type: targeted ? :targeted : :link, interface: targeted ? nil : interface, peer: peer,
                            source: source, transport_address: address, hold_time: hold,
                            expires_at: hold == INFINITE ? nil : now + hold, gtsm: common.gtsm? && !targeted }
      if fresh
        out << Event.new(:adjacency_up, { type: @adjacencies[key][:type], interface: @adjacencies[key][:interface],
                                          peer: peer, source: source, hold_time: hold })
      end
      session = @sessions[peer]
      if session.nil?
        role = Session.role(@transport_address, address)
        return out << Event.new(:no_session, { peer: peer, reason: 'transport addresses of different families' }) unless role

        session = @sessions[peer] = Session.new(local_id: @ldp_id, peer_id: peer, local_address: @transport_address,
                                                peer_address: address, keepalive_time: @keepalive_time,
                                                policy: @policy)
        out << Event.new(:session_created, { peer: peer, role: session.role, address: address })
      end
      out.concat(secure(session))
      out.concat(run(session, session.start(now), now))
    end

    # The active side's connection to address is up.
    def connected(address, now)
      s = session_at(address) or return []
      run(s, s.connected(now), now)
    end

    # Whether address holds a connection already: its session's, once
    # past Non Existent, or a stray's. Another from it is a duplicate,
    # for the sockets to close before anything changes hands.
    def holds_connection?(address)
      return true if @strays.key?(address)

      s = session_at(address)
      !s.nil? && s.state != :non_existent
    end

    # A duplicate connection from address, closed by the sockets.
    def duplicate(address)
      [Event.new(:duplicate_connection, { peer: session_at(address)&.peer_id, address: address,
                                          reason: 'a connection from it is held already' })]
    end

    # A connection came to our port 646 from address. Without a Hello
    # from that address, it gets a session with no peer, which refuses
    # the Initialization with Session Rejected/No Hello (2.5.3, 1c).
    def accepted(address, now)
      s = session_at(address)
      if s.nil? || s.active? || s.state != :non_existent
        s = @strays[address] = Session.new(local_id: @ldp_id, peer_id: nil, local_address: @transport_address,
                                           peer_address: address, keepalive_time: @keepalive_time,
                                           policy: @policy)
      end
      run(s, s.connected(now), now)
    end

    def receive(address, octets, now)
      s = @strays[address] || session_at(address) or return []
      run(s, s.receive(octets, now), now)
    end

    # The connection to address closed, or the attempt to open it failed.
    def closed(address, now)
      s = @strays.delete(address) || session_at(address) or return []
      run(s, s.closed(now), now)
    end

    # Close one session, or all, with a Shutdown.
    def clear(now, peer = nil)
      @sessions.values.select { peer.nil? || _1.peer_id == peer }.flat_map { run(_1, _1.shutdown(now), now) }
    end

    # The IGP's routes, all of them, as read from the kernel.
    def update_routes(routes, now)
      # The kernel forwards on the route of lowest metric for a prefix; a
      # dump has the others beside it, in no order to rely on. No metric
      # is the kernel's priority 0.
      @routes = routes.reject { _1.protocol == PROTO_LDP }.group_by(&:prefix)
                      .transform_values { |rs| rs.min_by { _1.metric || 0 } }
      refresh(now)
    end

    def tick(now)
      out = []
      out.concat(hellos(now)) if @hello_at && now >= @hello_at
      @adjacencies.select { |_, a| a[:expires_at] && now >= a[:expires_at] }.each_key do |key|
        out.concat(adjacency_down(key, now))
      end
      (@sessions.values + @strays.values).each do |s|
        due = s.next_due
        out.concat(run(s, s.tick(now), now)) if due && now >= due
      end
      out
    end

    def next_due
      times = [@hello_at] + @adjacencies.values.map { _1[:expires_at] } + (@sessions.values + @strays.values).map(&:next_due)
      times.compact.min
    end

    # The label routes we want: local label => its FEC and next hops, each
    # with the label to swap to, or :pop for implicit null (RFC 3032 2.1).
    def label_routes
      @forwarding[0]
    end

    # The overlays we want: prefix => what is installed, or why not
    # (routescope docs/design/ldp.md, "The overlay's operating range").
    def overlays
      @forwarding[1]
    end

    # Each FEC: our label, each peer's, and which next hops use them.
    def bindings
      (@routes.keys.select { fec?(_1) } | egress_prefixes | @remote.keys | @local.keys).sort.to_h do |prefix|
        hops = next_hops(prefix)
        [prefix, { local_label: @local[prefix], remote: @remote.fetch(prefix, {}).dup,
                   in_use: hops.filter_map { _1[:peer] if _1[:label] } }]
      end
    end

    # Each label we hold out of the block: its FEC, the peers that hold
    # it, and the Withdraws they have not released yet.
    def labels
      @reserved.transform_values { { fec: _1[:fec], holders: _1[:holders].dup, withdrawn: _1[:withdrawn].dup } }
    end

    def free_labels
      @free.size
    end

    private

    def session_at(address)
      @sessions.values.find { _1.peer_address == address }
    end

    def hellos(now)
      @hello_at = now + @hello_interval
      @interfaces.keys.map do |name|
        SendHello.new(name, PDU.new(ldp_id: @ldp_id, messages: [{ type: :hello, message_id: 0,
                                                                  common_hello: { hold_time: @hello_hold_time,
                                                                                  gtsm: @gtsm },
                                                                  transport_address: @transport_address }]))
      end + (@targets + @answering.keys).uniq.map { targeted_hello(_1) }
    end

    # 3.5.2: T set; R set to the addresses we chose, so they answer.
    # Sent each hello_interval, within a third of its hold time
    # (3.5.2.1) at the defaults.
    def targeted_hello(address)
      SendTargetedHello.new(address, PDU.new(ldp_id: @ldp_id, messages: [{ type: :hello, message_id: 0,
                                                                           common_hello: { hold_time: @targeted_hold_time,
                                                                                           targeted: true,
                                                                                           request_targeted: @targets.include?(address) },
                                                                           transport_address: @transport_address }]))
    end

    def target?(*addresses) = addresses.any? { @targets.include?(_1) }

    # RFC 5036 2.9.2: with MD5 configured, Hellos from an LSR without a
    # password are ignored.
    def no_password?(ldp_id)
      !@passwords.empty? && !@passwords.key?(ldp_id.to_s.split(':').first)
    end

    # The session's protection, from its peer's password and its Hellos:
    # GTSM when we set G and every Link Hello adjacency of the peer did
    # (RFC 6720 2.3). A Secure when it changes, before anything else of
    # the session goes to the sockets.
    def secure(session)
      password = @passwords[session.peer_id.split(':').first]
      # Link adjacencies only: a Targeted Hello's G means nothing (6720
      # 2.1), and a peer with a link adjacency is one hop away.
      adj = @adjacencies.values.select { _1[:peer] == session.peer_id && _1[:type] != :targeted }
      gtsm = @gtsm && !adj.empty? && adj.all? { _1[:gtsm] }
      auth = password ? :md5 : nil
      first = session.gtsm.nil?
      changed = session.gtsm != gtsm || session.authentication != auth
      session.gtsm = gtsm
      session.authentication = auth
      # A session with neither has nothing for the sockets to set.
      return [] unless changed && !(first && !gtsm && !auth)

      [Secure.new(session.peer_id, session.peer_address, password, gtsm ? 255 : nil)]
    end

    # 2.5.5: when the last Hello adjacency of a session goes, the session
    # goes, with a Notification.
    def adjacency_down(key, now)
      a = @adjacencies.delete(key)
      @answering.delete(a[:source]) if a[:type] == :targeted
      out = [Event.new(:adjacency_down, { type: a[:type], interface: a[:interface], peer: a[:peer],
                                          source: a[:source], reason: 'hold time expired' })]
      if @adjacencies.keys.any? { _1[1] == a[:peer] }
        # The session stays on what is left; GTSM may end with the last
        # Link adjacency (RFC 6720 2.1).
        s = @sessions[a[:peer]]
        out.concat(secure(s)) if s
        return out
      end

      s = @sessions[a[:peer]] or return out
      out.concat(run(s, s.shutdown(now, :hold_timer_expired, 'last Hello adjacency gone'), now))
      @sessions.delete(a[:peer])
      out << Event.new(:session_deleted, { peer: a[:peer] })
    end

    # A session's actions as the Lsr's, and the label base's answer to
    # each change of state and each message.
    def run(session, actions, now)
      peer = session.peer_id
      out = []
      actions.each do |act|
        case act
        when Session::Connect then out << Connect.new(peer, act.address)
        when Session::Send then out << Send.new(peer, session.peer_address, act.pdu)
        when Session::Close
          out << Close.new(peer, session.peer_address, act.reason)
          @strays.delete(session.peer_address) if peer.nil?
        when Session::Findings
          out << Event.new(:finding, { peer: peer, action: act.action, findings: act.findings.map(&:to_s) })
        when Session::StateChange
          out << Event.new(:session, { peer: peer, from: act.from, to: act.to, reason: act.reason })
          if act.to == :operational
            out.concat(session_up(session, now))
          elsif act.from == :operational
            out.concat(session_down(peer, now))
          end
        when Session::Received then out.concat(message(session, act.message, now))
        end
      end
      out
    end

    def operational
      @sessions.values.select(&:operational?)
    end

    def send_to(session, messages, now)
      return [] if messages.empty?

      run(session, session.send_messages(messages, now), now)
    end

    # 3.5.5.1: our addresses before any Label Mapping; then a mapping for
    # each FEC we advertise; then End-of-LIB for prefixes, to a peer that
    # announced Unrecognized Notification (RFC 5919 4).
    def session_up(session, now)
      peer = session.peer_id
      msgs = [{ type: :address, address_list: @addresses }]
      @local.each do |prefix, label|
        msgs << mapping(prefix, label)
        hold(label, peer)
      end
      if session.peer_capabilities.include?(:unrecognized_notification)
        msgs << { type: :notification, status: { code: :end_of_lib }, fec: [{ typed_wildcard: :prefix, family: 1 }] }
      end
      out = send_to(session, msgs, now)
      out << Event.new(:labels_sent, { peer: peer, count: @local.size })
      out.concat(refresh(now))
    end

    # The peer's labels go, and what it held of ours, as its Release
    # would (RFC 5036 A.1.4; the rule is the design's).
    def session_down(peer, now)
      @remote.each_value { _1.delete(peer) }
      @remote.delete_if { |_, v| v.empty? }
      @peer_addresses.delete(peer)
      @reserved.keys.each { release(_1, peer) }
      refresh(now)
    end

    def mapping(prefix, label)
      { type: :label_mapping, fec: [{ prefix: prefix }], label: label }
    end

    def hold(label, peer)
      r = @reserved[label] or return
      r[:holders] |= [peer]
    end

    # A peer no longer holds label: it may go back to the free list
    # (A.1.4, LRl.12, LRl.13) once withdrawn and held by none.
    def release(label, peer)
      r = @reserved[label] or return
      r[:holders].delete(peer)
      r[:withdrawn].delete(peer)
      return unless @local[r[:fec]] != label && r[:holders].empty?

      @reserved.delete(label)
      @free.push(label).sort!
    end

    def message(session, m, now)
      peer = session.peer_id
      case m
      when Message::Address
        @peer_addresses[peer] |= m.address_list&.addresses || []
        refresh(now)
      when Message::AddressWithdraw
        @peer_addresses[peer] -= m.address_list&.addresses || []
        refresh(now)
      when Message::LabelMapping then receive_mapping(session, m, now)
      when Message::LabelWithdraw then receive_withdraw(session, m, now)
      when Message::LabelRelease then receive_release(session, m, now)
      when Message::LabelRequest then receive_request(session, m, now)
      when Message::Notification
        code = m.status&.code_name
        [Event.new(code == :end_of_lib ? :end_of_lib : :notification, { peer: peer, status: code })]
      else
        [Event.new(:message, { peer: peer, type: m.name })]
      end
    end

    def prefixes(m)
      (m.fec&.fec || []).grep(FEC::Prefix).map(&:prefix)
    end

    def wildcard?(m)
      (m.fec&.fec || []).any? { _1.is_a?(FEC::Wildcard) || _1.is_a?(FEC::TypedWildcard) }
    end

    # A.1.2. LMp.10a: in Downstream Unsolicited, a new label for a FEC
    # from the same peer releases the old one. LMp.13: under liberal
    # retention, a mapping from a peer that is not the next hop is kept.
    def receive_mapping(session, m, now)
      peer = session.peer_id
      label = m.label&.label or return []
      out = []
      releases = []
      prefixes(m).each do |prefix|
        old = @remote[prefix][peer]
        releases << { type: :label_release, fec: [{ prefix: prefix }], label: old } if old && old != label
        @remote[prefix][peer] = label
        out << Event.new(:label_received, { peer: peer, prefix: prefix, label: label })
      end
      out.concat(send_to(session, releases, now))
      out.concat(refresh(now))
    end

    # A.1.5, LWd.1, LWd.2: the label leaves forwarding, and a Release
    # answers (3.5.10.1: "MUST respond with a Label Release message").
    # A Wildcard FEC withdraws every label of the peer, or those equal
    # to the Label TLV when there is one.
    def receive_withdraw(session, m, now)
      peer = session.peer_id
      label = m.label&.label
      gone = if wildcard?(m)
               @remote.select { |_, v| v.key?(peer) && (label.nil? || v[peer] == label) }.keys
             else
               prefixes(m).select { @remote[_1].key?(peer) && (label.nil? || @remote[_1][peer] == label) }
             end
      gone.each { @remote[_1].delete(peer) }
      @remote.delete_if { |_, v| v.empty? }
      reply = { type: :label_release, fec: m.fec.fec.map(&:to_hash) }
      reply[:label] = label if label
      out = gone.map { Event.new(:label_withdrawn, { peer: peer, prefix: _1 }) }
      out.concat(send_to(session, [reply], now))
      out.concat(refresh(now))
    end

    # A.1.4: the peer no longer holds the label.
    def receive_release(session, m, now)
      peer = session.peer_id
      label = m.label&.label
      held = @reserved.select { |l, r| r[:holders].include?(peer) || r[:withdrawn].include?(peer) }
      held = held.select { |l, r| (wildcard?(m) || prefixes(m).include?(r[:fec])) && (label.nil? || l == label) }
      out = held.map { |l, r| Event.new(:label_released, { peer: peer, prefix: r[:fec], label: l }) }
      held.each_key { release(_1, peer) }
      out.concat(refresh(now))
    end

    # A.1.1, in Downstream Unsolicited: the mapping again when we have
    # one, else No Route.
    def receive_request(session, m, now)
      msgs = prefixes(m).map do |prefix|
        if (label = @local[prefix])
          hold(label, session.peer_id)
          mapping(prefix, label).merge(label_request_message_id: m.message_id)
        else
          { type: :notification, status: { code: :no_route, message_id: m.message_id, message_type: m.type },
            fec: [{ prefix: prefix }] }
        end
      end
      send_to(session, msgs, now)
    end

    # The prefixes we are the egress for: the transport address and the
    # other addresses given, and with fecs :all the connected routes.
    def egress_prefixes
      own = @own.map { "#{_1}/32" }
      conn = @routes.values.select(&:connected?).map(&:prefix)
      (own + conn).select { filtered?(_1) }.uniq
    end

    def filtered?(prefix)
      @fec_filter == :all || prefix.end_with?('/32')
    end

    def fec?(prefix)
      filtered?(prefix) && (egress_prefixes.include?(prefix) || @routes.key?(prefix))
    end

    def peer_for(address)
      @peer_addresses.find { |peer, list| list.include?(address) && @sessions[peer]&.operational? }&.first
    end

    # Each next hop of prefix's route, its peer and that peer's label.
    def next_hops(prefix)
      r = @routes[prefix]
      return [] unless r && !r.connected?

      r.next_hops.map do |h|
        peer = peer_for(h.via)
        { via: h.via, dev: h.dev, weight: h.weight, peer: peer, label: peer && @remote.fetch(prefix, {})[peer] }
      end
    end

    # Whether we advertise a label for prefix. 2.6.1: independent
    # control as soon as the FEC is known; ordered only as its egress or
    # once the next hop has given a label. With several next hops, once
    # one has: the label route and the overlay forward on the members
    # with a label (routescope docs/design/ldp.md, amendment 1).
    def advertise?(prefix)
      return true if egress_prefixes.include?(prefix)
      return false unless @routes.key?(prefix) && filtered?(prefix)
      return true if @control == :independent

      hops = next_hops(prefix)
      hops.any? { _1[:label] }
    end

    # Bring what we advertise, and what we want in the kernel, in line
    # with the routes, the sessions and the peers' labels.
    def refresh(now)
      out = []
      wanted = (@routes.keys | egress_prefixes).select { advertise?(_1) }
      (@local.keys - wanted).each { out.concat(withdraw(_1, now)) }
      (wanted - @local.keys).sort.each { out.concat(advertise(_1, now)) }
      out.concat(forwarding)
    end

    # A.1.6: a label for a new FEC, to every peer. Ours is implicit null
    # as the egress (RFC 5036 3.4.2.1); else the lowest free label.
    def advertise(prefix, now)
      label = if egress_prefixes.include?(prefix)
                IMPLICIT_NULL
              else
                @free.shift or return [Event.new(:labels_exhausted, { prefix: prefix, block: "#{@block.first}-#{@block.last}" })]
              end
      @local[prefix] = label
      @reserved[label] = { fec: prefix, holders: [], withdrawn: [] } unless label == IMPLICIT_NULL
      out = [Event.new(:label_bound, { prefix: prefix, label: label })]
      operational.each do |s|
        hold(label, s.peer_id)
        out.concat(send_to(s, [mapping(prefix, label)], now))
      end
      out
    end

    # A.2.3: a Withdraw to each peer that holds the label, outstanding
    # until its Release (SWd.2). The label stays reserved till then.
    def withdraw(prefix, now)
      label = @local.delete(prefix)
      out = [Event.new(:label_unbound, { prefix: prefix, label: label })]
      r = @reserved[label]
      holders = r ? r[:holders].dup : operational.map(&:peer_id)
      if r
        r[:withdrawn] |= holders
        release(label, nil) if holders.empty?
      end
      holders.each do |peer|
        s = @sessions[peer]
        next unless s&.operational?

        out.concat(send_to(s, [{ type: :label_withdraw, fec: [{ prefix: prefix }], label: label }], now))
      end
      out
    end

    # The label routes and overlays as the label base now has them, and
    # an event when they change.
    def forwarding
      routes = {}
      @local.each do |prefix, label|
        next if label == IMPLICIT_NULL

        # A member with no label is left out, the others kept (routescope
        # docs/design/ldp.md, amendment 1).
        hops = next_hops(prefix).select { _1[:label] }
        next if hops.empty?

        routes[label] = { fec: prefix, next_hops: hops.map { |h| { via: h[:via], dev: h[:dev], label: h[:label] == IMPLICIT_NULL ? :pop : h[:label] } } }
      end
      overlays = @routes.values.sort_by(&:prefix).to_h { [_1.prefix, overlay(_1)] }
      now = [routes, overlays]
      return [] if now == @forwarding

      @forwarding = now
      [Event.new(:forwarding, { label_routes: routes.size, overlays: overlays.count { _2[:installed] } })]
    end

    # One row of the overlay's table: an IP route at the IGP's metric
    # minus one, each next hop with its label, or the reason there is
    # none.
    def overlay(route)
      return { installed: false, reason: :not_eligible } unless eligible?(route)
      return { installed: false, reason: :metric_zero } if route.metric.to_i.zero?

      all = next_hops(route.prefix)
      hops, missing = all.partition { _1[:label] }
      # Amendment 1 (routescope docs/design/ldp.md): a member with no label
      # is left out and the usable ones kept, a label or implicit null.
      # None usable: no overlay.
      return { installed: false, reason: :next_hop_unlabelled, next_hops: missing.map { _1[:via] } } if hops.empty?
      # All implicit null and none left out: the IGP's route again. With
      # one left out it is not, since it steers away from that member.
      return { installed: false, reason: :implicit_null } if missing.empty? && hops.all? { _1[:label] == IMPLICIT_NULL }

      row = { installed: true, metric: route.metric - 1,
              next_hops: hops.map { |h| { via: h[:via], dev: h[:dev], weight: h[:weight], label: h[:label] == IMPLICIT_NULL ? nil : h[:label] } } }
      row[:unlabelled] = missing.map { _1[:via] } unless missing.empty?
      row
    end

    def eligible?(route)
      route.table == MAIN && @igp_protocols.include?(route.protocol) && filtered?(route.prefix) && !route.connected?
    end
  end
end
