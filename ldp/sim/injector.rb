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

require 'ldp4r'
require 'ldp/daemon/events'
require 'ldp/daemon/io'

module LDP
  module Sim
    # A request the caller can fix: HTTP 400.
    class Refused < ArgumentError; end
    # A state that refuses it for now, a peer already running: HTTP 409.
    class Busy < StandardError; end

    # What ldp4r-sim does (routescope docs/design/ldp.md, "The injector"):
    # act as one LSR, well behaved or on a Behaviour script, and send
    # what a well behaved LSR never would: any Hello, any PDU, each
    # Fault catalog entry.
    #
    # It is the Runner's core, as ldp4rd's Core: the Runner owns the one
    # thread, the sockets push to it, and the HTTP API calls act on it.
    # So it answers the core's calls (receive_hello, connected, accepted,
    # receive, closed, tick, next_due) with socket actions, and
    # #sockets stands for the Io the Runner writes to; the Io comes with
    # the peer, from make_io.
    #
    # A catalog entry for a state before Operational (Fault's state:)
    # goes in place of the peer's own Initialization (:initialized), or
    # of the KeepAlive after it (:openrec), when its next session opens.
    # A session Operational at the time is cleared, so it opens again at
    # once: the backoff is for Initializations NAK'd (RFC 5036 2.5.3),
    # and Session backs off only after a session that never came up.
    class Injector
      # action => the body keys it takes. Unknown keys are refused by name.
      ACTIONS = {
        'send' => %w[pdu messages octets transport to ttl hold],
        'fault' => %w[case to],
        'peer' => %w[interface address lsr_id transport_address addresses hello_to hello_interval
                     hello_hold_time keepalive_time labels behaviour after period fec passwords gtsm],
        'behave' => %w[name after period fec],
        'labels' => %w[action fec label],
        'stop' => %w[script]
      }.freeze
      EVENT_KINDS = %i[peer behave send fault armed labels session received stop].freeze
      # The PDUs received kept for /api/received.
      KEPT = 100
      # How long a TTL of its own holds on the session, by default.
      HOLD = 3

      attr_reader :clock, :events, :sockets

      # make_io: called with interfaces:, transport_address:, hello_to:
      # and push:, answers an Io not started. push: where the Io pushes
      # what it reads, the Runner's push.
      def initialize(clock:, make_io:, push: ->(_job) {}, events: nil)
        @clock = clock
        @make_io = make_io
        @push = push
        @events = events || Daemon::Events.new(clock: -> { clock.wall }, kinds: EVENT_KINDS)
        @started = now
        @peer = nil
        # [time, socket actions], soonest first: a session's TTL put back.
        @timers = []
        @sockets = Sockets.new(self)
        reset_counts
      end

      def now = @clock.now
      def io = @peer&.dig(:io)

      # ---- the Runner's core

      def receive_hello(interface, source, octets, ttl: nil)
        @received[:hellos] += 1
        @peer ? handle(@peer[:runner].receive_hello(interface, source, octets, now, ttl: ttl)) : []
      end

      def connected(address) = peer_call { _1.connected(address, now) }.tap { @framers[address] = Framer.new }

      def accepted(address) = peer_call { _1.accepted(address, now) }.tap { @framers[address] = Framer.new }

      def receive(address, octets)
        record(address, octets)
        peer_call { _1.receive(address, octets, now) }
      end

      def closed(address)
        @framers.delete(address)
        peer_call { _1.closed(address, now) }
      end

      # What came back on a probe's connection (Io::Probe), and whether
      # the peer closed it.
      def probe_read(address, octets, closed:)
        record(address, octets, Framer.new)
        @received[:probes] << { to: address, octets: octets.bytesize, closed: closed }
        @events.publish(:received, "probe to #{address}: #{octets.bytesize} octets back, #{closed ? 'closed by the peer' : 'left open'}",
                        data: { to: address, octets: octets.bytesize, closed: closed })
        []
      end

      def update_routes(_routes) = []
      def next_due = [@peer && @peer[:runner].next_due, @timers.first&.first].compact.min

      def tick
        due = []
        due.concat(@timers.shift[1]) while @timers.first && @timers.first[0] <= now
        due + (@peer && @peer[:runner].next_due && @peer[:runner].next_due <= now ? peer_call { _1.tick(now) } : [])
      end

      # The Runner's stop: every session closed with a Shutdown.
      def clear_neighbor(_peer = nil) = @peer ? handle(@peer[:lsr].clear(now)) : []

      # ---- the API

      def act(action, body)
        keys = ACTIONS.fetch(action) { raise Refused, "unknown action #{action}; one of #{ACTIONS.keys.join(', ')}" }
        unknown = body.keys - keys
        raise Refused, "#{action} takes #{keys.join(', ')}; not #{unknown.join(', ')}" unless unknown.empty?

        __send__("do_#{action}", body)
      end

      def status
        { version: LDP::VERSION, uptime: (now - @started).round(1), peer: peer_row }
      end

      def sent = deep_dup(@sent)

      def received
        deep_dup(@received).merge(last: @last.dup)
      end

      def catalog
        { actions: ACTIONS,
          faults: Fault.catalog.map { |e| e.except(:build, :context) },
          behaviours: Behaviour::SCRIPTS.map do |name, (does, expect, rfc)|
            { name: name, description: does, expect: expect, rfc: "RFC #{rfc}" }
          end }
      end

      def events_since(params)
        n = Integer(params.fetch('since', 0))
        { seq: @events.seq, events: @events.since(n).map(&:to_h) }
      rescue ArgumentError
        raise Refused, "since: #{params['since'].inspect} is not a sequence number"
      end

      private

      # ---- actions

      def do_peer(b)
        raise Busy, "a peer is running as #{@peer[:lsr].lsr_id}; stop it first" if @peer

        interface = text(b, 'interface')
        address = ipv4(b, 'address')
        lsr_id = b.key?('lsr_id') ? ipv4(b, 'lsr_id') : address
        transport = b.key?('transport_address') ? ipv4(b, 'transport_address') : lsr_id
        hello_to = b.key?('hello_to') ? ipv4(b, 'hello_to') : Daemon::Io::GROUP
        options = { lsr_id: lsr_id, transport_address: transport, interfaces: { interface => address },
                    addresses: Array(b['addresses']).map { ipv4_text(_1, 'addresses') } }
        { 'hello_interval' => 1..0xffff, 'hello_hold_time' => 1..0xffff, 'keepalive_time' => 1..0xffff }.each do |k, range|
          options[k.to_sym] = number(b, k, range) if b.key?(k)
        end
        options[:labels] = label_block(b['labels']) if b.key?('labels')
        options[:passwords] = passwords(b['passwords']) if b.key?('passwords')
        if b.key?('gtsm')
          raise Refused, 'gtsm is true or false' unless [true, false].include?(b['gtsm'])

          options[:gtsm] = b['gtsm']
        end
        lsr = Lsr.new(**options)
        name = b.key?('behaviour') ? script(b['behaviour']) : nil
        runner = name ? Behaviour.new(name, lsr: lsr, **script_options(b)) : lsr
        io = @make_io.call(interfaces: { interface => address }, transport_address: transport, hello_to: hello_to,
                           push: @push)
        begin
          io.start
        rescue SystemCallError => e
          io.close
          raise Busy, "cannot open LDP's sockets on #{transport}: #{e.message}; an ldp4rd there has them"
        end
        @peer = { lsr: lsr, runner: runner, behaviour: name, interface: interface, address: address, io: io,
                  hello_to: hello_to, armed: nil }
        @framers = {}
        @events.publish(:peer, "peer #{lsr.ldp_id} on #{interface}#{" as #{name}" if name}",
                        data: { lsr_id: lsr_id, interface: interface, transport_address: transport, behaviour: name }.compact)
        @sockets.act(handle(runner.start(now)))
        peer_row
      end

      def do_behave(b)
        peer = peer!
        raise Busy, "#{peer[:behaviour]} is running; stop it first" if peer[:behaviour]

        name = script(b['name'])
        s = Behaviour.new(name, lsr: peer[:lsr], **script_options(b))
        peer[:runner] = s
        peer[:behaviour] = name
        @events.publish(:behave, "behave #{name}: #{s.description}", data: { name: name })
        @sockets.act(handle(s.adopt(now)))
        { behaviour: name, description: s.description, expect: s.expect, rfc: s.rfc }
      end

      # Ends the peer: its sessions close with a Shutdown, its sockets
      # close. With script: true, only the script, and the Lsr goes on.
      def do_stop(b)
        return { stopped: nil } unless @peer

        if b['script']
          name = @peer[:behaviour] or return { stopped: nil }
          @peer[:runner] = @peer[:lsr]
          @peer[:behaviour] = nil
          @events.publish(:stop, "behaviour #{name} stopped", data: { behaviour: name })
          return { stopped: 'script', behaviour: name }
        end
        peer = @peer
        @sockets.act(handle(peer[:lsr].clear(now)))
        @peer = nil
        peer[:io].close
        @events.publish(:stop, "peer #{peer[:lsr].ldp_id} stopped", data: { lsr_id: peer[:lsr].lsr_id })
        { stopped: 'peer', lsr_id: peer[:lsr].lsr_id }
      end

      # One Hello or one PDU, any field. pdu: a PDU's hash, as to_hash
      # gives it; messages: its messages alone, from the peer's LDP
      # Identifier; octets: hex, as they are. A message without
      # message_id on the session takes the session's next.
      def do_send(b)
        peer = peer!
        given = %w[pdu messages octets].select { b.key?(_1) }
        raise Refused, "send takes one of pdu, messages or octets; got #{given.empty? ? 'none' : given.join(', ')}" unless given.size == 1

        messages = b.key?('messages') ? Array(b['messages']).map { codec(_1) } : nil
        udp = messages&.all? { %i[hello].include?(_1[:type]) || _1[:type] == 0x100 }
        transport = (b['transport'] || (udp ? 'udp' : 'tcp')).to_s
        raise Refused, "transport is udp or tcp, not #{transport}" unless %w[udp tcp].include?(transport)

        if transport == 'udp'
          octets = octets(b, peer, messages)
          ttl = b.key?('ttl') ? number(b, 'ttl', 0..255) : 1
          @sockets.act([Daemon::Io::RawHello.new(peer[:interface], b['to'] && ipv4(b, 'to'), octets, ttl)])
          return sent_one(:send, 'udp', b['to'] || peer[:hello_to], octets, ttl: ttl)
        end
        session = connected_session!
        ttl = b.key?('ttl') ? number(b, 'ttl', 1..255) : nil
        hold = b.key?('hold') ? number(b, 'hold', 1..60) : HOLD
        if messages
          out = session.send_messages(messages.map { _1.key?(:message_id) ? Message.new(_1) : _1 }, now)
          sends = out.map { Lsr::Send.new(session.peer_id, session.peer_address, _1.pdu) }
          @sockets.act(with_ttl(session, ttl, hold, sends))
          count(sends)
          octets = sends.map { _1.pdu.encode }.join
        else
          octets = octets(b, peer, nil)
          @sockets.act(with_ttl(session, ttl, hold, [Daemon::Io::Raw.new(session.peer_address, octets)]))
        end
        sent_one(:send, 'tcp', session.peer_address, octets, ttl: ttl)
      rescue ArgumentError, KeyError, TypeError => e
        raise Refused, e.message
      end

      def do_fault(b)
        peer = peer!
        name = b['case'].to_s.to_sym
        raise Refused, "case #{b['case'].inspect}: one of #{Fault.names.join(', ')}" unless Fault.names.include?(name)

        e = Fault.entry(name)
        answer = { case: name, finding: e[:finding], action: e[:action], status: e[:status], rfc: e[:rfc] }.compact
        if e[:transport] == :udp
          receiver = b.key?('to') ? "#{ipv4(b, 'to')}:0" : '0.0.0.0:0'
          octets = Fault.wire(name, peer: peer[:lsr].ldp_id, receiver: receiver)
          @sockets.act([Daemon::Io::RawHello.new(peer[:interface], b['to'] && ipv4(b, 'to'), octets, 1)])
          fault_sent(name, 'udp', b['to'] || peer[:hello_to])
          return answer.merge(sent: 1)
        end
        raise Refused, 'to is for a Hello; a fault on the session goes to its peer' if b.key?('to')

        if e.dig(:context, :adjacencies) == []
          # From an LSR with no Hello adjacency (2.5.3): a connection of
          # its own, from the interface's address, which no adjacency
          # names. The answer comes to probe_read.
          target = peer[:lsr].adjacencies.values.first or raise Busy, 'no adjacency yet: no target to connect to'
          octets = Fault.wire(name, peer: peer[:lsr].ldp_id, receiver: target[:peer])
          @sockets.act([Daemon::Io::Probe.new(target[:transport_address], peer[:address], octets)])
          fault_sent(name, 'tcp', target[:transport_address])
          return answer.merge(sent: 1, from: peer[:address])
        end
        if e[:state]
          raise Busy, "#{peer[:armed][:case]} waits for the next session already" if peer[:armed]

          peer[:armed] = { case: name, state: e[:state] }
          @events.publish(:armed, "fault #{name} armed: it replaces the #{e[:state] == :initialized ? 'Initialization' : 'KeepAlive after the Initialization'} of the next session",
                          data: { case: name, state: e[:state] })
          up = peer[:lsr].sessions.values.select(&:operational?)
          @sockets.act(handle(peer[:lsr].clear(now))) unless up.empty?
          return answer.merge(sent: 0, armed: true, state: e[:state])
        end
        session = operational_session!
        octets = Fault.wire(name, peer: peer[:lsr].ldp_id, receiver: session.peer_id)
        ttl = e.dig(:context, :ttl)
        # gtsm_ttl: on a session where both Hellos set G (RFC 6720 2.3).
        raise Busy, "#{name} needs GTSM on the session: both Hellos with G" if e.dig(:context, :gtsm) && !session.gtsm
        @sockets.act(with_ttl(session, ttl, HOLD, [Daemon::Io::Raw.new(session.peer_address, octets)]))
        fault_sent(name, 'tcp', session.peer_address)
        answer.merge({ sent: 1, ttl: ttl, hold: ttl && HOLD }.compact)
      end

      # A Label Mapping, Withdraw or Release on the session, beside what
      # the Lsr itself sends: it does not know of them.
      def do_labels(b)
        type = { 'map' => :label_mapping, 'withdraw' => :label_withdraw, 'release' => :label_release }.fetch(b['action'].to_s) do
          raise Refused, "action #{b['action'].inspect}: map, withdraw or release"
        end
        fec = b['fec'].to_s == 'wildcard' ? { wildcard: true } : { prefix: prefix(b, 'fec') }
        m = { type: type, fec: [fec] }
        m[:label] = number(b, 'label', 0..0xfffff) if b.key?('label')
        raise Refused, 'map needs label' if type == :label_mapping && !m.key?(:label)

        session = operational_session!
        sends = session.send_messages([m], now).map { Lsr::Send.new(session.peer_id, session.peer_address, _1.pdu) }
        @sockets.act(sends)
        count(sends)
        @events.publish(:labels, "#{type} #{fec.values.first} #{m[:label]} to #{session.peer_id}".squeeze(' '),
                        data: { type: type, fec: fec.values.first, label: m[:label], peer: session.peer_id }.compact)
        { sent: 1, type: type, fec: fec.values.first, label: m[:label], peer: session.peer_id }.compact
      end

      # ---- what goes out

      # The session's segments go with ttl for hold seconds, the
      # retransmissions too, then with its own TTL again: 255 with GTSM,
      # else the kernel's default (-1).
      def with_ttl(session, ttl, hold, actions)
        return actions unless ttl

        back = [Daemon::Io::SetTtl.new(session.peer_address, session.gtsm ? Daemon::Protect::TTL : -1)]
        @timers << [now + hold, back]
        @timers.sort_by!(&:first)
        [Daemon::Io::SetTtl.new(session.peer_address, ttl)] + actions
      end

      def peer_call
        return [] unless @peer

        handle(yield(@peer[:runner]))
      end

      # The Lsr's events published, an armed fault put in, what goes out
      # counted; answers the socket actions.
      def handle(actions)
        actions.each do |a|
          next unless a.is_a?(Lsr::Event)

          if a.kind == :session
            d = a.data
            @events.publish(:session, "session #{d[:peer]} #{d[:from]} to #{d[:to]}#{": #{d[:reason]}" if d[:reason]}",
                            data: d.compact)
          end
        end
        out = substitute(actions.reject { _1.is_a?(Lsr::Event) })
        count(out)
        out
      end

      def substitute(actions)
        armed = @peer&.dig(:armed) or return actions
        actions.flat_map do |a|
          next [a] unless a.is_a?(Lsr::Send)

          msgs = a.pdu.messages
          if armed[:state] == :initialized || armed[:init_sent]
            wanted = armed[:state] == :initialized ? Message::Initialization : Message::KeepAlive
            next [a] unless msgs.any?(wanted)

            next [fire(a)]
          end
          next [a] unless msgs.any?(Message::Initialization)

          armed[:init_sent] = true
          init = Lsr::Send.new(a.peer, a.address, PDU.new(ldp_id: a.pdu.ldp_id, messages: msgs.grep(Message::Initialization)))
          msgs.any?(Message::KeepAlive) ? [init, fire(a)] : [init]
        end
      end

      def fire(send)
        name = @peer[:armed][:case]
        @peer[:armed] = nil
        octets = Fault.wire(name, peer: @peer[:lsr].ldp_id, receiver: send.peer)
        fault_sent(name, 'tcp', send.address)
        Daemon::Io::Raw.new(send.address, octets)
      end

      def count(actions)
        actions.each do |a|
          case a
          when Lsr::SendHello then @sent[:hellos] += 1
          when Lsr::Send then a.pdu.messages.each { @sent[:messages][_1.name] += 1 }
          end
        end
      end

      def sent_one(kind, transport, to, octets, ttl: nil)
        @sent[kind] += 1
        @events.publish(kind, "#{kind} #{octets.bytesize} octets over #{transport} to #{to}#{", TTL #{ttl}" if ttl}",
                        data: { transport: transport, to: to, octets: octets.bytesize, ttl: ttl }.compact)
        { sent: 1, transport: transport, to: to, octets: octets.bytesize, hex: octets.unpack1('H*'), ttl: ttl }.compact
      end

      def fault_sent(name, transport, to)
        @sent[:faults][name] += 1
        @events.publish(:fault, "fault #{name} over #{transport} to #{to}", data: { case: name, transport: transport, to: to })
      end

      # ---- what comes in

      def record(address, octets, framer = (@framers[address] ||= Framer.new))
        (framer << octets).each do |pdu|
          next unless pdu.is_a?(PDU)

          @received[:pdus] += 1
          row = { time: @clock.wall.round(3), from: address, ldp_id: pdu.ldp_id, messages: pdu.messages.map(&:name) }
          notes = pdu.messages.grep(Message::Notification).map do |m|
            { status: m.status&.code_name || m.status&.code, fatal: m.status&.fatal? || false }
          end
          row[:notifications] = notes unless notes.empty?
          pdu.messages.each { @received[:messages][_1.name] += 1 }
          @received[:notifications].concat(notes)
          @last << row
          @last.shift while @last.size > KEPT
          @events.publish(:received, "from #{address}: #{row[:messages].join(', ')}", data: row) unless notes.empty?
        end
      end

      def reset_counts
        @sent = { hellos: 0, messages: Hash.new(0), send: 0, faults: Hash.new(0) }
        @received = { hellos: 0, pdus: 0, messages: Hash.new(0), notifications: [], probes: [] }
        @last = []
        @framers = {}
      end

      # ---- reading the body

      def peer!
        @peer or raise Refused, 'no peer: POST /api/peer first'
      end

      def connected_session!
        s = @peer[:lsr].sessions.values.find { _1.state != :non_existent }
        s or raise Busy, 'no session is open; wait for one, see GET /api/status'
      end

      def operational_session!
        s = @peer[:lsr].sessions.values.find(&:operational?)
        s or raise Busy, 'no session is Operational; wait for one, see GET /api/status'
      end

      def peer_row
        return nil unless @peer

        lsr = @peer[:lsr]
        { lsr_id: lsr.lsr_id, ldp_id: lsr.ldp_id, transport_address: lsr.transport_address,
          interface: @peer[:interface], address: @peer[:address], hello_to: @peer[:hello_to],
          behaviour: @peer[:behaviour], armed: @peer[:armed]&.slice(:case, :state),
          adjacencies: lsr.adjacencies.values.map { _1.slice(:interface, :peer, :source, :transport_address) },
          sessions: lsr.sessions.values.map { _1.to_hash.slice(:peer_id, :peer_address, :state, :role, :backoff) } }.compact
      end

      def octets(b, peer, messages)
        return hex(b['octets']) if b.key?('octets')

        pdu = b.key?('pdu') ? codec(b['pdu']) : { messages: messages }
        pdu[:ldp_id] ||= peer[:lsr].ldp_id
        PDU.new(pdu).encode
      end

      # JSON to the codec's hash: Symbol keys; a type, code or FEC type
      # given by name becomes a Symbol; raw, value, octets, trailer and
      # info, wire octets in a hash, come as hex.
      HEX_KEYS = %i[raw value octets trailer info].freeze
      NAME_KEYS = %i[type code typed_wildcard].freeze

      def codec(v, key = nil)
        case v
        when Hash then v.to_h { |k, x| [k.to_sym, codec(x, k.to_sym)] }
        when Array then v.map { codec(_1) }
        when String
          return hex(v) if HEX_KEYS.include?(key)
          return v.to_sym if NAME_KEYS.include?(key) && v.match?(/\A[a-z_]+\z/)

          v
        else v
        end
      end

      def hex(text)
        t = text.to_s.delete(' ')
        raise Refused, "#{text.inspect} is not hex" unless t.match?(/\A(\h\h)*\z/)

        [t].pack('H*')
      end

      def script(name)
        n = name.to_s.to_sym
        raise Refused, "behaviour #{name.inspect}: one of #{Behaviour::SCRIPTS.keys.join(', ')}" unless Behaviour::SCRIPTS.key?(n)

        n
      end

      def script_options(b)
        o = {}
        o[:after] = Float(b['after']) if b.key?('after')
        o[:period] = Float(b['period']) if b.key?('period')
        o[:fec] = prefix(b, 'fec') if b.key?('fec')
        o
      rescue ArgumentError, TypeError
        raise Refused, 'after and period are seconds'
      end

      def passwords(v)
        raise Refused, 'passwords is a mapping of LSR ID to key' unless v.is_a?(Hash)

        v.to_h do |id, key|
          Daemon::Protect.check(key, "passwords #{id}")
          [ipv4_text(id, 'passwords'), key]
        rescue ArgumentError => e
          raise Refused, e.message
        end
      end

      def label_block(v)
        first, last = Array(v)
        raise Refused, 'labels is [first, last], within 16 to 1048575' unless first.is_a?(Integer) && last.is_a?(Integer) && 16 <= first && first <= last && last <= 0xfffff

        first..last
      end

      def text(b, key)
        v = b[key]
        raise Refused, "#{key} is required" if v.nil? || v.to_s.empty?

        v.to_s
      end

      def ipv4(b, key) = ipv4_text(text(b, key), key)

      def ipv4_text(v, key)
        a = IPAddr.new(v.to_s)
        raise Refused, "#{key}: #{v.inspect} is not an IPv4 address" unless a.ipv4? && !v.to_s.include?('/')

        v.to_s
      rescue IPAddr::Error
        raise Refused, "#{key}: #{v.inspect} is not an IPv4 address"
      end

      def prefix(b, key)
        v = text(b, key)
        IPAddr.new(v)
        v.include?('/') ? v : "#{v}/32"
      rescue IPAddr::Error
        raise Refused, "#{key}: #{v.inspect} is not a prefix"
      end

      def number(b, key, range)
        v = b[key]
        raise Refused, "#{key}: #{v.inspect} is not an integer in #{range}" unless v.is_a?(Integer) && range.cover?(v)

        v
      end

      def deep_dup(o)
        case o
        when Hash then o.to_h { [_1, deep_dup(_2)] }
        when Array then o.map { deep_dup(_1) }
        else o
        end
      end

      # The Runner's io: the peer's Io, when there is a peer.
      class Sockets
        def initialize(injector) = @injector = injector
        def act(actions) = @injector.io&.act(actions)

        def adopt(address, sock)
          io = @injector.io
          io ? io.adopt(address, sock) : sock.close
        end

        def current?(address, sock) = @injector.io&.current?(address, sock) || false
        def drop(address) = @injector.io&.drop(address)
      end
    end
  end
end
