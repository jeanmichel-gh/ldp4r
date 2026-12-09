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
require 'ldp/pdu'
require 'ldp/framer'
require 'ldp/validation'

module LDP
  # One LDP session with one peer: the state machine of RFC 5036 2.5.4,
  # the role of 2.5.2, the parameters of 3.5.3, the KeepAlive timer of
  # 2.5.6, the setup backoff of 2.5.3 and the capabilities of RFC 5561.
  #
  # It has no socket, thread or clock of its own. It is told the time,
  # in seconds on a monotonic clock, with each call, and answers with
  # actions. The owner (LDP::Lsr, or a test on a manual clock) opens and
  # closes the TCP connection when told to, hands it the bytes that
  # arrive, and calls tick at next_due.
  #
  #   s = Session.new(local_id: '10.0.0.3:0', peer_id: '10.0.0.2:0',
  #                   local_address: '10.88.0.3', peer_address: '10.88.0.2')
  #   s.start(now)            # => [Connect('10.88.0.2')], as the active side
  #   s.connected(now)        # => [StateChange, Send(Initialization)]
  #   s.receive(octets, now)  # => [Send(KeepAlive), StateChange, ...]
  #   s.tick(s.next_due)      # => [Send(KeepAlive)]
  #
  # One Session lives as long as its peer has a Hello adjacency. It goes
  # back to Non Existent when its connection closes, and the active side
  # connects again after the backoff.
  class Session
    # Open a TCP connection to address, port 646, then call connected.
    Connect = Struct.new(:address) do
      def to_s = "connect to #{address}"
    end

    # Send this PDU on the connection.
    Send = Struct.new(:pdu) do
      def to_s = "send #{pdu.messages.map(&:name).join(', ')}"
    end

    # Close the connection.
    Close = Struct.new(:reason) do
      def to_s = "close: #{reason}"
    end

    # The state changed.
    StateChange = Struct.new(:from, :to, :reason) do
      def to_s = "#{from} -> #{to} (#{reason})"
    end

    # A message for the label base, received while Operational.
    Received = Struct.new(:message) do
      def to_s = "received #{message.name}"
    end

    # What Validation found in a received PDU, with what was done.
    Findings = Struct.new(:pdu, :findings, :action) do
      def to_s = "#{findings.map(&:to_s).join('; ')} => #{action}"
    end

    STATES = %i[non_existent initialized openrec opensent operational].freeze

    # RFC 5036 2.5.3: the attempt after a NAK'd Initialization waits no
    # less than 15 seconds, and the delays grow to no less than 2
    # minutes. Doubling, from the least to the least.
    BACKOFF_FIRST = 15.0
    BACKOFF_MAX = 120.0

    # The capabilities we announce in Initialization (RFC 5561 4, RFC
    # 5918 4, RFC 5919 3), as FRR does.
    CAPABILITIES = %i[dynamic_announcement typed_wildcard_capability unrecognized_notification].freeze

    # RFC 5036 3.1: before the session negotiates otherwise.
    DEFAULT_MAX_PDU = 4096

    attr_reader :local_id, :peer_id, :local_address, :peer_address, :role, :state, :policy,
                :proposed_keepalive, :keepalive_time, :max_pdu_length, :mode,
                :capabilities, :peer_capabilities, :sent, :received, :findings,
                :end_of_lib_sent, :end_of_lib_received, :backoff, :retry_at,
                :operational_since, :last_reason
    # Set by the Lsr, for show.neighbors: true when GTSM is enforced
    # (RFC 6720 2.3), and :md5 when the connection carries TCP MD5
    # (RFC 5036 2.9.2). The sockets do both; the session only reports.
    attr_accessor :gtsm, :authentication

    # local_id, peer_id   LDP Identifiers, "A.B.C.D:0"; peer_id nil when a
    #                     connection came from an address no Hello named,
    #                     so the Initialization is refused (2.5.3, 1c)
    # local_address,      the transport addresses of 2.5.2, which give
    # peer_address        the role
    # keepalive_time      what we propose, seconds (3.5.3)
    # max_pdu_length      what we propose; 0 means the default, 4096
    # capabilities        the Capability Parameters we announce, by name
    # policy              the receive policy, :rfc, :strict or :lenient
    def initialize(local_id:, peer_id:, local_address:, peer_address:, keepalive_time: 180, max_pdu_length: 0,
                   capabilities: CAPABILITIES, policy: :rfc)
      raise ArgumentError, "unknown receive policy #{policy.inspect}" unless Validation::POLICIES.include?(policy)

      @local_id = local_id
      @peer_id = peer_id
      @local_address = local_address
      @peer_address = peer_address
      @role = Session.role(local_address, peer_address)
      @proposed_keepalive = keepalive_time
      @proposed_max_pdu = max_pdu_length
      @capabilities = capabilities.dup.freeze
      @policy = policy
      @state = :non_existent
      @peer_capabilities = []
      @sent = Hash.new(0)
      @received = Hash.new(0)
      @findings = []
      @end_of_lib_sent = []
      @end_of_lib_received = []
      @backoff = nil
      @retry_at = nil
      @connecting = false
      @message_id = 0
      reset_session
    end

    # RFC 5036 2.5.2: the higher transport address, as an unsigned
    # integer, is active; addresses of different families are
    # incomparable, and no session can be established.
    def self.role(local, peer)
      a = IPAddr.new(local)
      b = IPAddr.new(peer)
      return nil unless a.family == b.family

      a.to_i > b.to_i ? :active : :passive
    end

    def active? = @role == :active
    def operational? = @state == :operational

    # The active side connects, once the backoff allows it.
    def start(now)
      return [] unless active? && @state == :non_existent && !@connecting
      return [] if @retry_at && now < @retry_at

      @connecting = true
      [Connect.new(@peer_address)]
    end

    # The connection is up: Non Existent to Initialized, and the active
    # side sends its Initialization (2.5.4).
    def connected(now)
      @connecting = false
      return [] unless @state == :non_existent

      out = [change(:initialized, 'connection established')]
      @framer = Framer.new
      @expires_at = now + @proposed_keepalive
      if active?
        out << send_messages([initialization], now)
        out << change(:opensent, 'Initialization sent')
      end
      out.flatten
    end

    # The connection closed, or the attempt to open it failed.
    def closed(now, reason = 'connection closed')
      if @state == :non_existent
        return [] unless @connecting

        @connecting = false
        @last_reason = reason
        back_off(now)
        return []
      end
      @connecting = false

      down(now, reason)
    end

    # Bytes from the connection.
    def receive(octets, now)
      return [] if @state == :non_existent

      out = []
      # One PDU at a time: the Initialization's Max PDU Length frames the
      # PDUs after it, in this read too (3.5.3).
      @framer.feed(octets)
      while (item = @framer.shift)
        if item.is_a?(Validation::Finding)
          out.concat(fatal(item, now))
        else
          out.concat(receive_pdu(item, now))
        end
        break if @state == :non_existent || @framer.nil?

        @framer.max = max_pdu_length
      end
      out
    end

    # Messages from the label base, packed into PDUs no longer than the
    # session's maximum. Only while Operational.
    def send_messages(messages, now)
      return [] if messages.empty?

      @send_keepalive_at = now + keepalive_interval if operational?
      pdus = []
      current = []
      size = PDU::HEADER
      messages.each do |m|
        m = Message.new(m.merge(message_id: next_id)) if m.is_a?(Hash)
        len = m.encode.bytesize
        if !current.empty? && size + len > max_pdu_length
          pdus << current
          current = []
          size = PDU::HEADER
        end
        current << m
        size += len
        @sent[m.name] += 1
        note_end_of_lib(m, @end_of_lib_sent)
      end
      pdus << current
      pdus.map { Send.new(PDU.new(ldp_id: @local_id, messages: _1)) }
    end

    # Close the session with a Shutdown, or another fatal status.
    def shutdown(now, code = :shutdown, reason = 'shut down')
      return [] if @state == :non_existent

      out = send_messages([{ type: :notification, status: { code: code } }], now)
      out + down(now, reason)
    end

    # The timers: the KeepAlive to send, the KeepAlive timer, the retry.
    def tick(now)
      case @state
      when :non_existent
        start(now)
      when :operational
        return expire(now) if now >= @expires_at

        now >= @send_keepalive_at ? send_messages([{ type: :keepalive }], now) : []
      else
        # 2.5.4 names a Timeout in each state before Operational without
        # its value; we use the KeepAlive time we proposed.
        now >= @expires_at ? expire(now) : []
      end
    end

    def next_due
      case @state
      when :non_existent then active? && !@connecting ? @retry_at : nil
      when :operational then [@expires_at, @send_keepalive_at].min
      else @expires_at
      end
    end

    # RFC 5036 2.5.6: a KeepAlive at least every KeepAlive time; we send
    # one each third of it, as FRR does (60 s for 180).
    def keepalive_interval
      @keepalive_time / 3.0
    end

    def to_hash
      { local_id: @local_id, peer_id: @peer_id, local_address: @local_address, peer_address: @peer_address,
        role: @role, state: @state, keepalive_time: @keepalive_time, max_pdu_length: max_pdu_length,
        mode: @mode, capabilities: @capabilities, peer_capabilities: @peer_capabilities,
        sent: @sent.dup, received: @received.dup, end_of_lib_sent: @end_of_lib_sent,
        end_of_lib_received: @end_of_lib_received, backoff: @backoff, retry_at: @retry_at,
        operational_since: @operational_since, last_reason: @last_reason, gtsm: @gtsm || false,
        authentication: @authentication }
    end

    private

    def next_id
      @message_id = (@message_id % 0xffff_ffff) + 1
    end

    def reset_session
      @keepalive_time = @proposed_keepalive
      @session_max_pdu = DEFAULT_MAX_PDU
      @mode = nil
      @peer_capabilities = []
      @end_of_lib_sent = []
      @end_of_lib_received = []
      @operational_since = nil
      @expires_at = nil
      @send_keepalive_at = nil
      @framer = nil
    end

    public

    # The session's maximum PDU length: the default until Initialization
    # agrees one (3.1, 3.5.3).
    def max_pdu_length
      @session_max_pdu
    end

    private

    def initialization
      cs = { keepalive_time: @proposed_keepalive, max_pdu_length: @proposed_max_pdu,
             receiver_ldp_id: @peer_id || '0.0.0.0:0' }
      { type: :initialization, common_session: cs, optional: @capabilities.map { { type: _1 } } }
    end

    def change(to, reason)
      from = @state
      @state = to
      @last_reason = reason
      StateChange.new(from, to, reason)
    end

    # Back to Non Existent. The active side waits before it connects
    # again when the session never came up (2.5.3); after an Operational
    # session it connects again at once.
    def down(now, reason)
      was_up = operational?
      out = [Close.new(reason), change(:non_existent, reason)]
      if active?
        if was_up
          @backoff = nil
          @retry_at = nil
        else
          back_off(now)
        end
      end
      reset_session
      out
    end

    def back_off(now)
      @backoff = @backoff ? [@backoff * 2, BACKOFF_MAX].min : BACKOFF_FIRST
      @retry_at = now + @backoff
    end

    def expire(now)
      shutdown(now, :keepalive_timer_expired, 'KeepAlive timer expired')
    end

    # A fatal finding from the framer: its Notification, then close.
    def fatal(finding, now)
      @findings << finding
      [Findings.new(nil, [finding], :close)] + notify_and_close(finding, now)
    end

    # RFC 5036 3.5.1.1: a fatal error is signalled by a Notification with
    # its status, and the session closes.
    def notify_and_close(finding, now)
      st = { code: finding.status || :shutdown }
      st[:message_id] = finding.message_id if finding.message_id
      st[:message_type] = finding.message_type if finding.message_type
      send_messages([{ type: :notification, status: st }], now) + down(now, finding.reason)
    end

    def check(pdu)
      Validation.check(pdu, transport: :tcp, max_pdu_length: max_pdu_length, peer: @peer_id,
                            adjacencies: [@peer_id].compact, sent_capabilities: @capabilities)
    end

    def action_of(finding)
      @policy == :strict && finding.escalate ? finding.escalate : finding.action
    end

    def receive_pdu(pdu, now)
      out = []
      found = check(pdu)
      unless found.empty?
        @findings.concat(found)
        actions = found.map { action_of(_1) }
        worst = Validation::ORDER.find { actions.include?(_1) }
        out << Findings.new(pdu, found, worst)
        if worst == :close
          return out.concat(notify_and_close(found.find { action_of(_1) == :close }, now))
        end
        return out if %i[drop discard].include?(worst)
      end
      # 2.5.6: any PDU restarts the KeepAlive timer.
      @expires_at = now + @keepalive_time
      pdu.messages.each do |m|
        mine = found.select { _1.message_id == m.message_id && _1.message_type == m.type }
        unless operational?
          late = Validation.check_message_state(m, @state)
          unless late.empty?
            @findings.concat(late)
            out << Findings.new(pdu, late, :close)
            return out.concat(notify_and_close(late.first, now))
          end
        end
        skip = mine.map { action_of(_1) }
        if skip.include?(:notify)
          f = mine.find { action_of(_1) == :notify }
          out.concat(send_messages([{ type: :notification,
                                      status: { code: f.status, message_id: m.message_id, message_type: m.type } }], now))
          next
        end
        next if skip.include?(:ignore_message)
        next if m.is_a?(Message::Unknown)

        @received[m.name] += 1
        out.concat(handle(m, now))
        break if @state == :non_existent
      end
      out
    end

    def handle(m, now)
      case m
      when Message::Notification then notification(m, now)
      when Message::Initialization then init(m, now)
      when Message::KeepAlive
        return [] unless @state == :openrec

        operational(now)
      when Message::Capability
        capability(m)
        [Received.new(m)]
      else
        operational? ? [Received.new(m)] : []
      end
    end

    # A fatal status closes the session; as the answer to a Shutdown
    # while Operational, a Shutdown goes back first (2.5.4).
    def notification(m, now)
      st = m.status
      if st&.fatal?
        reason = "#{st.code_name} received"
        return shutdown(now, :shutdown, reason) if operational?

        return down(now, reason)
      end
      note_end_of_lib(m, @end_of_lib_received)
      operational? ? [Received.new(m)] : []
    end

    def note_end_of_lib(m, list)
      return unless m.is_a?(Message::Notification) && m.status&.code_name == :end_of_lib

      e = m.fec&.fec&.find { _1.is_a?(FEC::TypedWildcard) }
      list << (e ? e.to_hash : :any)
    end

    # 3.5.3: the smaller KeepAlive time; the smaller Max PDU Length, 255
    # or less meaning 4096; Downstream Unsolicited unless both propose on
    # Demand, which we never do. RFC 5561 4: the peer's capabilities are
    # the Capability Parameters its Initialization carries, S set.
    def negotiate(m)
      cs = m.common_session
      @keepalive_time = [@proposed_keepalive, cs.keepalive_time].min
      ours = @proposed_max_pdu <= 255 ? DEFAULT_MAX_PDU : @proposed_max_pdu
      theirs = cs.max_pdu_length <= 255 ? DEFAULT_MAX_PDU : cs.max_pdu_length
      @session_max_pdu = [ours, theirs].min
      @mode = :downstream_unsolicited
      @peer_capabilities = m.tlvs.select { _1.is_a?(TLV::Capability) && _1.state? }.map(&:name)
    end

    def init(m, now)
      case @state
      when :initialized
        # The passive side: its Initialization and a KeepAlive (2.5.3, 1b).
        return [] if active?

        negotiate(m)
        out = send_messages([initialization, { type: :keepalive }], now)
        out << change(:openrec, 'Initialization received')
      when :opensent
        negotiate(m)
        out = send_messages([{ type: :keepalive }], now)
        out << change(:openrec, 'Initialization received')
      else
        []
      end
    end

    def operational(now)
      @operational_since = now
      @backoff = nil
      @retry_at = nil
      @expires_at = now + @keepalive_time
      @send_keepalive_at = now + keepalive_interval
      [change(:operational, 'KeepAlive received')]
    end

    # RFC 5561 6: a Capability message announces (S set) or withdraws (S
    # clear) capabilities after the session is up.
    def capability(m)
      m.tlvs.each do |t|
        next unless t.is_a?(TLV::Capability)

        t.state? ? (@peer_capabilities |= [t.name]) : @peer_capabilities.delete(t.name)
      end
    end
  end
end
