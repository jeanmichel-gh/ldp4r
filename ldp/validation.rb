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

require 'ldp/pdu'

module LDP
  # Every receive rule, in one place (routescope
  # docs/design/protocol-conventions.md, part 2, and amendment 2).
  #
  # It runs only on what was received. Building and encoding are never
  # checked. A finding names what the sender got wrong, the section, the
  # action the RFC asks of the receiver, and the Status Code it sends
  # when it sends one (RFC 5036 3.9).
  #
  # The actions:
  #
  #   :close           send a Notification with the fatal status and
  #                    close the session (3.5.1.1)
  #   :notify          send a Notification with the advisory status, and
  #                    act on nothing in the message
  #   :ignore_message  act on nothing in the message, silently
  #   :ignore_tlv      act as if the TLV were not there (3.3, U set)
  #   :discard         drop it silently: a malformed Hello (3.5.1.2.1,
  #                    3.5.1.2.2 for discovery)
  #   :drop            drop it before LDP reads it (RFC 6720 2.3)
  #   :use_first       use the first transport address of the Hello's
  #                    own family (RFC 7552 6.1)
  #   :record          count and log it; the RFC leaves the action open
  #
  # Some rules need what only a session or the router knows. Each is
  # checked only when the caller gives it:
  #
  #   transport:   :tcp (default) or :udp, for a Hello
  #   max_pdu_length: the session's maximum, 4096 until negotiated
  #   version:     the version in use, 1
  #   peer:        the session's peer LDP Identifier, "10.0.0.2:0"
  #   state:       the session's state before Operational: :initialized,
  #                :opensent or :openrec (2.5.4)
  #   adjacencies: the LDP Identifiers with a Hello adjacency, anything
  #                with include?; for an Initialization
  #   families:    the address families supported, [1]
  #   sent_capabilities: the Capability Parameters we announced, by
  #                TLV name; for End-of-LIB
  #   ttl:, gtsm:  the received TTL, and true when both Hellos set G
  #   no_password: true when MD5 is configured and there is no password
  #                for this peer
  #   local_mode:  our advertisement mode, :downstream_unsolicited
  #   acceptable_modes: the modes we accept, all when not given
  #   min_pdu_length: the smallest maximum PDU length we accept
  module Validation
    Finding = Struct.new(:name, :action, :status, :reason, :message_id, :message_type, :escalate) do
      def fatal?
        action == :close
      end

      def to_s
        "#{name}: #{reason} (#{action}#{status ? ", #{status}" : ''})"
      end
    end

    # name => [action, status, section, escalate]. escalate is what
    # :strict may do instead, only where the RFC leaves the action open.
    RULES = {
      bad_version: [:close, :bad_protocol_version, 'RFC 5036 3.5.1.2.1'],
      bad_pdu_length: [:close, :bad_pdu_length, 'RFC 5036 3.5.1.2.1'],
      bad_ldp_identifier: [:close, :bad_ldp_identifier, 'RFC 5036 3.5.1.2.1'],
      bad_message_length: [:close, :bad_message_length, 'RFC 5036 3.5.1.2.1'],
      bad_tlv_length: [:close, :bad_tlv_length, 'RFC 5036 3.5.1.2.2'],
      malformed_tlv: [:close, :malformed_tlv_value, 'RFC 5036 3.5.1.2.2'],
      unknown_tlv: [:notify, :unknown_tlv, 'RFC 5036 3.3, 3.5.1.2.2'],
      unknown_message: [:notify, :unknown_message_type, 'RFC 5036 3.5, 3.5.1.2.1'],
      missing_parameter: [:notify, :missing_message_parameters, 'RFC 5036 3.5.1.2.1'],
      no_hello: [:close, :session_rejected_no_hello, 'RFC 5036 2.5.3, 3.5.3'],
      bad_keepalive_time: [:close, :session_rejected_bad_keepalive_time, 'RFC 5036 3.5.3'],
      on_demand_proposed: [:record, nil, 'RFC 5036 3.5.3'],
      advertisement_mode: [:close, :session_rejected_advertisement_mode, 'RFC 5036 3.5.3'],
      max_pdu_length: [:close, :session_rejected_max_pdu_length, 'RFC 5036 3.5.3'],
      out_of_state: [:close, :shutdown, 'RFC 5036 2.5.3, 2.5.4'],
      pvlim_without_loop_detection: [:record, nil, 'RFC 5036 3.5.3', :ignore_message],
      wildcard_not_alone: [:record, nil, 'RFC 5036 3.4.1', :ignore_message],
      several_fec_elements: [:record, nil, 'RFC 5036 3.4.1', :ignore_message],
      unknown_fec: [:notify, :unknown_fec, 'RFC 5036 3.4.1.1'],
      unsupported_family: [:notify, :unsupported_address_family, 'RFC 5036 3.4.1.1, 3.5.5.1'],
      two_transport_addresses: [:use_first, nil, 'RFC 7552 6.1'],
      end_of_lib_unasked: [:record, nil, 'RFC 5919 4', :ignore_message],
      gtsm_ttl: [:drop, nil, 'RFC 6720 2.3'],
      hello_without_password: [:ignore_message, nil, 'RFC 5036 2.9.2']
    }.freeze

    # A malformed Hello is dropped silently, whatever its finding
    # (3.5.1.2.1, 3.5.1.2.2: "part of the LDP Discovery mechanism").
    MALFORMED = %i[bad_version bad_pdu_length bad_message_length bad_tlv_length malformed_tlv unknown_tlv
                   unknown_message missing_parameter unknown_fec unsupported_family].freeze

    # The receive policies (amendment 2):
    #   :rfc      each finding's action
    #   :lenient  the same effect on the session as :rfc; the caller logs
    #             and keeps every finding
    #   :strict   a :record finding the RFC leaves open escalates to its
    #             escalate action; every other as :rfc
    POLICIES = %i[rfc strict lenient].freeze

    # The strongest action first.
    ORDER = %i[close notify discard drop ignore_message use_first ignore_tlv record].freeze

    # Before Operational, what each state accepts besides a Notification
    # (2.5.3, 2.5.4).
    ALLOWED = { initialized: [Message::Initialization], opensent: [Message::Initialization],
                openrec: [Message::KeepAlive] }.freeze

    module_function

    def finding(name, why, action: nil, message: nil)
      act, status, section, escalate = RULES.fetch(name)
      Finding.new(name, action || act, status, "#{why} (#{section})", message&.message_id,
                  message && message.type, escalate)
    end

    # The findings for a PDU, or the octets that came.
    def check(pdu, transport: :tcp, max_pdu_length: 4096, version: PDU::VERSION, peer: nil, state: nil,
              adjacencies: nil, families: [1], sent_capabilities: nil, ttl: nil, gtsm: false,
              no_password: false, local_mode: :downstream_unsolicited, acceptable_modes: nil,
              min_pdu_length: nil)
      if pdu.is_a?(String)
        if pdu.bytesize < PDU::HEADER
          f = finding(:bad_pdu_length, "#{pdu.bytesize} octets, fewer than the LDP header's 10")
          # 3.5.1.2.1: discovery's malformed PDUs are silently discarded.
          f.action = :discard if transport == :udp
          return [f]
        end

        pdu = PDU.new(pdu)
      end
      out = []
      add = ->(name, why, message = nil, action: nil) { out << finding(name, why, action: action, message: message) }

      add.(:gtsm_ttl, "TTL #{ttl}, and both Hellos set G") if gtsm && ttl && ttl != 255
      check_header(pdu, version, max_pdu_length, peer, add)
      pdu.messages.each do |m|
        check_message(m, add, families)
        check_state(m, state, add) if state
        case m
        when Message::Hello then check_hello(m, no_password, add)
        when Message::Initialization
          check_init(pdu, m, adjacencies, local_mode, acceptable_modes, max_pdu_length, min_pdu_length, add)
        when Message::Notification then check_notification(m, sent_capabilities, add)
        end
      end
      if transport == :udp
        out.each { _1.action = :discard if MALFORMED.include?(_1.name) }
      end
      out
    end

    # The strongest action for a PDU under a policy, or :accept. The
    # keywords are check's.
    # The out_of_state finding for one message in a session state, or
    # none. A session checks each message in the state it is in when the
    # message comes, which can change within a PDU: an Initialization
    # and a KeepAlive often share one.
    def check_message_state(m, state)
      out = []
      check_state(m, state, ->(name, why, message = nil, action: nil) { out << finding(name, why, action: action, message: message) })
      out
    end

    def decide(pdu, policy: :rfc, **context)
      raise ArgumentError, "unknown receive policy #{policy.inspect}, one of #{POLICIES.join(', ')}" unless POLICIES.include?(policy)

      actions = check(pdu, **context).map { policy == :strict && _1.escalate ? _1.escalate : _1.action }
      ORDER.find { actions.include?(_1) } || :accept
    end

    def check_header(pdu, version, max, peer, add)
      add.(:bad_version, "version #{pdu.version}, not #{version}") if pdu.version != version
      came = pdu.encode.bytesize - 4
      if pdu.length < PDU::MIN_LENGTH then add.(:bad_pdu_length, "PDU Length #{pdu.length}, under #{PDU::MIN_LENGTH}")
      elsif pdu.length > max then add.(:bad_pdu_length, "PDU Length #{pdu.length}, over the maximum #{max}")
      elsif pdu.length > came then add.(:bad_pdu_length, "PDU Length #{pdu.length}, and #{came} octets came")
      elsif pdu.length < came then add.(:bad_pdu_length, "PDU Length #{pdu.length}, and #{came} octets came after it")
      end
      add.(:bad_ldp_identifier, "LDP Identifier #{pdu.ldp_id}, not the peer's #{peer}") if peer && pdu.ldp_id != peer
      add.(:bad_message_length, "#{pdu.cut.bytesize} octets at the PDU's end are not a whole message") unless pdu.cut.empty?
    end

    # 3.5.1.2.1: the Message Length is checked first, whatever the type:
    # an unknown message that runs past its PDU is fatal, even with U set.
    def check_message(m, add, families)
      came = m.encode.bytesize - 4
      add.(:bad_message_length, "Message Length #{m.length}, and #{came} octets came", m) if m.length != came
      if m.is_a?(Message::Unknown)
        add.(:unknown_message, format('message type 0x%04x, U %s', m.type, m.u? ? 'set' : 'clear'), m,
             action: m.u? ? :ignore_message : nil)
        return
      end
      add.(:bad_tlv_length, "#{m.trailer.bytesize} octets after the last TLV are not a TLV", m) unless m.trailer.empty?
      m.tlvs.each { check_tlv(m, _1, add, families) }
      missing = m.class.mandatory.each_with_index.reject { |(_, klass), i| m.tlvs[i].instance_of?(klass) }
      return if missing.empty?

      add.(:missing_parameter, "no #{missing.map { _1[0][1].title }.join(', ')} TLV where #{m.class.title} needs it", m)
    end

    # 3.5.1.2.2: the TLV Length is checked first, whatever the type: an
    # unknown TLV that runs past its message is fatal, even with U set.
    def check_tlv(m, tlv, add, families)
      if tlv.length != tlv.value.bytesize
        add.(:bad_tlv_length, "#{tlv.class.title} TLV Length #{tlv.length}, and #{tlv.value.bytesize} octets came", m)
      end
      if tlv.is_a?(TLV::Unknown)
        add.(:unknown_tlv, format('TLV type 0x%04x, U %s', tlv.type, tlv.u? ? 'set' : 'clear'), m,
             action: tlv.u? ? :ignore_tlv : nil)
        return
      end
      if tlv.malformed?
        if tlv.is_a?(TLV::AddressList) && tlv.raw_family && !families.include?(tlv.raw_family)
          add.(:unsupported_family, "Address List family #{tlv.raw_family}", m)
        else
          add.(:malformed_tlv, "#{tlv.class.title} TLV value #{tlv.raw.unpack1('H*')}", m)
        end
        return
      end
      case tlv
      when TLV::AddressList
        add.(:unsupported_family, "Address List family #{tlv.family}", m) unless families.include?(tlv.family)
      when TLV::FEC then check_fec(m, tlv, add, families)
      end
    end

    def check_fec(m, tlv, add, families)
      tlv.fec.each do |e|
        case e
        when FEC::Unknown
          if FEC::TYPES.key?(e.type) then add.(:malformed_tlv, "a #{FEC::TYPES[e.type]} FEC element cut short", m)
          else add.(:unknown_fec, format('FEC element type 0x%02x', e.type), m)
          end
        when FEC::Prefix
          if !families.include?(e.family)
            add.(:unsupported_family, "Prefix FEC family #{e.family}", m)
          elsif e.prefix_length > Codec::FAMILIES[e.family] * 8
            # 3.4.1: PreLen is the address prefix's length in bits; it
            # cannot be longer than the family's address.
            add.(:malformed_tlv, "Prefix FEC length #{e.prefix_length}, over the family's #{Codec::FAMILIES[e.family] * 8} bits", m)
          end
        when FEC::TypedWildcard
          add.(:unsupported_family, "Typed Wildcard family #{e.family}", m) if e.family && !families.include?(e.family)
        end
      end
      if tlv.fec.any?(FEC::Wildcard) && tlv.fec.size > 1
        add.(:wildcard_not_alone, "a Wildcard FEC element beside #{tlv.fec.size - 1} other", m)
      end
      return unless tlv.fec.size > 1 && !m.is_a?(Message::LabelMapping)

      add.(:several_fec_elements, "#{tlv.fec.size} FEC elements in a #{m.class.title} message", m)
    end

    def check_state(m, state, add)
      return if state == :operational || m.is_a?(Message::Notification)
      return if ALLOWED.fetch(state, []).any? { m.instance_of?(_1) }

      add.(:out_of_state, "#{m.class.title} message in state #{state}", m)
    end

    def check_hello(m, no_password, add)
      t = m.tlvs.count { _1.is_a?(TLV::TransportAddress) || _1.is_a?(TLV::TransportAddressV6) }
      add.(:two_transport_addresses, "#{t} Transport Address TLVs", m) if t > 1
      add.(:hello_without_password, 'MD5 is configured, and there is no password for this peer', m) if no_password
    end

    def check_init(pdu, m, adjacencies, local_mode, acceptable_modes, max, min_pdu_length, add)
      if adjacencies && !adjacencies.include?(pdu.ldp_id)
        add.(:no_hello, "no Hello adjacency for #{pdu.ldp_id}", m)
      end
      cs = m.common_session
      return unless cs

      add.(:bad_keepalive_time, 'KeepAlive Time 0', m) if cs.keepalive_time.zero?
      add.(:on_demand_proposed, 'A set: Downstream on Demand proposed', m) if cs.downstream_on_demand?
      # 3.5.3: when the two differ, Downstream Unsolicited on an ordinary
      # link; on Demand only when both propose it.
      mode = cs.downstream_on_demand? && local_mode == :downstream_on_demand ? :downstream_on_demand : :downstream_unsolicited
      if acceptable_modes && !acceptable_modes.include?(mode)
        add.(:advertisement_mode, "the rule picks #{mode}, which is not acceptable", m)
      end
      theirs = cs.max_pdu_length <= 255 ? 4096 : cs.max_pdu_length
      if min_pdu_length && [theirs, max].min < min_pdu_length
        add.(:max_pdu_length, "Max PDU Length #{[theirs, max].min}, under #{min_pdu_length}", m)
      end
      return unless !cs.loop_detection? && cs.pv_limit != 0

      add.(:pvlim_without_loop_detection, "PVLim #{cs.pv_limit} with D clear", m)
    end

    def check_notification(m, sent_capabilities, add)
      return unless sent_capabilities && m.status&.code_name == :end_of_lib
      return if sent_capabilities.include?(:unrecognized_notification)

      add.(:end_of_lib_unasked, 'End-of-LIB, and we did not announce Unrecognized Notification', m)
    end
    private_class_method :check_header, :check_message, :check_tlv, :check_fec, :check_state, :check_hello,
                         :check_init, :check_notification
  end
end
