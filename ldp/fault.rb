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
require 'ldp/validation'

module LDP
  # The catalog of crafted PDUs, as bgp4r's BGP::Fault and bfd4r's
  # BFD::Fault (routescope docs/design/protocol-conventions.md, part 3).
  # The injector sends each one to a receiver and checks what it did
  # against what the RFC expects.
  #
  # Each entry is built from a peer, its LDP Identifier, to a receiver,
  # in the session state the entry names. All but the one wrong thing is
  # what a correct peer sends, so each entry makes one Validation
  # finding, the one it is named for.
  #
  #   Fault.build(:bad_version, peer: '10.0.0.2:0', receiver: '10.0.0.1:0')  # => PDU
  #   Fault.wire(:bad_version, peer: ..., receiver: ...)                       # => octets
  #   Fault.context(:bad_version, peer: ...)                                   # => what Validation is told
  module Fault
    # Each entry: [name, description, what the RFC expects of the
    # receiver, the RFC section, a block (peer, receiver) that builds the
    # PDU], then options:
    #
    #   state:      the receiver's session state; nil is Operational
    #   transport:  :tcp, or :udp for discovery
    #   context:    more of what Validation is told about the receiver,
    #               as Validation.check's keywords
    #
    # The name is the Validation finding. expect is the finding's action
    # and, for a Notification, its status. :record is where the RFC does
    # not say what a receiver does: the fault matrix records what each
    # one does.
    CATALOG = [
      [:bad_version, 'PDU version 2', [:close, :bad_protocol_version], '5036 3.5.1.2.1',
       ->(p, _r) { Fault.pdu(p, Fault.keepalive, version: 2) }],
      # Over the maximum, not merely over what was sent: on a TCP stream a
      # length past the octets so far only waits for more.
      [:bad_pdu_length, 'PDU Length 4097, over the 4096 maximum (3.1)', [:close, :bad_pdu_length], '5036 3.5.1.2.1',
       ->(p, _r) { Fault.pdu(p, Fault.keepalive, length: 4097) }],
      [:bad_ldp_identifier, 'the LDP Identifier of another LSR', [:close, :bad_ldp_identifier], '5036 3.5.1.2.1',
       ->(_p, _r) { Fault.pdu('10.9.9.9:0', Fault.keepalive) }],
      [:bad_message_length, 'a KeepAlive with Message Length 8, over the 4 octets sent',
       [:close, :bad_message_length], '5036 3.5.1.2.1',
       ->(p, _r) { Fault.pdu(p, Fault.keepalive(length: 8)) }],
      [:bad_tlv_length, 'a Generic Label TLV with Length 5, over the 4 octets sent',
       [:close, :bad_tlv_length], '5036 3.5.1.2.2',
       ->(p, _r) { Fault.pdu(p, Fault.mapping(label: { label: 24_000, length: 5 })) }],
      [:malformed_tlv, 'a Prefix FEC of length 33 for IPv4', [:close, :malformed_tlv_value], '5036 3.4.1, 3.5.1.2.2',
       ->(p, _r) { Fault.pdu(p, Fault.mapping(fec: [{ type: :prefix, family: 1, prefix_length: 33, octets: "\x0a\x00\x00\x02\x80".b }])) }],
      [:unknown_tlv, 'an unknown TLV 0x3f00 with U clear in a Label Mapping', [:notify, :unknown_tlv], '5036 3.3, 3.5.1.2.2',
       ->(p, _r) { Fault.pdu(p, Fault.mapping(optional: [{ type: 0x3f00, value: "\x01".b }])) }],
      [:unknown_message, 'an unknown message 0x3f00 with U clear', [:notify, :unknown_message_type], '5036 3.5.1.2.1',
       ->(p, _r) { Fault.pdu(p, { type: 0x3f00, value: "\x00\x00\x00\x09".b }) }],
      [:missing_parameter, 'a Label Mapping with no Generic Label TLV', [:notify, :missing_message_parameters],
       '5036 3.5.1.2.1',
       ->(p, _r) { Fault.pdu(p, { type: :label_mapping, message_id: 9, fec: [{ prefix: '10.0.0.2/32' }] }) }],
      [:no_hello, 'an Initialization from an LSR with no Hello adjacency', [:close, :session_rejected_no_hello],
       '5036 2.5.3', ->(_p, r) { Fault.pdu('10.9.9.9:0', Fault.init(r)) },
       { state: :initialized, context: { adjacencies: [], peer: nil } }],
      [:bad_keepalive_time, 'an Initialization with KeepAlive Time 0',
       [:close, :session_rejected_bad_keepalive_time], '5036 3.5.3',
       ->(p, r) { Fault.pdu(p, Fault.init(r, keepalive_time: 0)) }, { state: :initialized }],
      [:on_demand_proposed, 'an Initialization proposing Downstream on Demand', [:record], '5036 3.5.3',
       ->(p, r) { Fault.pdu(p, Fault.init(r, downstream_on_demand: true)) }, { state: :initialized }],
      [:advertisement_mode, 'an Initialization proposing Downstream Unsolicited, to a receiver that takes only on Demand',
       [:close, :session_rejected_advertisement_mode], '5036 3.5.3',
       ->(p, r) { Fault.pdu(p, Fault.init(r)) },
       { state: :initialized, context: { local_mode: :downstream_on_demand, acceptable_modes: [:downstream_on_demand] } }],
      [:max_pdu_length, 'an Initialization proposing Max PDU Length 300, to a receiver that needs 4096',
       [:close, :session_rejected_max_pdu_length], '5036 3.5.3',
       ->(p, r) { Fault.pdu(p, Fault.init(r, max_pdu_length: 300)) },
       { state: :initialized, context: { min_pdu_length: 4096 } }],
      [:out_of_state, 'a Label Mapping before the session is Operational', [:close, :shutdown], '5036 2.5.3, 2.5.4',
       ->(p, _r) { Fault.pdu(p, Fault.mapping) }, { state: :openrec }],
      [:pvlim_without_loop_detection, 'an Initialization with PVLim 3 and D clear', [:record], '5036 3.5.3',
       ->(p, r) { Fault.pdu(p, Fault.init(r, pv_limit: 3)) }, { state: :initialized }],
      [:wildcard_not_alone, 'a Label Mapping with a Wildcard FEC element beside a Prefix', [:record], '5036 3.4.1',
       ->(p, _r) { Fault.pdu(p, Fault.mapping(fec: [{ wildcard: true }, { prefix: '10.0.0.2/32' }])) }],
      [:several_fec_elements, 'a Label Withdraw with two Prefix FEC elements', [:record], '5036 3.4.1',
       ->(p, _r) { Fault.pdu(p, { type: :label_withdraw, message_id: 9, fec: [{ prefix: '10.0.0.2/32' }, { prefix: '10.0.0.3/32' }] }) }],
      [:unknown_fec, 'a FEC element of type 0x80', [:notify, :unknown_fec], '5036 3.4.1.1',
       ->(p, _r) { Fault.pdu(p, Fault.mapping(fec: [{ type: 0x80, value: "\x01\x02".b }])) }],
      [:unsupported_family, 'an Address message for IPv6, to an IPv4 receiver', [:notify, :unsupported_address_family],
       '5036 3.4.1.1, 3.5.5.1',
       ->(p, _r) { Fault.pdu(p, { type: :address, message_id: 9, address_list: ['2001:db8::2'] }) }],
      [:two_transport_addresses, 'a Hello with two IPv4 Transport Address TLVs', [:use_first], 'RFC 7552 6.1',
       ->(p, _r) { Fault.pdu(p, Fault.hello(optional: [{ type: :transport_address, address: '10.0.0.2' }, { type: :transport_address, address: '10.0.0.22' }])) },
       { transport: :udp }],
      [:end_of_lib_unasked, 'End-of-LIB to a receiver that did not announce Unrecognized Notification', [:record],
       '5919 4',
       ->(p, _r) { Fault.pdu(p, { type: :notification, message_id: 9, status: { code: :end_of_lib }, fec: [{ typed_wildcard: :prefix, family: 1 }] }) },
       { context: { sent_capabilities: [] } }],
      [:gtsm_ttl, 'a KeepAlive with TTL 254 on a session where both Hellos set G', [:drop], '6720 2.3',
       ->(p, _r) { Fault.pdu(p, Fault.keepalive) }, { context: { gtsm: true, ttl: 254 } }],
      [:hello_without_password, 'a Hello from an LSR with no MD5 password, to a receiver using MD5', [:ignore_message],
       '5036 2.9.2', ->(p, _r) { Fault.pdu(p, Fault.hello) }, { transport: :udp, context: { no_password: true } }]
    ].freeze

    module_function

    def pdu(ldp_id, *messages, **fields)
      PDU.new({ ldp_id: ldp_id, messages: messages }.merge(fields))
    end

    def keepalive(**fields)
      { type: :keepalive, message_id: 9 }.merge(fields)
    end

    def mapping(**fields)
      { type: :label_mapping, message_id: 9, fec: [{ prefix: '10.0.0.2/32' }], label: 24_000 }.merge(fields)
    end

    def init(receiver, **cs)
      { type: :initialization, message_id: 1, common_session: { keepalive_time: 180, receiver_ldp_id: receiver }.merge(cs),
        optional: [{ type: :unrecognized_notification }] }
    end

    def hello(**fields)
      { type: :hello, message_id: 0, common_hello: { hold_time: 15 } }.merge(fields)
    end

    def names
      CATALOG.map(&:first)
    end

    # The entries, as Hashes.
    def catalog
      CATALOG.map do |name, desc, expect, rfc, build, opts|
        opts ||= {}
        { name: name, finding: name, description: desc, action: expect[0], status: expect[1],
          rfc: rfc.start_with?('RFC') ? rfc : "RFC #{rfc}", build: build, state: opts[:state],
          transport: opts.fetch(:transport, :tcp), context: opts.fetch(:context, {}) }
      end
    end

    def entry(name)
      catalog.find { |e| e[:name] == name } or raise ArgumentError, "unknown fault #{name.inspect}, see Fault::CATALOG"
    end

    # The PDU an entry names, from peer to receiver.
    def build(name, peer:, receiver:)
      entry(name)[:build].call(peer, receiver)
    end

    def wire(name, peer:, receiver:)
      build(name, peer: peer, receiver: receiver).encode
    end

    # What Validation is told about the receiver of an entry: the peer
    # it expects, its state, and the entry's own context.
    def context(name, peer:)
      e = entry(name)
      { transport: e[:transport], peer: e[:transport] == :tcp ? peer : nil, state: e[:state],
        adjacencies: [peer], sent_capabilities: %i[unrecognized_notification] }.merge(e[:context])
    end

    # Crafting helpers, for cases outside the catalog (bgp4r's
    # bgp/fault.rb). Each takes and gives octets.

    # The first n octets.
    def truncate(octets, n)
      octets.byteslice(0, n)
    end

    # n octets of fill after.
    def pad(octets, n, fill = "\x00".b)
      octets + (fill * n)
    end

    # The PDU Length set to value, nothing else changed (3.1).
    def pdu_length(octets, value)
      octets.byteslice(0, 2) + [value].pack('n') + octets.byteslice(4..)
    end

    # The first message's type set to value, U bit included (3.5).
    def retype(octets, value)
      octets.byteslice(0, PDU::HEADER) + [value].pack('n') + octets.byteslice((PDU::HEADER + 2)..)
    end

    # The first message twice in one PDU, the PDU Length made to fit.
    def duplicate(octets)
      body = octets.byteslice(PDU::HEADER..)
      mlen = body.byteslice(2, 2).unpack1('n') + 4
      out = octets + body.byteslice(0, mlen)
      pdu_length(out, Codec.computed('PDU Length', out.bytesize - 4, 0xffff))
    end
  end
end
