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

require 'test/unit'
require 'ldp/validation'
require 'ldp/framer'
require_relative '../support/pcap'

# One test per rule, named test_ and the rule's name, and a test that
# every rule has one.
class Validation_Test < Test::Unit::TestCase
  include LDP

  FIXTURE = File.expand_path('../fixtures/frr-frr.pcap', __dir__)
  ID = '10.0.0.2:0'

  def pdu(*messages, **fields)
    PDU.new({ ldp_id: ID, messages: messages }.merge(fields))
  end

  def names(pdu, **context)
    Validation.check(pdu, **context).map(&:name)
  end

  def init(**cs)
    { type: :initialization, message_id: 3, common_session: { receiver_ldp_id: '10.0.0.1:0' }.merge(cs) }
  end

  def mapping(fec = [{ prefix: '10.0.0.2/32' }]) = { type: :label_mapping, message_id: 6, fec: fec, label: 16 }
  def hello(**h) = { type: :hello, message_id: 1, common_hello: {} }.merge(h)

  def test_every_rule_has_a_test
    tested = public_methods.grep(/\Atest_/).map { _1.to_s.delete_prefix('test_').to_sym }
    assert_empty Validation::RULES.keys - tested
  end

  def test_frrs_pdus_have_no_finding
    Pcap.hellos(FIXTURE).each { assert_empty Validation.check(_1, transport: :udp) }
    Pcap.streams(FIXTURE).each_value do |s|
      Framer.new.then { |f| f << s }.each { assert_empty Validation.check(_1, sent_capabilities: %i[unrecognized_notification]) }
    end
  end

  def test_bad_version
    f = Validation.check(pdu(mapping, version: 2)).first
    assert_equal :bad_version, f.name
    assert_equal :close, f.action
    assert_equal :bad_protocol_version, f.status
    assert_true f.fatal?
    assert_equal [:bad_version], names(pdu(mapping, version: 1), version: 2)
  end

  def test_bad_pdu_length
    assert_equal [:bad_pdu_length], names(pdu(mapping, length: 13))
    assert_equal [:bad_pdu_length], names(pdu(mapping, length: 200)), 'more than came'
    assert_equal [:bad_pdu_length], names(pdu(mapping), max_pdu_length: 20)
    assert_equal [:bad_pdu_length], names(PDU.new(pdu(mapping).encode + "\x00".b)), 'an octet past it'
    assert_equal [:bad_pdu_length], names("\x00\x01".b)
  end

  # RFC 5036 3.5.1.2.1: discovery's malformed PDUs are silently
  # discarded, those too short for a header among them.
  def test_bad_pdu_length_of_a_short_datagram_is_discarded
    assert_equal [:discard], Validation.check("\x00\x01\x00".b, transport: :udp).map(&:action)
    assert_equal :discard, Validation.decide("\x00\x01\x00".b, transport: :udp)
    assert_equal :close, Validation.decide("\x00\x01\x00".b)
  end

  def test_bad_ldp_identifier
    assert_equal [:bad_ldp_identifier], names(pdu(mapping), peer: '10.0.0.3:0')
    assert_empty names(pdu(mapping), peer: ID)
  end

  def test_bad_message_length
    w = pdu(mapping).encode
    cut = names(PDU.new(w.byteslice(0, 2) + [w.bytesize - 7].pack('n') + w.byteslice(4, w.bytesize - 7)))
    assert_equal :bad_message_length, cut.first, 'the message goes past the PDU; its last TLV is cut too'
    m = Message::KeepAlive.new(message_id: 1, length: 2)
    assert_include names(pdu(m)), :bad_message_length
  end

  # RFC 5036 3.5.1.2.1: the length is checked whatever the type. An
  # unknown message with U set that runs past its PDU is fatal, not
  # ignored.
  def test_bad_message_length_of_an_unknown_message
    w = ['0001000e0a0000010000' '8f010020' '00000001'].pack('H*')
    f = Validation.check(w)
    assert_include f.map(&:name), :bad_message_length
    assert_equal :close, Validation.decide(w)
  end

  # RFC 5036 3.5.1.2.2: an unknown TLV with U set that runs past its
  # message is fatal, not dropped.
  def test_bad_tlv_length_of_an_unknown_tlv
    m = '0300000c' '00000002' '8f990010' 'aabbccdd'
    w = [format('0001%04x0a0000010000', 6 + (m.size / 2)) + m].pack('H*')
    assert_equal 0, PDU.new(w).messages.first.trailer.bytesize
    assert_include names(PDU.new(w)), :bad_tlv_length
    assert_equal :close, Validation.decide(w)
  end

  def test_bad_tlv_length
    assert_equal [:bad_tlv_length], names(pdu(mapping.merge(label: { label: 16, length: 5 })))
    assert_equal [:bad_tlv_length], names(pdu({ type: :keepalive, message_id: 1, trailer: "\x01".b }))
  end

  def test_malformed_tlv
    f = Validation.check(pdu(mapping.merge(label: { raw: "\x01".b }))).first
    assert_equal [:malformed_tlv, :close, :malformed_tlv_value], [f.name, f.action, f.status]
    assert_equal 6, f.message_id
    assert_equal 0x400, f.message_type
    assert_equal [:malformed_tlv], names(pdu(mapping([{ type: 2, value: "\x00\x01\x20".b }])))
  end

  # RFC 5036 3.4.1: a prefix longer than its family's address. The
  # octets are kept for the round trip; the receive check finds it.
  def test_malformed_tlv_for_a_prefix_too_long_for_its_family
    wide = pdu(mapping([{ type: :prefix, family: 1, prefix_length: 33, octets: "\x0a\x00\x00\x01\x80".b }]))
    assert_equal wide.encode, PDU.new(wide.encode).encode
    assert_equal [:malformed_tlv], names(wide)
    assert_equal :close, Validation.decide(wide)
    assert_empty names(pdu(mapping([{ prefix: '10.0.0.0/32' }])))
  end

  def test_unknown_tlv
    clear = Validation.check(pdu(mapping.merge(optional: [{ type: 0x3f00, value: '' }]))).first
    assert_equal [:unknown_tlv, :notify, :unknown_tlv], [clear.name, clear.action, clear.status]
    set = Validation.check(pdu(mapping.merge(optional: [{ type: 0x3f00, value: '', u: true }]))).first
    assert_equal :ignore_tlv, set.action
  end

  def test_unknown_message
    assert_equal :notify, Validation.check(pdu({ type: 0x3f00, value: "\0\0\0\1".b })).first.action
    assert_equal :ignore_message, Validation.check(pdu({ type: 0x3f00, u: true, value: "\0\0\0\1".b })).first.action
  end

  def test_missing_parameter
    f = Validation.check(pdu({ type: :label_mapping, message_id: 6, fec: [] })).first
    assert_equal [:missing_parameter, :notify, :missing_message_parameters], [f.name, f.action, f.status]
    assert_match(/Generic Label/, f.reason)
    assert_equal [:missing_parameter], names(pdu({ type: :hello, message_id: 1 }))
  end

  def test_no_hello
    assert_equal [:no_hello], names(pdu(init), adjacencies: ['10.0.0.9:0'])
    assert_empty names(pdu(init), adjacencies: [ID])
  end

  def test_bad_keepalive_time
    assert_equal [:bad_keepalive_time], names(pdu(init(keepalive_time: 0)))
  end

  def test_on_demand_proposed
    f = Validation.check(pdu(init(downstream_on_demand: true))).first
    assert_equal [:on_demand_proposed, :record], [f.name, f.action]
    assert_equal :record, Validation.decide(pdu(init(downstream_on_demand: true))), 'recorded; the session comes up'
  end

  def test_advertisement_mode
    # 3.5.3: on an ordinary link the two proposals resolve to Downstream
    # Unsolicited, so a peer that accepts only on Demand rejects it.
    assert_equal %i[on_demand_proposed advertisement_mode],
                 names(pdu(init(downstream_on_demand: true)), acceptable_modes: [:downstream_on_demand])
    assert_equal [:on_demand_proposed],
                 names(pdu(init(downstream_on_demand: true)), local_mode: :downstream_on_demand,
                                                              acceptable_modes: [:downstream_on_demand])
  end

  def test_max_pdu_length
    assert_equal [:max_pdu_length], names(pdu(init(max_pdu_length: 1000)), min_pdu_length: 2000)
    assert_empty names(pdu(init(max_pdu_length: 255)), min_pdu_length: 4096), '255 or less is 4096'
  end

  def test_out_of_state
    assert_equal [:out_of_state], names(pdu(mapping), state: :openrec)
    assert_equal [:out_of_state], names(pdu({ type: :keepalive, message_id: 1 }), state: :opensent)
    assert_empty names(pdu({ type: :keepalive, message_id: 1 }), state: :openrec)
    assert_empty names(pdu(init), state: :initialized)
    assert_empty names(pdu({ type: :notification, status: { code: :shutdown } }), state: :opensent)
    assert_equal :shutdown, Validation.check(pdu(mapping), state: :initialized).first.status
  end

  def test_out_of_state_for_one_message
    ka = Message.new(type: :keepalive, message_id: 7)
    f = Validation.check_message_state(ka, :opensent)
    assert_equal [:out_of_state], f.map(&:name)
    assert_equal 7, f.first.message_id
    assert_empty Validation.check_message_state(ka, :openrec)
  end

  def test_pvlim_without_loop_detection
    assert_equal [:pvlim_without_loop_detection], names(pdu(init(pv_limit: 3)))
    assert_empty names(pdu(init(pv_limit: 3, loop_detection: true)))
  end

  def test_wildcard_not_alone
    assert_equal %i[wildcard_not_alone several_fec_elements],
                 names(pdu({ type: :label_withdraw, fec: [{ wildcard: true }, { prefix: '10.0.0.2/32' }] }))
  end

  def test_several_fec_elements
    two = [{ prefix: '10.0.0.1/32' }, { prefix: '10.0.0.2/32' }]
    assert_equal [:several_fec_elements], names(pdu({ type: :label_withdraw, fec: two }))
    assert_empty names(pdu(mapping(two))), 'allowed in a Label Mapping'
  end

  def test_unknown_fec
    f = Validation.check(pdu(mapping([{ type: 0x80, value: "\x01".b }]))).first
    assert_equal [:unknown_fec, :notify, :unknown_fec], [f.name, f.action, f.status]
  end

  def test_unsupported_family
    assert_equal [:unsupported_family], names(pdu(mapping([{ prefix: 'fd00::1/128' }])))
    assert_empty names(pdu(mapping([{ prefix: 'fd00::1/128' }])), families: [1, 2])
    assert_equal [:unsupported_family], names(pdu({ type: :address, address_list: ['fd00::1'] }))
    assert_equal [:unsupported_family], names(pdu({ type: :address, address_list: { raw: "\x00\x09\x01\x02".b } }))
    assert_equal [:unsupported_family],
                 names(pdu({ type: :notification, status: { code: :end_of_lib }, fec: [{ typed_wildcard: :prefix, family: 2 }] }))
  end

  def test_two_transport_addresses
    f = Validation.check(pdu(hello(transport_address: '10.0.0.1', transport_address_v6: 'fd00::1')), transport: :udp).first
    assert_equal [:two_transport_addresses, :use_first], [f.name, f.action]
  end

  def test_end_of_lib_unasked
    eol = pdu({ type: :notification, status: { code: :end_of_lib }, fec: [{ typed_wildcard: :prefix, family: 1 }] })
    assert_equal [:end_of_lib_unasked], names(eol, sent_capabilities: [:dynamic_announcement])
    assert_empty names(eol, sent_capabilities: [:unrecognized_notification])
  end

  def test_gtsm_ttl
    assert_equal [:gtsm_ttl], names(pdu(mapping), ttl: 254, gtsm: true)
    assert_empty names(pdu(mapping), ttl: 254)
    assert_equal :drop, Validation.decide(pdu(mapping), ttl: 1, gtsm: true)
  end

  def test_hello_without_password
    assert_equal [:hello_without_password], names(pdu(hello), transport: :udp, no_password: true)
  end

  def test_a_malformed_hello_is_discarded_silently
    f = Validation.check(pdu(hello(common_hello: { raw: "\x01".b })), transport: :udp).first
    assert_equal [:malformed_tlv, :discard], [f.name, f.action]
  end

  def test_decide_takes_the_strongest_action
    assert_equal :accept, Validation.decide(pdu(mapping))
    assert_equal :close, Validation.decide(pdu(mapping.merge(label: { raw: "\x01".b }), version: 2))
    assert_raise(ArgumentError) { Validation.decide(pdu(mapping), policy: :raw) }
  end

  def test_the_policies
    withdraw = pdu({ type: :label_withdraw, fec: [{ prefix: '10.0.0.1/32' }, { prefix: '10.0.0.2/32' }] })
    assert_equal :record, Validation.decide(withdraw, policy: :rfc)
    assert_equal :record, Validation.decide(withdraw, policy: :lenient), ':lenient acts as :rfc'
    assert_equal :ignore_message, Validation.decide(withdraw, policy: :strict), 'the RFC leaves it open'
    # The RFC fixes Downstream Unsolicited: :strict does not escalate it.
    assert_equal :record, Validation.decide(pdu(init(downstream_on_demand: true)), policy: :strict)
  end
end
