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
require 'ldp/message'

class Message_Test < Test::Unit::TestCase
  include LDP

  MAPPING = ['0400001800000006' '01000008020001200a000001' '0200000400000010'].pack('H*')

  def test_four_ways_in_give_the_same_message
    a = Message::LabelMapping.new(message_id: 6, fec: [{ prefix: '10.0.0.1/32' }], label: 16)
    b = Message.new({ type: :label_mapping, message_id: 6, fec: [{ prefix: '10.0.0.1/32' }], label: 16 })
    c = Message.new(MAPPING)
    d = Message.new(c)
    [a, b, c, d].each { assert_equal MAPPING, _1.encode }
    assert_instance_of Message::LabelMapping, c
  end

  def test_named_tlvs_have_readers
    m = Message.new(MAPPING)
    assert_equal 16, m.label.label
    assert_equal '10.0.0.1/32', m.fec.fec.first.prefix
  end

  def test_a_named_tlv_takes_a_hash
    m = Message::LabelMapping.new(fec: [], label: { label: 16, u: true })
    assert_true m.label.u?
    assert_equal({ type: :label_mapping, message_id: 0, fec: [], label: { label: 16, u: true } }, Message.new(m.encode).to_hash)
  end

  def test_tlvs_out_of_order_come_back_as_they_were
    m = Message::LabelMapping.new(message_id: 1, tlvs: [{ type: :generic_label, label: 16 }, { type: :fec, fec: [] }])
    h = Message.new(m.encode).to_hash
    assert_equal({ type: :label_mapping, message_id: 1, label: 16, optional: [{ type: :fec, fec: [] }] }, h)
    assert_equal m.encode, Message.new(h).encode
    twice = Message::LabelMapping.new(tlvs: [{ type: :fec, fec: [] }, { type: :fec, fec: [] }, { type: :generic_label, label: 1 }])
    assert_equal twice.encode, Message.new(Message.new(twice.encode).to_hash).encode
    assert_raise(ArgumentError) { Message::LabelMapping.new(tlvs: [], label: 3) }
  end

  def test_a_missing_mandatory_tlv_is_left_out
    m = Message::LabelMapping.new(message_id: 1, fec: [])
    assert_equal 1, m.tlvs.size
    assert_nil m.label
  end

  def test_tlvs_after_the_named_ones_are_optional
    m = Message::Hello.new(common_hello: {}, configuration_sequence: 1, optional: [{ type: 0x3e00, value: '' }])
    h = Message.new(m.encode).to_hash
    assert_equal [{ type: 0x3e00, value: '' }], h[:optional]
  end

  def test_the_u_bit_a_lying_length_and_a_trailer
    m = Message::KeepAlive.new(message_id: 4, u: true, length: 9, trailer: "\x01\x02".b)
    assert_equal '8201000900000004' + '0102', m.to_shex
    assert_equal({ type: :keepalive, message_id: 4, u: true, length: 9, trailer: "\x01\x02".b }, Message.new(m.encode).to_hash)
  end

  def test_a_message_longer_than_what_came_keeps_its_length
    cut = MAPPING.byteslice(0, 20)
    m = Message.new(cut)
    assert_equal 0x18, m.length
    assert_equal cut, m.encode
  end

  def test_an_unknown_message_keeps_every_octet
    octets = ['3e00000600000009aabb'].pack('H*')
    m = Message.new(octets)
    assert_instance_of Message::Unknown, m
    assert_equal 9, m.message_id
    assert_equal({ type: 0x3e00, value: "\x00\x00\x00\x09\xaa\xbb".b }, m.to_hash)
    assert_equal octets, Message.new(m.to_hash).encode
    assert_equal 'Unknown Message (0x3e00), length: 6', m.to_s
  end

  def test_to_s_is_tcpdumps_line
    assert_equal 'Label Mapping Message (0x0400), length: 24, Message ID: 0x00000006', Message.new(MAPPING).to_s
  end

  def test_unknown_fields_are_refused_by_name
    e = assert_raise(ArgumentError) { Message::KeepAlive.new(lable: 1) }
    assert_match(/lable/, e.message)
  end
end
