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

class TLV_Test < Test::Unit::TestCase
  include LDP

  def test_the_registry_finds_the_class_from_each_way_in
    assert_instance_of TLV::GenericLabel, TLV.new(type: :generic_label, label: 16)
    assert_instance_of TLV::GenericLabel, TLV.new(type: 0x0200, label: 16)
    assert_instance_of TLV::GenericLabel, TLV.new(['020000040000000f'].pack('H*'))
    assert_instance_of TLV::GenericLabel, TLV.new(TLV::GenericLabel.new(label: 1))
    assert_raise(ArgumentError) { TLV.new(type: :nothing) }
    assert_raise(ArgumentError) { TLV.new(label: 1) }
    assert_raise(ArgumentError) { TLV.new("\x02\x00".b) }
  end

  def test_u_and_f_bits_go_out_as_asked
    t = TLV::GenericLabel.new(label: 16, u: true, f: true)
    assert_equal 'c2000004', t.to_shex[0, 8]
    assert_equal({ type: :generic_label, label: 16, u: true, f: true }, t.to_hash)
    assert_equal t, TLV.new(t.encode)
  end

  def test_a_length_that_lies_goes_out_and_comes_back
    t = TLV::GenericLabel.new(label: 16, length: 9)
    assert_equal '020000090000' + '0010', t.to_shex
    back = TLV.new(t.encode)
    assert_equal 9, back.length
    assert_equal t.encode, back.encode
    assert_equal({ type: :generic_label, label: 16, length: 9 }, back.to_hash)
  end

  def test_a_value_its_class_cannot_read_is_kept_raw
    t = TLV.new(['0200000300000f'].pack('H*'))
    assert_true t.malformed?
    assert_equal({ type: :generic_label, raw: "\x00\x00\x0f".b }, t.to_hash)
    assert_equal '0200000300000f', t.to_shex
    assert_equal t, TLV.new(t.to_hash)
  end

  def test_an_unknown_tlv_keeps_its_type_bits_and_value
    t = TLV.new(['bf0000020102'].pack('H*'))
    assert_instance_of TLV::Unknown, t
    assert_equal 0x3f00, t.type
    assert_true t.u?
    assert_false t.f?
    assert_false t.malformed?
    assert_equal({ type: 0x3f00, value: "\x01\x02".b, u: true }, t.to_hash)
    assert_equal 'bf0000020102', TLV.new(t.to_hash).to_shex
  end

  def test_parse_all_keeps_what_is_not_a_tlv
    octets = ['02000004000000100201'].pack('H*')
    tlvs, rest = TLV.parse_all(octets)
    assert_equal 1, tlvs.size
    assert_equal "\x02\x01".b, rest
  end

  def test_a_constructor_does_not_consume_its_string
    octets = ['0200000400000010'].pack('H*')
    TLV.new(octets)
    assert_equal 8, octets.bytesize
  end

  def test_unknown_fields_are_refused_by_name
    e = assert_raise(ArgumentError) { TLV::GenericLabel.new(lable: 3) }
    assert_match(/lable/, e.message)
    assert_match(/known: label/, e.message)
  end

  def test_to_s_is_tcpdumps_line
    assert_equal 'Generic Label TLV (0x0200), length: 4', TLV::GenericLabel.new(label: 3).to_s
  end
end
