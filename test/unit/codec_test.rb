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
require 'ldp4r'

class Codec_Test < Test::Unit::TestCase
  include LDP

  def test_an_ldp_identifier_both_ways
    octets = Codec.ldp_id_octets('10.0.0.1:0')
    assert_equal ['0a0000010000'].pack('H*'), octets
    assert_equal '10.0.0.1:0', Codec.ldp_id_text(octets)
    assert_equal '10.0.0.1:7', Codec.ldp_id_text(Codec.ldp_id_octets('10.0.0.1:7'))
    assert_equal '10.0.0.1:0', Codec.field('id', '10.0.0.1', :ldp_id), 'the label space defaults to 0'
  end

  def test_what_cannot_be_represented_is_refused
    assert_raise(ArgumentError) { Codec.ldp_id_octets('10.0.0.1:65536') }
    assert_raise(ArgumentError) { Codec.ldp_id_octets('nowhere:0') }
    assert_raise(ArgumentError) { Codec.int('x', 256, 0xff) }
    assert_raise(ArgumentError) { Codec.int('x', -1, 0xff) }
    assert_raise(ArgumentError) { Codec.ipv4_octets('fd00::1') }
    assert_raise(ArgumentError) { Codec.field('x', '10.0.0.1', :ipv6) }
  end

  def test_addresses_and_families
    assert_equal '10.0.0.1', Codec.field('a', '10.0.0.1', :ipv4)
    assert_equal 'fd00::1', Codec.field('a', 'fd00:0::1', :ipv6)
    assert_equal 1, Codec.family_of('10.0.0.1')
    assert_equal 2, Codec.family_of('fd00::1')
  end

  # A length the codec computes must fit its field, or the wire would
  # carry it wrapped. An explicit length is sent as given.
  def test_a_computed_length_past_its_field_raises
    big = "x".b * 70_000
    cases = {
      'TLV' => -> { LDP::TLV.new(type: :returned_pdu, octets: big) },
      'Message' => -> { LDP::Message.new(type: :keepalive, message_id: 1, trailer: big) },
      'Unknown Message' => -> { LDP::Message.new(type: 0x3e00, value: big) },
      'PDU' => -> { LDP::PDU.new(ldp_id: '1.1.1.1:0', messages: [], trailer: big) },
      'Typed Wildcard' => -> { LDP::FEC::TypedWildcard.new(typed_wildcard: 2, info: 'x'.b * 256) }
    }
    cases.each do |name, build|
      e = assert_raise(ArgumentError, name) { build.().encode }
      assert_match(/past its field/, e.message, name)
    end
    assert_equal 255, LDP::FEC::TypedWildcard.new(typed_wildcard: 2, info: 'x'.b * 255).encode.getbyte(2)
    assert_equal 0xffff, LDP::TLV.new(type: :returned_pdu, octets: 'x'.b * 0xffff).length
  end

  def test_an_explicit_length_is_sent_as_given
    t = LDP::TLV.new(type: :returned_pdu, octets: 'x'.b * 70_000, length: 3)
    assert_equal 3, t.encode.unpack1('@2n')
    assert_equal 70_004, t.encode.bytesize
    p = LDP::PDU.new(ldp_id: '1.1.1.1:0', messages: [], trailer: 'x'.b * 70_000, length: 9)
    assert_equal 9, p.encode.unpack1('@2n')
  end

end
