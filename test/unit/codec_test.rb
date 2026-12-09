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
require 'ldp/codec'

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
end
