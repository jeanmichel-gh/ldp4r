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

class TLV_AddressList_Test < Test::Unit::TestCase
  include LDP

  def test_frrs_address_list
    # FRR 10.7.1's Address message: IPv4, 10.77.0.11 and 10.0.0.1.
    octets = ['0101000a00010a4d000b0a000001'].pack('H*')
    t = TLV.new(octets)
    assert_equal({ type: :address_list, addresses: ['10.77.0.11', '10.0.0.1'] }, t.to_hash)
    assert_equal octets, TLV::AddressList.new(addresses: ['10.77.0.11', '10.0.0.1']).encode
  end

  def test_ipv6_and_a_family_given
    t = TLV::AddressList.new(addresses: ['fd00::1'])
    assert_equal 2, t.family
    assert_equal ['fd00::1'], TLV.new(t.encode).addresses
    lie = TLV::AddressList.new(family: 2, addresses: ['10.0.0.1'])
    assert_equal({ type: :address_list, addresses: ['10.0.0.1'], family: 2 }, lie.to_hash)
    assert_true TLV.new(lie.encode).malformed?, '4 octets are not an IPv6 address'
  end

  def test_an_unknown_family_is_kept_raw_with_its_number
    t = TLV.new(['0101000600090a000001'].pack('H*'))
    assert_true t.malformed?
    assert_equal 9, t.raw_family
  end
end
