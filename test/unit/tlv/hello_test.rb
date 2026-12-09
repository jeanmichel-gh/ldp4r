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

class TLV_Hello_Test < Test::Unit::TestCase
  include LDP

  def test_frrs_common_hello_sets_g
    # FRR 10.7.1's Link Hello: hold 15, flags 0x2000.
    t = TLV.new(['04000004000f2000'].pack('H*'))
    assert_equal({ type: :common_hello, gtsm: true }, t.to_hash)
    assert_true t.gtsm?
    assert_false t.targeted?
    assert_equal 15, t.hold_time
  end

  def test_every_flag_and_the_reserved_bits
    t = TLV::CommonHello.new(hold_time: 45, targeted: true, request_targeted: true, reserved: 1)
    assert_equal '04000004002dc001', t.to_shex
    assert_equal t.to_hash, TLV.new(t.encode).to_hash
  end

  def test_transport_addresses_and_the_sequence
    assert_equal '040100040a4d000b', TLV::TransportAddress.new(address: '10.77.0.11').to_shex
    assert_equal '0402000400000007', TLV::ConfigurationSequence.new(sequence: 7).to_shex
    v6 = TLV::TransportAddressV6.new(address: 'fd00::1')
    assert_equal({ type: :transport_address_v6, address: 'fd00::1' }, TLV.new(v6.encode).to_hash)
  end
end
