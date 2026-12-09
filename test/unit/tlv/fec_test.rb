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

class TLV_FEC_Test < Test::Unit::TestCase
  include LDP

  def test_frrs_fec_tlv
    # FRR 10.7.1's Label Mapping for 10.0.0.1/32 (test/fixtures/frr-frr.pcap).
    t = TLV.new(['01000008020001200a000001'].pack('H*'))
    assert_instance_of TLV::FEC, t
    assert_equal({ type: :fec, fec: [{ prefix: '10.0.0.1/32' }] }, t.to_hash)
    assert_equal '01000008020001200a000001', TLV::FEC.new(fec: [{ prefix: '10.0.0.1/32' }]).to_shex
    assert_equal [{ prefix: '10.0.0.1/32' }], t.short
  end

  def test_several_elements_and_none
    t = TLV::FEC.new(fec: [{ prefix: '10.0.0.1/32' }, { prefix: '10.0.0.2/32' }])
    assert_equal 2, TLV.new(t.encode).fec.size
    assert_equal '01000000', TLV::FEC.new(fec: []).to_shex
  end

  def test_a_cut_element_is_kept
    octets = ['01000006020001200a00'].pack('H*')
    t = TLV.new(octets)
    assert_false t.malformed?, 'the TLV reads; its element is FEC::Unknown'
    assert_instance_of FEC::Unknown, t.fec.first
    assert_equal octets, t.encode
  end
end
