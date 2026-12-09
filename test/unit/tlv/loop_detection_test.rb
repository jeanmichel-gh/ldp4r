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

class TLV_LoopDetection_Test < Test::Unit::TestCase
  include LDP

  def test_hop_count
    t = TLV::HopCount.new(hop_count: 1)
    assert_equal '0103000101', t.to_shex
    assert_equal({ type: :hop_count, hop_count: 1 }, TLV.new(t.encode).to_hash)
  end

  def test_path_vector
    t = TLV::PathVector.new(lsr_ids: ['10.0.0.1', '10.0.0.2'])
    assert_equal '010400080a0000010a000002', t.to_shex
    assert_equal ['10.0.0.1', '10.0.0.2'], TLV.new(t.encode).lsr_ids
    assert_true TLV.new(['0104000301020' + '3'].pack('H*')).malformed?
  end
end
