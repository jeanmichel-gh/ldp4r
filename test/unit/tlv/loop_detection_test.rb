#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of LDP4R.
# SPDX-License-Identifier: BSD-2-Clause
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
