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

class TLV_Session_Test < Test::Unit::TestCase
  include LDP

  def test_frrs_common_session
    # FRR 10.7.1: version 1, KeepAlive 180, A and D clear, Max PDU 0.
    octets = ['0500000e000100b4000000000a0000010000'].pack('H*')
    t = TLV.new(octets)
    assert_equal({ type: :common_session, receiver_ldp_id: '10.0.0.1:0' }, t.to_hash)
    assert_equal octets, TLV::CommonSession.new(receiver_ldp_id: '10.0.0.1:0').encode
  end

  def test_every_field
    t = TLV::CommonSession.new(version: 2, keepalive_time: 0, downstream_on_demand: true, loop_detection: true,
                               reserved: 1, pv_limit: 9, max_pdu_length: 255, receiver_ldp_id: '1.2.3.4:5')
    assert_equal '0500000e00020000c109' + '00ff' + '010203040005', t.to_shex
    assert_equal t.to_hash, TLV.new(t.encode).to_hash
  end
end
