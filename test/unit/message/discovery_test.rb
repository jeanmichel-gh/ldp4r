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

class Message_Discovery_Test < Test::Unit::TestCase
  include LDP

  def test_frrs_hello
    # FRR 10.7.1's Link Hello, test/fixtures/frr-frr.pcap.
    octets = ['0100001c00000001' '04000004000f2000' '040100040a4d000b' '0402000400000007'].pack('H*')
    m = Message.new(octets)
    assert_equal({ type: :hello, message_id: 1, common_hello: { gtsm: true }, transport_address: '10.77.0.11',
                   configuration_sequence: 7 }, m.to_hash)
    assert_equal octets, Message.new(m.to_hash).encode
    assert_equal '10.77.0.11', m.transport_address.address
  end
end
