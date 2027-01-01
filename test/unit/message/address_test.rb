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

class Message_Address_Test < Test::Unit::TestCase
  include LDP

  def test_frrs_address_message
    octets = ['0300001200000005' '0101000a00010a4d000c0a000002'].pack('H*')
    m = Message.new(octets)
    assert_equal({ type: :address, message_id: 5, address_list: ['10.77.0.12', '10.0.0.2'] }, m.to_hash)
    assert_equal octets, Message::Address.new(message_id: 5, address_list: ['10.77.0.12', '10.0.0.2']).encode
  end

  def test_an_address_withdraw
    m = Message::AddressWithdraw.new(message_id: 2, address_list: ['10.0.0.2'])
    assert_equal '0301000e', m.to_shex[0, 8]
    assert_equal m.to_hash, Message.new(m.encode).to_hash
  end
end
