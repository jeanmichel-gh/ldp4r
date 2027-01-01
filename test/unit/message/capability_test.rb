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

class Message_Capability_Test < Test::Unit::TestCase
  include LDP

  def test_a_capability_message_of_rfc5561_4
    m = Message::Capability.new(message_id: 8, optional: [{ type: :typed_wildcard_capability, state: false }])
    assert_equal '0202000900000008' '850b000100', m.to_shex
    assert_equal m.to_hash, Message.new(m.encode).to_hash
  end
end
