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

class Message_Notification_Test < Test::Unit::TestCase
  include LDP

  def test_a_shutdown
    m = Message::Notification.new(message_id: 9, status: { code: :shutdown })
    assert_equal '0001001200000009' '0300000a8000000a000000000000', m.to_shex
    assert_equal({ type: :notification, message_id: 9, status: { code: :shutdown } }, Message.new(m.encode).to_hash)
  end

  def test_an_end_of_lib_of_rfc5919
    # RFC 5919 4: a Status TLV with End-of-LIB, then a FEC TLV with the
    # Typed Wildcard FEC Element.
    m = Message::Notification.new(message_id: 1, status: { code: :end_of_lib },
                                  fec: [{ typed_wildcard: :prefix, family: 1 }])
    back = Message.new(m.encode)
    assert_equal :end_of_lib, back.status.code_name
    assert_equal 1, back.fec.fec.first.family
    assert_equal m.to_hash, back.to_hash
  end
end
