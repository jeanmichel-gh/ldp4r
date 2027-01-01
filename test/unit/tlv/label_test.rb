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

class TLV_Label_Test < Test::Unit::TestCase
  include LDP

  def test_the_label_is_in_the_low_20_bits_as_frr_sends_it
    # FRR 10.7.1: label 16 is 00000010, implicit null 00000003.
    assert_equal '0200000400000010', TLV::GenericLabel.new(label: 16).to_shex
    assert_equal 3, TLV.new(['0200000400000003'].pack('H*')).label
    assert_equal 3, TLV::GenericLabel::IMPLICIT_NULL
  end

  def test_any_32_bit_label_goes_out
    assert_equal '0200000400100000', TLV::GenericLabel.new(label: 0x100000).to_shex
    assert_raise(ArgumentError) { TLV::GenericLabel.new(label: 0x1_0000_0000) }
  end

  def test_the_label_request_message_id
    t = TLV::LabelRequestMessageId.new(message_id: 42)
    assert_equal '060000040000002a', t.to_shex
    assert_equal({ type: :label_request_message_id, message_id: 42 }, TLV.new(t.encode).to_hash)
  end
end
