#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of LDP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'ldp4r'
require 'ldp/capture/field'

class Field_Test < Test::Unit::TestCase
  include LDP

  def test_keys_with_no_value_are_left_out
    assert_equal({ name: 'x', offset: 1, length: 2 }, Capture.field('x', 1, 2))
    assert_equal({ name: 'x', offset: 1, length: 2, value: 0, show: 's', mask: 3, pdu: true, children: [{}] },
                 Capture.field('x', 1, 2, 0, 's', mask: 3, pdu: true, children: [{}]))
    assert_equal 'ab01', Capture.hex("\xab\x01".b)
  end
end
