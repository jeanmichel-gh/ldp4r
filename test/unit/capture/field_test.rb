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
