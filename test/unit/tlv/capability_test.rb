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

class TLV_Capability_Test < Test::Unit::TestCase
  include LDP

  def test_the_three_frr_announces
    # FRR 10.7.1's Initialization: 8506 0001 80, 850b 0001 80, 8603 0001 80.
    { '8506000180' => :dynamic_announcement, '850b000180' => :typed_wildcard_capability,
      '8603000180' => :unrecognized_notification }.each do |hex, name|
      t = TLV.new([hex].pack('H*'))
      assert_equal({ type: name }, t.to_hash, hex)
      assert_true t.state?
      assert_equal hex, TLV.new(type: name).to_shex
    end
  end

  def test_withdrawn_with_data
    t = TLV::TypedWildcardCapability.new(state: false, data: "\x01".b)
    assert_equal '850b00020001', t.to_shex
    assert_equal({ type: :typed_wildcard_capability, state: false, data: "\x01".b }, TLV.new(t.encode).to_hash)
  end
end
