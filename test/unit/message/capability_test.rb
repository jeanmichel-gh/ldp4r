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

class Message_Capability_Test < Test::Unit::TestCase
  include LDP

  def test_a_capability_message_of_rfc5561_4
    m = Message::Capability.new(message_id: 8, optional: [{ type: :typed_wildcard_capability, state: false }])
    assert_equal '0202000900000008' '850b000100', m.to_shex
    assert_equal m.to_hash, Message.new(m.encode).to_hash
  end
end
