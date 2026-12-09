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

class Message_Session_Test < Test::Unit::TestCase
  include LDP

  def test_frrs_initialization_with_its_three_capabilities
    octets = ['0200002500000003' '0500000e000100b4000000000a0000010000' '8506000180' '850b000180' '8603000180'].pack('H*')
    m = Message.new(octets)
    h = { type: :initialization, message_id: 3, common_session: { receiver_ldp_id: '10.0.0.1:0' },
          optional: [{ type: :dynamic_announcement }, { type: :typed_wildcard_capability },
                     { type: :unrecognized_notification }] }
    assert_equal h, m.to_hash
    assert_equal octets, Message.new(h).encode
  end

  def test_a_keepalive
    assert_equal '0201000400000004', Message::KeepAlive.new(message_id: 4).to_shex
    assert_equal 'Keepalive Message (0x0201), length: 4, Message ID: 0x00000004', Message::KeepAlive.new(message_id: 4).to_s
  end
end
