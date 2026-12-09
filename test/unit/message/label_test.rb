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

class Message_Label_Test < Test::Unit::TestCase
  include LDP

  def round_trip(m)
    back = Message.new(m.encode)
    assert_instance_of m.class, back
    assert_equal m.to_hash, back.to_hash
    assert_equal m.encode, Message.new(back.to_hash).encode
  end

  def test_each_label_message
    round_trip Message::LabelMapping.new(message_id: 1, fec: [{ prefix: '10.0.0.2/32' }], label: 3,
                                         label_request_message_id: 7, hop_count: 1, path_vector: ['10.0.0.1'])
    round_trip Message::LabelRequest.new(message_id: 2, fec: [{ prefix: '10.0.0.2/32' }], hop_count: 1)
    round_trip Message::LabelWithdraw.new(message_id: 3, fec: [{ wildcard: true }], label: 24_000)
    round_trip Message::LabelRelease.new(message_id: 4, fec: [{ prefix: '10.0.0.2/32' }], label: 24_000,
                                         status: { code: :loop_detected, u: true })
    round_trip Message::LabelAbortRequest.new(message_id: 5, fec: [{ prefix: '10.0.0.2/32' }], label_request_message_id: 2)
  end

  def test_the_types_of_3_7
    { Message::LabelMapping => 0x400, Message::LabelRequest => 0x401, Message::LabelWithdraw => 0x402,
      Message::LabelRelease => 0x403, Message::LabelAbortRequest => 0x404 }.each do |k, code|
      assert_equal code, k.code
    end
  end
end
