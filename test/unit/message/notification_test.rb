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
