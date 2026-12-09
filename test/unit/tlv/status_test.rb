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

class TLV_Status_Test < Test::Unit::TestCase
  include LDP

  def test_shutdown_is_fatal_by_its_table
    t = TLV::Status.new(code: :shutdown)
    # 3.9: Shutdown, E 1, 0x0000000A.
    assert_equal '0300000a8000000a000000000000', t.to_shex
    assert_true t.fatal?
    assert_equal({ type: :status, code: :shutdown }, TLV.new(t.encode).to_hash)
  end

  def test_end_of_lib_and_unsupported_capability
    # RFC 5919 7 and RFC 5561 12.
    assert_equal 0x2f, TLV::Status.new(code: :end_of_lib).code
    assert_false TLV::Status.new(code: :end_of_lib).fatal?
    assert_equal 0x2e, TLV::Status.new(code: :unsupported_capability).code
  end

  def test_the_bits_can_lie
    t = TLV::Status.new(code: :shutdown, fatal: false, forward: true, message_id: 7, message_type: :initialization)
    assert_equal '4000000a', t.to_shex[8, 8]
    assert_true t.f?, "the TLV's F follows the code's"
    back = TLV.new(t.encode)
    assert_equal({ type: :status, code: :shutdown, fatal: false, forward: true, message_id: 7, message_type: 0x200 },
                 back.to_hash)
    assert_equal 99, TLV::Status.new(TLV::Status.new(code: 99).encode).code_name
  end

  def test_the_other_notification_tlvs
    assert_equal '0301000400000005', TLV::ExtendedStatus.new(code: 5).to_shex
    assert_equal({ type: :returned_pdu, octets: "\x00\x01".b }, TLV.new(TLV::ReturnedPdu.new(octets: "\x00\x01".b).encode).to_hash)
    assert_equal '03030001aa', TLV::ReturnedMessage.new(octets: "\xaa".b).to_shex
    assert_equal '83040000', TLV::ReturnedTlvs.new.to_shex, 'RFC 5561 8: U SHOULD be 1'
  end
end
