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

class Message_Discovery_Test < Test::Unit::TestCase
  include LDP

  def test_frrs_hello
    # FRR 10.7.1's Link Hello, test/fixtures/frr-frr.pcap.
    octets = ['0100001c00000001' '04000004000f2000' '040100040a4d000b' '0402000400000007'].pack('H*')
    m = Message.new(octets)
    assert_equal({ type: :hello, message_id: 1, common_hello: { gtsm: true }, transport_address: '10.77.0.11',
                   configuration_sequence: 7 }, m.to_hash)
    assert_equal octets, Message.new(m.to_hash).encode
    assert_equal '10.77.0.11', m.transport_address.address
  end
end
