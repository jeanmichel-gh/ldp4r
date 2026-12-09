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
require_relative '../../support/ports'

# The tests' port: free for TCP and UDP, below the ephemeral range.
class TestPorts_Test < Test::Unit::TestCase
  def test_a_port_held_on_any_address_is_skipped
    tcp = TCPServer.new('127.0.0.1', 0)
    taken = tcp.addr[1]
    udp = Socket.new(:INET, :DGRAM)
    udp.bind(Addrinfo.udp('127.0.0.2', 0))
    udp_taken = udp.local_address.ip_port
    refute TestPorts.free?(taken), 'TCP on 127.0.0.1'
    refute TestPorts.free?(udp_taken), 'UDP on 127.0.0.2'
    free = TestPorts.free([taken, udp_taken, 20_001].each)
    assert_equal 20_001, free
  ensure
    tcp&.close
    udp&.close
  end

  def test_below_the_ephemeral_range
    low = File.read('/proc/sys/net/ipv4/ip_local_port_range').split.first.to_i
    20.times { assert_operator TestPorts.free, :<, low }
  end
end
