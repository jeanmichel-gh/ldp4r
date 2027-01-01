#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of LDP4R.
# SPDX-License-Identifier: BSD-2-Clause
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
