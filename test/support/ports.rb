#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of LDP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'socket'

# A port for a test's sockets, TCP and UDP, on every loopback address.
#
# Below the kernel's ephemeral range (ip_local_port_range, 32768 on), so
# an outgoing connection's local port never takes it, and checked free
# on 0.0.0.0 for both protocols, so no address holds it either.
module TestPorts
  RANGE = (10_000...32_000)

  def self.free(candidates = Enumerator.new { |y| loop { y << rand(RANGE) } })
    candidates.lazy.first(200).each { return _1 if free?(_1) }
    raise 'no free port for the test'
  end

  def self.free?(port)
    [[:STREAM], [:DGRAM]].all? do |(type)|
      s = Socket.new(:INET, type)
      s.bind(Addrinfo.new(Socket.sockaddr_in(port, '0.0.0.0'), :INET, type))
      true
    rescue Errno::EADDRINUSE
      false
    ensure
      s&.close
    end
  end
end
