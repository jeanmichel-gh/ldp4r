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
