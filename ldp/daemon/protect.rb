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

module LDP
  module Daemon
    # TCP MD5 (RFC 5036 2.9.2, RFC 2385) and GTSM (RFC 6720 2.3, RFC
    # 5082 3) on a session's sockets, as bgp4rd's TcpAuth and Gtsm, for
    # IPv4. The kernel does both:
    #
    # - With a key for the peer's address (TCP_MD5SIG), every segment
    #   carries a digest, and a segment without one or with a wrong one
    #   is dropped with no answer, as 2.9.2 asks. A listener's key is
    #   the key of every connection it accepts from that address, from
    #   the SYN on; a dialling socket needs its key before connect.
    # - IP_TTL 255 is what a GTSM session sends with, and IP_MINTTL 255
    #   drops what arrives lower, counted as TCPMinTTLDrop in
    #   /proc/net/netstat. The SYN-ACK goes with the listener's TTL, so a
    #   listener with a GTSM peer sends at 255.
    #
    # bgp4rd measured these on Linux 7.0; test/unit/daemon/protect_test.rb
    # measures them again on the loopback, unprivileged.
    module Protect
      # From /usr/include/linux/tcp.h, where Ruby lacks it.
      TCP_MD5SIG = Socket.const_defined?(:TCP_MD5SIG) ? Socket::TCP_MD5SIG : 14
      MAX_KEY = 80
      TTL = 255

      module_function

      # Refuses a key the kernel cannot take: 1 to 80 octets.
      def check(key, who)
        return if key.is_a?(String) && key.bytesize.between?(1, MAX_KEY)

        raise ArgumentError, "#{who}: a password is 1 to #{MAX_KEY} octets"
      end

      # struct tcp_md5sig, 216 octets: the address in a 128 octet
      # sockaddr_storage, flags, prefix length, key length, ifindex, and
      # an 80 octet key. A key of nil, length 0, deletes the address's.
      def md5sig(address, key)
        key = key.to_s.b
        Socket.sockaddr_in(0, address).ljust(128, "\0") + [0, 0, key.bytesize, 0].pack('CCSl') + key.ljust(MAX_KEY, "\0")
      end

      def md5(sock, address, key)
        sock.setsockopt(Socket::IPPROTO_TCP, TCP_MD5SIG, md5sig(address, key))
        sock
      end

      # Send at 255; with min, drop what arrives below it.
      def gtsm(sock, min = TTL)
        sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_TTL, [TTL].pack('i'))
        sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_MINTTL, [min].pack('i')) if min
        sock
      end

      # What the session's segments go with from now: ldp4r-sim's TTL of
      # its own.
      # GTSM no more: no minimum, and the default TTL (IP_TTL -1, ip(7)).
      def off(sock)
        sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_MINTTL, [0].pack('i'))
        sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_TTL, [-1].pack('i'))
        sock
      end

      def ttl(sock, ttl)
        sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_TTL, [ttl].pack('i'))
        sock
      end
    end
  end
end
