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
require 'ipaddr'
require 'ldp/pdu'
require 'ldp/lsr'

module LDP
  module Daemon
    # ldp4rd's sockets (routescope docs/design/ldp.md, "The daemon"):
    #
    # - a UDP socket per interface on port 646, bound to the device and
    #   joined to 224.0.0.2, all routers on this subnet (RFC 5036 2.4.1).
    #   Hellos go with TTL 1 (RFC 6720 2.2); the TTL of each Hello read
    #   comes with it, for GTSM in step 6;
    # - one TCP listener on the transport address, port 646, and a
    #   connection from it for each session we open (2.5.2).
    #
    # Reader threads only push what they read; everything else runs on the
    # Runner's thread, which calls act with the Lsr's socket actions.
    #
    #   [:hello, interface, source, octets, ttl]
    #   [:connected, address, socket]   [:failed, address, reason]
    #   [:accepted, address, socket]    [:bytes, address, octets, socket]
    #   [:closed, address, socket]
    class Io
      GROUP = '224.0.0.2'
      CONNECT_TIMEOUT = 10

      def initialize(interfaces:, transport_address:, push:, logger: ->(_l, _m) {}, port: PDU::PORT)
        @interfaces = interfaces
        @transport = transport_address
        @push = push
        @log = logger
        @port = port
        @udp = {}
        @conns = {}
        @threads = []
      end

      def start
        @interfaces.each { |name, address| @udp[name] = udp(name, address) }
        @server = TCPServer.new(@transport, @port)
        @threads << Thread.new { accept_loop }
        self
      end

      def close
        @threads.each(&:kill)
        (@udp.values + @conns.values + [@server]).compact.each { _1.close unless _1.closed? }
        @conns.clear
      end

      # Called on the Runner's thread with the Lsr's socket actions.
      def act(actions)
        actions.each do |a|
          case a
          when Lsr::SendHello then hello(a)
          when Lsr::Connect then connect(a.address)
          when Lsr::Send then write(a.address, a.pdu.encode)
          when Lsr::Close then @conns.delete(a.address)&.close
          end
        end
      end

      # Called on the Runner's thread for :connected and :accepted, so a
      # connection is ours only once the Lsr hears of it.
      def adopt(address, sock)
        old = @conns[address]
        old.close if old && !old.equal?(sock) && !old.closed?
        @conns[address] = sock
        @threads << Thread.new { read_loop(address, sock) }
      end

      # Whether a :closed is about the connection we hold, not one
      # replaced since.
      def current?(address, sock) = @conns[address].equal?(sock)

      def drop(address) = @conns.delete(address)

      private

      def udp(name, address)
        s = Socket.new(:INET, :DGRAM)
        s.setsockopt(:SOCKET, :REUSEADDR, true)
        s.setsockopt(:SOCKET, :BINDTODEVICE, name)
        s.bind(Addrinfo.udp('0.0.0.0', @port))
        s.setsockopt(:IP, :ADD_MEMBERSHIP, IPAddr.new(GROUP).hton + IPAddr.new(address).hton)
        s.setsockopt(:IP, :MULTICAST_IF, IPAddr.new(address).hton)
        s.setsockopt(:IP, :MULTICAST_TTL, [1].pack('C'))
        s.setsockopt(:IP, :MULTICAST_LOOP, [0].pack('C'))
        s.setsockopt(:IP, :RECVTTL, true)
        @threads << Thread.new { hello_loop(name, address, s) }
        s
      end

      def hello_loop(name, address, sock)
        loop do
          octets, from, _flags, *anc = sock.recvmsg(9000)
          next if from.ip_address == address

          ttl = anc.find { _1.cmsg_is?(:IP, :TTL) }&.data&.unpack1('L')
          @push.call([:hello, name, from.ip_address, octets, ttl])
        end
      rescue IOError, SystemCallError
        nil
      end

      def hello(a)
        @udp[a.interface]&.send(a.pdu.encode, 0, Addrinfo.udp(GROUP, @port))
      rescue SystemCallError => e
        @log.call(:warn, "hello on #{a.interface}: #{e.message}")
      end

      def connect(address)
        @threads << Thread.new do
          s = Socket.tcp(address, @port, @transport, nil, connect_timeout: CONNECT_TIMEOUT)
          @push.call([:connected, address, s])
        rescue SystemCallError, IOError => e
          @push.call([:failed, address, e.message])
        end
      end

      def write(address, octets)
        @conns[address]&.write(octets)
      rescue IOError, SystemCallError => e
        @log.call(:warn, "send to #{address}: #{e.message}")
      end

      def accept_loop
        loop do
          c = @server.accept
          @push.call([:accepted, c.remote_address.ip_address, c])
        end
      rescue IOError, SystemCallError
        nil
      end

      def read_loop(address, sock)
        loop { @push.call([:bytes, address, sock.readpartial(65_536), sock]) }
      rescue EOFError, IOError, SystemCallError
        @push.call([:closed, address, sock])
      end
    end
  end
end
