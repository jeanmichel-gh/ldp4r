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
require 'ldp/daemon/protect'

module LDP
  module Daemon
    # ldp4rd's sockets (routescope docs/design/ldp.md, "The daemon"):
    #
    # - a UDP socket per interface on port 646, bound to the device and
    #   joined to 224.0.0.2, all routers on this subnet (RFC 5036 2.4.1).
    #   Hellos go with TTL 1 (RFC 6720 2.2); the TTL of each Hello read
    #   comes with it;
    # - with targeted:, a UDP socket on the transport address, port 646,
    #   no device: Targeted Hellos go from it, unicast (2.4.2), and come
    #   to it, pushed with no interface. One the kernel gives an
    #   interface's socket instead is a Targeted Hello all the same: the
    #   Lsr reads T;
    # - one TCP listener on the transport address, port 646, and a
    #   connection from it for each session we open (2.5.2);
    # - each session's protection, from the Lsr's Secure (Protect): its
    #   MD5 key on the listener and on the socket we dial, before the
    #   SYN; with GTSM, TTL 255 out and a minimum of 255 in, on the
    #   socket we dial before connect and on the one accepted before it
    #   is read.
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

      # What ldp4r-sim sends that an Lsr never would: octets as given on
      # a session, and a Hello to any address with any TTL.
      Raw = Struct.new(:address, :octets)
      # The TTL the session's segments go with from now.
      SetTtl = Struct.new(:address, :ttl)
      RawHello = Struct.new(:interface, :to, :octets, :ttl)
      # A connection of its own from source, the octets written, and what
      # comes back until the peer closes it or PROBE_WAIT passes. The
      # answer, and whether the peer closed it, go to the core's
      # probe_read on the Runner's thread.
      Probe = Struct.new(:address, :source, :octets)
      PROBE_WAIT = 5

      # device:   bind each UDP socket to its interface. It needs root;
      #           ldp4r-sim's unprivileged test turns it off.
      # hello_to: where Hellos go: 224.0.0.2, or a unicast address. To
      #           a unicast address, the UDP socket is bound to the
      #           interface's address and joins no group.
      # targeted: open the socket for Targeted Hellos.
      def initialize(interfaces:, transport_address:, push:, logger: ->(_l, _m) {}, port: PDU::PORT, device: true,
                     hello_to: GROUP, targeted: false)
        @interfaces = interfaces
        @transport = transport_address
        @push = push
        @log = logger
        @port = port
        @device = device
        @hello_to = hello_to
        @targeted = targeted
        @multicast = IPAddr.new('224.0.0.0/4').include?(IPAddr.new(hello_to))
        @udp = {}
        @conns = {}
        @threads = []
        # address => Lsr::Secure, read by the accept thread too.
        @secure = {}
        @lock = Mutex.new
      end

      def start
        @interfaces.each { |name, address| @udp[name] = udp(name, address) }
        @targeted_udp = targeted_udp if @targeted
        @server = TCPServer.new(@transport, @port)
        @threads << Thread.new { accept_loop }
        self
      end

      def close
        @threads.each(&:kill)
        (@udp.values + @conns.values + [@server, @targeted_udp]).compact.each { _1.close unless _1.closed? }
        @conns.clear
      end

      # Called on the Runner's thread with the Lsr's socket actions.
      def act(actions)
        actions.each do |a|
          case a
          when Lsr::SendHello then hello(a)
          when Lsr::SendTargetedHello then targeted_hello(a)
          when Lsr::Secure then secure(a)
          when Lsr::Connect then connect(a.address)
          when Lsr::Send then write(a.address, a.pdu.encode)
          when Lsr::Close then @conns.delete(a.address)&.close
          when Raw then write(a.address, a.octets)
          when SetTtl then @conns[a.address]&.then { Protect.ttl(_1, a.ttl) }
          when RawHello then raw_hello(a)
          when Probe then probe(a)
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

      # A connection not adopted: a duplicate.
      def refuse(sock)
        sock.close unless sock.closed?
      rescue IOError, SystemCallError
        nil
      end

      def drop(address) = @conns.delete(address)

      private

      def udp(name, address)
        s = Socket.new(:INET, :DGRAM)
        s.setsockopt(:SOCKET, :REUSEADDR, true)
        s.setsockopt(:SOCKET, :BINDTODEVICE, name) if @device
        if @multicast
          s.bind(Addrinfo.udp('0.0.0.0', @port))
          s.setsockopt(:IP, :ADD_MEMBERSHIP, IPAddr.new(GROUP).hton + IPAddr.new(address).hton)
          s.setsockopt(:IP, :MULTICAST_IF, IPAddr.new(address).hton)
          s.setsockopt(:IP, :MULTICAST_TTL, [1].pack('C'))
          s.setsockopt(:IP, :MULTICAST_LOOP, [0].pack('C'))
        else
          s.bind(Addrinfo.udp(address, @port))
          s.setsockopt(:IP, :TTL, 1)
        end
        s.setsockopt(:IP, :RECVTTL, true)
        @threads << Thread.new { hello_loop(name, address, s) }
        s
      end

      def targeted_udp
        s = Socket.new(:INET, :DGRAM)
        s.setsockopt(:SOCKET, :REUSEADDR, true)
        s.bind(Addrinfo.udp(@transport, @port))
        s.setsockopt(:IP, :RECVTTL, true)
        @threads << Thread.new { hello_loop(nil, @transport, s) }
        s
      end

      def targeted_hello(a)
        if @targeted_udp.nil?
          @log.call(:warn, "targeted hello to #{a.address}: no socket for it (Io's targeted:)")
          return
        end

        @targeted_udp.send(a.pdu.encode, 0, Addrinfo.udp(a.address, @port))
      rescue SystemCallError => e
        @log.call(:warn, "targeted hello to #{a.address}: #{e.message}")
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
        @udp[a.interface]&.send(a.pdu.encode, 0, Addrinfo.udp(@hello_to, @port))
      rescue SystemCallError => e
        @log.call(:warn, "hello on #{a.interface}: #{e.message}")
      end

      # From a socket of its own on the interface's address, so its TTL
      # is this Hello's alone.
      def raw_hello(a)
        address = @interfaces.fetch(a.interface)
        s = Socket.new(:INET, :DGRAM)
        s.setsockopt(:SOCKET, :BINDTODEVICE, a.interface) if @device
        s.bind(Addrinfo.udp(address, 0))
        s.setsockopt(:IP, :TTL, a.ttl)
        s.setsockopt(:IP, :MULTICAST_TTL, [a.ttl].pack('C'))
        s.setsockopt(:IP, :MULTICAST_IF, IPAddr.new(address).hton)
        s.send(a.octets, 0, Addrinfo.udp(a.to || @hello_to, @port))
      rescue SystemCallError => e
        @log.call(:warn, "hello on #{a.interface}: #{e.message}")
      ensure
        s&.close
      end

      # The listener holds the key of every peer that has one, and sends
      # at 255 once any peer has GTSM, so the SYN-ACK passes its minimum.
      def secure(a)
        old = @lock.synchronize { @secure.fetch(a.address, nil).tap { @secure[a.address] = a } }
        Protect.md5(@server, a.address, a.password) if @server && (a.password || old&.password)
        Protect.gtsm(@server, nil) if @server && a.min_ttl
        # A connection accepted before the Secure came: from now on. GTSM
        # ended (a peer left with a Targeted adjacency only): off. The
        # listener keeps TTL 255, which only raises a SYN-ACK's.
        conn = @conns[a.address]
        if conn && a.min_ttl
          Protect.gtsm(conn, a.min_ttl)
        elsif conn && old&.min_ttl
          Protect.off(conn)
        end
      rescue SystemCallError => e
        @log.call(:warn, "secure #{a.address}: #{e.message}")
      end

      def secured(address) = @lock.synchronize { @secure[address] }

      # Socket.tcp sets no option before connect; the key and the TTL must
      # be there for the SYN.
      def connect(address)
        sec = secured(address)
        @threads << Thread.new do
          s = Socket.new(:INET, :STREAM)
          s.bind(Addrinfo.tcp(@transport, 0))
          Protect.md5(s, address, sec.password) if sec&.password
          Protect.gtsm(s, sec.min_ttl) if sec&.min_ttl
          to = Addrinfo.tcp(address, @port)
          if s.connect_nonblock(to, exception: false) == :wait_writable
            raise Errno::ETIMEDOUT, "no answer in #{CONNECT_TIMEOUT} s" unless s.wait_writable(CONNECT_TIMEOUT)

            err = s.getsockopt(:SOCKET, :ERROR).int
            raise SystemCallError.new("connect to #{address}", err) unless err.zero?
          end
          @push.call([:connected, address, s])
        rescue SystemCallError, IOError => e
          s&.close
          @push.call([:failed, address, e.message])
        end
      end

      def write(address, octets)
        @conns[address]&.write(octets)
      rescue IOError, SystemCallError => e
        @log.call(:warn, "send to #{address}: #{e.message}")
      end

      def probe(a)
        @threads << Thread.new do
          got = String.new
          closed = false
          Socket.tcp(a.address, @port, a.source, nil, connect_timeout: CONNECT_TIMEOUT) do |s|
            s.write(a.octets)
            while s.wait_readable(PROBE_WAIT)
              got << s.readpartial(65_536)
            end
          rescue EOFError, IOError, SystemCallError
            closed = true
          end
          @push.call([:call, ->(core) { core.probe_read(a.address, got, closed: closed) }, Thread::Queue.new])
        rescue SystemCallError, IOError => e
          @log.call(:warn, "probe to #{a.address} from #{a.source}: #{e.message}")
        end
      end

      def accept_loop
        loop do
          c = @server.accept
          address = c.remote_address.ip_address
          # Before anything is read: RFC 6720 2.3 checks every segment.
          sec = secured(address)
          Protect.gtsm(c, sec.min_ttl) if sec&.min_ttl
          @push.call([:accepted, address, c])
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
