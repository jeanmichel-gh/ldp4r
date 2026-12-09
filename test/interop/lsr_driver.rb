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

# An LDP::Lsr on real sockets, for the interop tier: Hellos on one
# interface, the TCP session, and the routes it is given. It is not
# ldp4rd (step 4): no kernel routes are written, and it is driven by a
# test. It prints JSON lines: each action and event, and on "dump" the
# label base. On "stop" it shuts the sessions down and exits.
#
#   ruby -I. test/interop/lsr_driver.rb '{"iface":"ldp0","local":"10.88.0.3","lsr":"10.255.0.1","routes":[...]}'
#
# One thread owns the Lsr; the sockets' readers only queue what came.

require 'json'
require 'socket'
require 'ipaddr'
require 'ldp4r'
require 'ldp/runtime/clock'
require 'ldp/daemon/protect'

$stdout.sync = true
CONFIG = JSON.parse(ARGV.fetch(0))
IFACE = CONFIG.fetch('iface')
LOCAL = CONFIG.fetch('local')
# Hold our Hellos until the peer's is heard. A peer that hears ours
# first and dials before we have its adjacency gets No Hello (RFC 5036
# 2.5.3), then its backoff: the passive case waits for FRR's Hello.
HOLD_HELLOS = CONFIG.fetch('hold_hellos', false)
clock = LDP::Runtime::MonotonicClock.new
routes = CONFIG.fetch('routes', []).map do |r|
  LDP::Lsr::Route.new(prefix: r['prefix'], metric: r['metric'], protocol: r['protocol'],
                      next_hops: r['next_hops'].map { LDP::Lsr::NextHop.new(via: _1['via'], dev: _1['dev']) })
end
lsr = LDP::Lsr.new(lsr_id: CONFIG.fetch('lsr'), transport_address: LOCAL, interfaces: { IFACE => LOCAL },
                   addresses: [CONFIG.fetch('lsr')], control: CONFIG.fetch('control', 'independent').to_sym)

def say(h)
  puts JSON.generate(h)
end

inbox = Queue.new
udp = Socket.new(:INET, :DGRAM)
udp.setsockopt(:SOCKET, :REUSEADDR, true)
udp.setsockopt(:SOCKET, :BINDTODEVICE, IFACE)
udp.bind(Addrinfo.udp('0.0.0.0', LDP::PDU::PORT))
udp.setsockopt(:IP, :ADD_MEMBERSHIP, IPAddr.new('224.0.0.2').hton + IPAddr.new(LOCAL).hton)
udp.setsockopt(:IP, :MULTICAST_IF, IPAddr.new(LOCAL).hton)
udp.setsockopt(:IP, :MULTICAST_TTL, [1].pack('C'))
udp.setsockopt(:IP, :MULTICAST_LOOP, [0].pack('C'))
Thread.new do
  loop do
    octets, from = udp.recvfrom(9000)
    inbox << [:hello, from.ip_address, octets] unless from.ip_address == LOCAL
  end
end

conns = {}
# RFC 6720 2.3: the minimum TTL of each peer that agreed GTSM, from the
# Lsr's Secure, as ldp4rd's Io applies it.
min_ttl = {}
heard = false
held = nil
read_from = lambda do |address, sock|
  Thread.new do
    loop { inbox << [:bytes, address, sock.readpartial(65_536)] }
  rescue EOFError, IOError, SystemCallError
    inbox << [:closed, address, sock]
  end
end
server = TCPServer.new(LOCAL, LDP::PDU::PORT)
Thread.new do
  loop do
    c = server.accept
    inbox << [:accepted, c.remote_address.ip_address, c]
  end
end
Thread.new do
  $stdin.each_line { inbox << [:cmd, _1.strip] }
  inbox << [:cmd, 'stop']
end

act = lambda do |actions|
  actions.each do |a|
    say(action: a.class.name.split('::').last, text: a.to_s, **(a.is_a?(LDP::Lsr::Event) ? { kind: a.kind, data: a.data } : {}))
    case a
    when LDP::Lsr::SendHello
      if heard || !HOLD_HELLOS
        udp.send(a.pdu.encode, 0, Addrinfo.udp('224.0.0.2', LDP::PDU::PORT))
      else
        held = a.pdu
      end
    when LDP::Lsr::Secure
      min_ttl[a.address] = a.min_ttl
      # The listener's TTL is the SYN-ACK's: 255 once any peer has GTSM.
      LDP::Daemon::Protect.gtsm(server, nil) if a.min_ttl
      c = conns[a.address]
      a.min_ttl ? LDP::Daemon::Protect.gtsm(c, a.min_ttl) : LDP::Daemon::Protect.ttl(c, 64) if c
    when LDP::Lsr::Connect
      ttl = min_ttl[a.address]
      Thread.new do
        s = Socket.new(:INET, :STREAM)
        s.bind(Addrinfo.tcp(LOCAL, 0))
        LDP::Daemon::Protect.gtsm(s, ttl) if ttl
        s.connect(Addrinfo.tcp(a.address, LDP::PDU::PORT))
        inbox << [:connected, a.address, s]
      rescue SystemCallError => e
        inbox << [:failed, a.address, e.message]
      end
    when LDP::Lsr::Send
      conns[a.address]&.write(a.pdu.encode)
    when LDP::Lsr::Close
      conns.delete(a.address)&.close
    end
  end
end

act.(lsr.update_routes(routes, clock.now))
act.(lsr.start(clock.now))
loop do
  due = lsr.next_due
  wait = due ? [[due - clock.now, 0].max, 1.0].min : 1.0
  item = begin
    inbox.pop(timeout: wait)
  rescue ArgumentError
    inbox.pop
  end
  now = clock.now
  case item&.first
  when :hello
    first = !heard
    heard = true
    act.(lsr.receive_hello(IFACE, item[1], item[2], now))
    # Our first Hello goes at once, not at the next interval.
    udp.send(held.encode, 0, Addrinfo.udp('224.0.0.2', LDP::PDU::PORT)) if first && held
  when :connected
    conns[item[1]] = item[2]
    read_from.(item[1], item[2])
    act.(lsr.connected(item[1], now))
  when :failed then act.(lsr.closed(item[1], now))
  when :accepted
    LDP::Daemon::Protect.gtsm(item[2], min_ttl[item[1]]) if min_ttl[item[1]]
    conns[item[1]] = item[2]
    read_from.(item[1], item[2])
    act.(lsr.accepted(item[1], now))
  when :bytes then act.(lsr.receive(item[1], item[2], now))
  when :closed
    next unless conns[item[1]].equal?(item[2])

    conns.delete(item[1])
    act.(lsr.closed(item[1], now))
  when :cmd
    case item[1]
    when 'dump'
      say(dump: { sessions: lsr.sessions.transform_values(&:to_hash), bindings: lsr.bindings,
                  adjacencies: lsr.adjacencies.values,
                  label_routes: lsr.label_routes, overlays: lsr.overlays, labels: lsr.labels })
    when 'stop'
      act.(lsr.clear(now))
      say(stopped: true)
      exit 0
    end
  end
  act.(lsr.tick(now)) if lsr.next_due && lsr.next_due <= clock.now
end
