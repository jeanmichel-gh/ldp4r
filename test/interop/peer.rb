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

# A scripted LDP peer on the codec alone, for the wire test: Hellos on
# UDP, then a session on TCP in the role RFC 5036 2.5.2 gives it, then
# its addresses, its label mappings and an End-of-LIB. Run in our
# network namespace:
#
#   ruby -I. test/interop/peer.rb CONFIG_JSON
#
# CONFIG_JSON: iface, local (our address and transport address), lsr
# (our LSR ID), mappings ([{prefix, label}]).
#
# It prints one JSON line per event on stdout: each PDU received, with
# its hash, its findings and whether its octets came back from the
# codec; each state; each PDU sent. It reads "stop" on stdin, then sends
# a Shutdown and closes. Time and sleep are allowed here: this is a test
# program, not the library.
require 'json'
require 'socket'
require 'ipaddr'
require 'ldp4r'

$stdout.sync = true
CONFIG = JSON.parse(ARGV.fetch(0))
LOCAL = CONFIG.fetch('local')
LDP_ID = "#{CONFIG.fetch('lsr')}:0"
CAPABILITIES = %i[dynamic_announcement typed_wildcard_capability unrecognized_notification].freeze

def say(h)
  puts JSON.generate(h)
end

def received(proto, octets, **context)
  pdu = LDP::PDU.new(octets)
  findings = LDP::Validation.check(pdu, transport: proto, **context).map(&:to_s)
  say(event: 'in', proto: proto, hex: octets.unpack1('H*'), pdu: pdu.to_hash, findings: findings,
      round_trip: pdu.encode == octets && LDP::PDU.new(pdu.to_hash).encode == octets)
  pdu
end

@message_id = 0
def next_id = (@message_id += 1)

def pdu(*messages)
  LDP::PDU.new(ldp_id: LDP_ID, messages: messages)
end

# Discovery, RFC 5036 2.4.1 and 3.5.2: a Link Hello to 224.0.0.2, port
# 646, TTL 1 (RFC 6720 2.2), out of our interface.
udp = Socket.new(:INET, :DGRAM)
udp.setsockopt(:SOCKET, :REUSEADDR, true)
udp.setsockopt(:SOCKET, :BINDTODEVICE, CONFIG.fetch('iface'))
udp.bind(Addrinfo.udp('0.0.0.0', LDP::PDU::PORT))
udp.setsockopt(:IP, :ADD_MEMBERSHIP, IPAddr.new('224.0.0.2').hton + IPAddr.new(LOCAL).hton)
udp.setsockopt(:IP, :MULTICAST_IF, IPAddr.new(LOCAL).hton)
udp.setsockopt(:IP, :MULTICAST_TTL, [1].pack('C'))
udp.setsockopt(:IP, :MULTICAST_LOOP, [0].pack('C'))
hello = pdu(type: :hello, message_id: next_id, common_hello: { hold_time: 15 }, transport_address: LOCAL)
Thread.new do
  loop do
    udp.send(hello.encode, 0, Addrinfo.udp('224.0.0.2', LDP::PDU::PORT))
    sleep 1
  end
end

peer = nil
peer_addr = nil
until peer
  octets, from = udp.recvfrom(9000)
  next if from.ip_address == LOCAL

  got = received(:udp, octets)
  h = got.messages.find { _1.is_a?(LDP::Message::Hello) } or next
  peer = got.ldp_id
  peer_addr = h.transport_address&.address || from.ip_address
end
Thread.new do
  loop do
    o, f = udp.recvfrom(9000)
    received(:udp, o) unless f.ip_address == LOCAL
  end
end

# RFC 5036 2.5.2: the higher transport address is active and connects.
active = IPAddr.new(LOCAL).to_i > IPAddr.new(peer_addr).to_i
say(event: 'state', state: 'discovered', peer: peer, peer_address: peer_addr, role: active ? 'active' : 'passive')
tcp = if active
        s = Socket.new(:INET, :STREAM)
        s.bind(Addrinfo.tcp(LOCAL, 0))
        s.connect(Addrinfo.tcp(peer_addr, LDP::PDU::PORT))
        s
      else
        server = TCPServer.new(LOCAL, LDP::PDU::PORT)
        c = server.accept
        server.close
        c
      end
say(event: 'state', state: 'connected')

send_pdu = lambda do |p|
  tcp.write(p.encode)
  say(event: 'out', pdu: p.to_hash)
end
init = pdu(type: :initialization, message_id: next_id, common_session: { keepalive_time: 180, receiver_ldp_id: peer },
           optional: CAPABILITIES.map { { type: _1 } })
framer = LDP::Framer.new
state = :initialized
# 2.5.3 and 2.5.4: the active side sends its Initialization first; the
# passive side answers one with its own and a KeepAlive.
if active
  send_pdu.(init)
  state = :opensent
end
inbox = Queue.new
Thread.new do
  loop do
    data = tcp.readpartial(65_536)
    (framer << data).each { inbox << _1 }
  rescue EOFError, IOError, Errno::ECONNRESET
    inbox << :closed
    break
  end
end
Thread.new do
  inbox << :stop if $stdin.gets.to_s.strip == 'stop'
end

keepalive_at = Time.now + 5
loop do
  item = begin
    inbox.pop(timeout: 1)
  rescue ArgumentError
    inbox.pop
  end
  case item
  when nil
    nil
  when :closed
    say(event: 'state', state: 'closed by peer')
    break
  when :stop
    send_pdu.(pdu(type: :notification, message_id: next_id, status: { code: :shutdown }))
    tcp.close
    say(event: 'state', state: 'shutdown sent')
    break
  when LDP::Validation::Finding
    say(event: 'finding', finding: item.to_s)
  else
    got = received(:tcp, item.encode, peer: peer, sent_capabilities: CAPABILITIES,
                                      state: state == :operational ? nil : state)
    names = got.messages.map(&:name)
    case state
    when :initialized
      if names.include?(:initialization)
        send_pdu.(init)
        send_pdu.(pdu(type: :keepalive, message_id: next_id))
        state = :openrec
      end
    when :opensent
      if names.include?(:initialization)
        send_pdu.(pdu(type: :keepalive, message_id: next_id))
        state = :openrec
      end
    when :openrec
      state = :operational if names.include?(:keepalive)
    end
    if state == :operational && !@announced
      @announced = true
      say(event: 'state', state: 'operational')
      # 3.5.5.1: our addresses before any Label Mapping; then the
      # mappings; then End-of-LIB, as the peer announced Unrecognized
      # Notification (RFC 5919 4).
      send_pdu.(pdu({ type: :address, message_id: next_id, address_list: [LOCAL, CONFIG.fetch('lsr')] }))
      maps = CONFIG.fetch('mappings').map { { type: :label_mapping, message_id: next_id, fec: [{ prefix: _1['prefix'] }], label: _1['label'] } }
      send_pdu.(pdu(*maps))
      send_pdu.(pdu({ type: :notification, message_id: next_id, status: { code: :end_of_lib },
                      fec: [{ typed_wildcard: :prefix, family: 1 }] }))
    end
  end
  if state == :operational && Time.now > keepalive_at
    send_pdu.(pdu(type: :keepalive, message_id: next_id))
    keepalive_at = Time.now + 5
  end
end
