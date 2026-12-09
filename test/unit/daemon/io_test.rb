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
require 'socket'
require 'io/wait'
require 'ldp4r'
require 'ldp/daemon/io'

# Io's TCP half on 127.0.0.1, at a port of its own: no root. The UDP
# half, bound to a device and joined to 224.0.0.2, needs root and runs
# in test/interop/daemon_test.rb.
class Io_Test < Test::Unit::TestCase
  include LDP

  def setup
    @items = Queue.new
    @port = TestPorts.free
    @io = Daemon::Io.new(interfaces: {}, transport_address: '127.0.0.1', push: ->(i) { @items << i }, port: @port).start
  end

  def teardown = @io.close

  def take(kind)
    loop do
      i = @items.pop(timeout: 5) or flunk("no #{kind}")
      return i if i[0] == kind
    end
  end

  def pdu = PDU.new(ldp_id: '10.0.0.1:0', messages: [{ type: :keepalive, message_id: 1 }])

  def test_accept_read_send_and_close
    peer = TCPSocket.new('127.0.0.1', @port)
    _, address, sock = take(:accepted)
    assert_equal '127.0.0.1', address
    @io.adopt(address, sock)
    peer.write('abc')
    assert_equal [:bytes, address, 'abc'], take(:bytes)[0, 3]
    @io.act([Lsr::Send.new('p', address, pdu)])
    assert peer.wait_readable(5)
    assert_equal pdu.encode, peer.readpartial(100)
    @io.act([Lsr::Close.new('p', address, 'done')])
    assert peer.wait_readable(5), 'not closed'
    assert_raise(EOFError) { peer.readpartial(100) }
  end

  def test_connect
    server = TCPServer.new('127.0.0.1', 0)
    io = Daemon::Io.new(interfaces: {}, transport_address: '127.0.0.1', push: ->(i) { @items << i }, port: server.addr[1])
    io.act([Lsr::Connect.new('p', '127.0.0.1')])
    _, address, sock = take(:connected)
    assert_equal ['127.0.0.1', '127.0.0.1'], [address, sock.local_address.ip_address]
  ensure
    server&.close
  end

  def test_a_refused_connect
    io = Daemon::Io.new(interfaces: {}, transport_address: '127.0.0.1', push: ->(i) { @items << i }, port: 1)
    io.act([Lsr::Connect.new('p', '127.0.0.1')])
    assert_equal '127.0.0.1', take(:failed)[1]
  end

  # A connection replaced by a newer one: the old one's close is not the
  # current one's.
  def test_current
    a = TCPSocket.new('127.0.0.1', @port)
    _, address, first = take(:accepted)
    @io.adopt(address, first)
    b = TCPSocket.new('127.0.0.1', @port)
    _, _, second = take(:accepted)
    @io.adopt(address, second)
    refute @io.current?(address, first)
    assert @io.current?(address, second)
    assert a.wait_readable(5), 'the first connection was not closed'
    assert_raise(EOFError) { a.readpartial(10) }
  ensure
    b&.close
  end

  # ldp4r-sim's octets as given, on a connection the Io holds.
  def test_raw_octets_on_a_session
    peer = TCPSocket.new('127.0.0.1', @port)
    _, address, sock = take(:accepted)
    @io.adopt(address, sock)
    @io.act([Daemon::Io::Raw.new(address, "\x00\x01junk".b)])
    assert peer.wait_readable(5)
    assert_equal "\x00\x01junk".b, peer.readpartial(100)
  end

  # Without a device and to a unicast address, as ldp4r-sim's
  # unprivileged test runs it: Hellos to that address, a raw Hello with
  # its own TTL, and the TTL each arrived with.
  def test_unicast_hellos_and_a_raw_hello_with_its_ttl
    @io.close
    items = Queue.new
    @io = Daemon::Io.new(interfaces: { 'lo' => '127.0.0.9' }, transport_address: '127.0.0.9', push: ->(i) { items << i },
                         port: @port, device: false, hello_to: '127.0.0.1').start
    recv = Socket.new(:INET, :DGRAM)
    recv.bind(Addrinfo.udp('127.0.0.1', @port))
    recv.setsockopt(:IP, :RECVTTL, true)
    hello = PDU.new(ldp_id: '127.0.0.9:0', messages: [{ type: :hello, message_id: 1 }])
    @io.act([Lsr::SendHello.new('lo', hello)])
    octets, from, _, *anc = recv.recvmsg(9000)
    assert_equal [hello.encode, '127.0.0.9'], [octets, from.ip_address]
    assert_equal 1, anc.find { _1.cmsg_is?(:IP, :TTL) }.data.unpack1('L')
    @io.act([Daemon::Io::RawHello.new('lo', nil, 'raw'.b, 9)])
    octets, _, _, *anc = recv.recvmsg(9000)
    assert_equal ['raw', 9], [octets, anc.find { _1.cmsg_is?(:IP, :TTL) }.data.unpack1('L')]
    sender = Socket.new(:INET, :DGRAM)
    sender.send('back', 0, Addrinfo.udp('127.0.0.9', @port))
    item = nil
    item = items.pop(timeout: 5) until item.nil? == false && item[0] == :hello
    assert_equal ['lo', '127.0.0.1', 'back'], item[1, 3]
  ensure
    recv&.close
    sender&.close
  end

  # A connection of its own: the octets written, what came back pushed
  # as a call for the core's probe_read.
  def test_a_probe
    @io.close
    items = Queue.new
    @io = Daemon::Io.new(interfaces: {}, transport_address: '127.0.0.9', push: ->(i) { items << i }, port: @port)
    server = TCPServer.new('127.0.0.1', @port)
    @io.act([Daemon::Io::Probe.new('127.0.0.1', '127.0.0.19', 'ask'.b)])
    conn = server.accept
    assert_equal '127.0.0.19', conn.remote_address.ip_address
    assert_equal 'ask', conn.readpartial(10)
    conn.write('answer')
    conn.close
    kind, block, = items.pop(timeout: 10)
    assert_equal :call, kind
    core = Object.new
    def core.probe_read(*args, closed:) = @got = args + [closed]
    def core.got = @got
    block.call(core)
    assert_equal ['127.0.0.1', 'answer', true], core.got
  ensure
    server&.close
  end


  def sec(address, password, min_ttl) = Lsr::Secure.new('p', address, password, min_ttl)

  # A peer left with a Targeted adjacency only: GTSM ends (RFC 6720 2.1),
  # and the connection held sends at the default TTL with no minimum.
  def test_gtsm_off_on_the_connection_held
    c = Socket.new(:INET, :STREAM)
    c.bind(Addrinfo.tcp('127.0.0.2', 0))
    c.connect(Addrinfo.tcp('127.0.0.1', @port))
    _, _, accepted = take(:accepted)
    @io.adopt('127.0.0.2', accepted)
    # An Lsr whose peer, 127.0.0.2, has a Link adjacency with G and a
    # Targeted one; its Secures go to the sockets as ldp4rd's core sends
    # them.
    lsr = Lsr.new(lsr_id: '127.0.0.1', interfaces: { 'e0' => '127.0.0.1' }, targeted: ['127.0.0.2'])
    lsr.start(0)
    hello = lambda do |targeted|
      PDU.new(ldp_id: '127.0.0.2:0', messages: [{ type: :hello, message_id: 0, transport_address: '127.0.0.2',
                                                   common_hello: { targeted: targeted, gtsm: !targeted, request_targeted: targeted } }]).encode
    end
    @io.act(lsr.receive_hello('e0', '127.0.0.2', hello.(false), 0).grep(Lsr::Secure))
    @io.act(lsr.receive_hello(nil, '127.0.0.2', hello.(true), 1).grep(Lsr::Secure))
    assert_equal [255, 255], [accepted.getsockopt(:IP, :TTL).int, accepted.getsockopt(:IP, :MINTTL).int]
    # The Link adjacency's hold time runs out; the Targeted one stays.
    @io.act(lsr.tick(15).grep(Lsr::Secure))
    assert_equal [[:targeted, '127.0.0.2:0']], lsr.adjacencies.keys
    assert_equal 0, accepted.getsockopt(:IP, :MINTTL).int, 'no minimum'
    default = Socket.new(:INET, :STREAM).then { |s| s.getsockopt(:IP, :TTL).int.tap { s.close } }
    assert_equal default, accepted.getsockopt(:IP, :TTL).int, 'the default TTL'
  ensure
    c&.close
  end

  # RFC 5036 2.9.2: the key is on the socket before its SYN, and on the
  # listener for the peer's address. A peer without it gets nowhere.
  def test_md5_on_the_dial_and_on_the_listener
    peer = TCPServer.new('127.0.0.2', @port)
    Daemon::Protect.md5(peer, '127.0.0.1', 'sekrit')
    @io.act([sec('127.0.0.2', 'sekrit', nil), Lsr::Connect.new('p', '127.0.0.2')])
    assert_equal :connected, take(:connected)[0]
    peer.close

    @io.act([sec('127.0.0.3', 'sekrit', nil)])
    keyed = Socket.new(:INET, :STREAM)
    keyed.bind(Addrinfo.tcp('127.0.0.3', 0))
    Daemon::Protect.md5(keyed, '127.0.0.1', 'sekrit')
    keyed.connect(Addrinfo.tcp('127.0.0.1', @port))
    assert_equal '127.0.0.3', take(:accepted)[1]
    plain = Socket.new(:INET, :STREAM)
    plain.bind(Addrinfo.tcp('127.0.0.3', 0))
    assert_equal :wait_writable, plain.connect_nonblock(Addrinfo.tcp('127.0.0.1', @port), exception: false)
    refute plain.wait_writable(1.5), 'a SYN without the key is dropped'
  ensure
    [peer, keyed, plain].compact.each { _1.close unless _1.closed? }
  end

  # RFC 6720 2.3: with GTSM, 255 out and a minimum of 255 in, on the
  # socket dialled and on the one accepted; the listener sends at 255.
  def test_gtsm_on_the_dial_and_on_the_accept
    # The peer's SYN-ACK must come at 255 too, or our minimum drops it.
    peer = Daemon::Protect.gtsm(TCPServer.new('127.0.0.2', @port), nil)
    @io.act([sec('127.0.0.2', nil, 255), Lsr::Connect.new('p', '127.0.0.2')])
    _, _, dialled = take(:connected)
    assert_equal [255, 255], [dialled.getsockopt(:IP, :TTL).int, dialled.getsockopt(:IP, :MINTTL).int]
    assert_equal 255, @io.instance_variable_get(:@server).getsockopt(:IP, :TTL).int
    c = Socket.new(:INET, :STREAM)
    c.bind(Addrinfo.tcp('127.0.0.2', 0))
    Daemon::Protect.gtsm(c, nil)
    c.connect(Addrinfo.tcp('127.0.0.1', @port))
    _, _, accepted = take(:accepted)
    assert_equal 255, accepted.getsockopt(:IP, :MINTTL).int
    @io.adopt('127.0.0.2', accepted)
    # A Secure after the accept reaches the connection held.
    Daemon::Protect.gtsm(accepted, 0)
    @io.act([sec('127.0.0.2', nil, 255)])
    assert_equal 255, accepted.getsockopt(:IP, :MINTTL).int
    @io.act([Daemon::Io::SetTtl.new('127.0.0.2', 254)])
    assert_equal 254, accepted.getsockopt(:IP, :TTL).int
  ensure
    [peer, c, dialled].compact.each { _1.close unless _1.closed? }
  end


  # RFC 5036 2.4.2: Targeted Hellos go unicast from the transport
  # address, and come to it, pushed with no interface.
  def test_targeted_hellos
    @io.close
    items = Queue.new
    @io = Daemon::Io.new(interfaces: {}, transport_address: '127.0.0.9', push: ->(i) { items << i }, port: @port,
                         targeted: true).start
    peer = Socket.new(:INET, :DGRAM)
    peer.bind(Addrinfo.udp('127.0.0.2', @port))
    hello = PDU.new(ldp_id: '127.0.0.9:0', messages: [{ type: :hello, message_id: 0, common_hello: { targeted: true } }])
    @io.act([Lsr::SendTargetedHello.new('127.0.0.2', hello)])
    octets, from = peer.recvmsg(9000)
    assert_equal [hello.encode, '127.0.0.9'], [octets, from.ip_address]
    peer.send('back', 0, Addrinfo.udp('127.0.0.9', @port))
    kind, interface, source, got = items.pop(timeout: 5)
    assert_equal [:hello, nil, '127.0.0.2', 'back'], [kind, interface, source, got]
  ensure
    peer&.close
  end

end
