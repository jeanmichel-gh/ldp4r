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
    @port = 20_000 + rand(20_000)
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
end
