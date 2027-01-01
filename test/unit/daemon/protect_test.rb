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
require 'ldp/daemon/protect'

# The kernel's MD5 and GTSM, measured on the loopback, unprivileged:
# what ldp4rd relies on, so a kernel that changes is noticed.
class Protect_Test < Test::Unit::TestCase
  include LDP

  P = Daemon::Protect

  def setup
    @port = TestPorts.free
    @server = TCPServer.new('127.0.0.1', @port)
  end

  def teardown
    @server.close
  end

  def client
    Socket.new(:INET, :STREAM).tap { _1.bind(Addrinfo.tcp('127.0.0.2', 0)) }
  end

  # Connects within wait seconds, or not at all.
  def connects?(sock, wait = 1.5)
    sock.connect_nonblock(Addrinfo.tcp('127.0.0.1', @port), exception: false)
    return false unless sock.wait_writable(wait)

    sock.connect_nonblock(Addrinfo.tcp('127.0.0.1', @port), exception: false) == 0 ||
      sock.getsockopt(:SOCKET, :ERROR).int.zero? && !sock.remote_address.nil?
  rescue Errno::EISCONN
    true
  rescue SystemCallError
    false
  ensure
    sock.close
  end

  def netstat(name)
    heads, values = File.readlines('/proc/net/netstat').select { _1.start_with?('TcpExt:') }.map(&:split)
    values[heads.index(name)].to_i
  end

  def test_md5_with_the_same_key
    P.md5(@server, '127.0.0.2', 'sekrit')
    assert connects?(P.md5(client, '127.0.0.1', 'sekrit'))
  end

  # RFC 5036 2.9.2: a segment without the digest, or with a wrong one,
  # is dropped without an answer: the SYN goes unanswered.
  def test_md5_drops_no_key_and_a_wrong_key
    P.md5(@server, '127.0.0.2', 'sekrit')
    refute connects?(client)
    refute connects?(P.md5(client, '127.0.0.1', 'other'))
  end

  def test_a_key_of_nil_deletes_it
    P.md5(@server, '127.0.0.2', 'sekrit')
    P.md5(@server, '127.0.0.2', nil)
    assert connects?(client)
  end

  # RFC 6720 2.3, RFC 5082 3: a minimum of 255 drops a SYN sent with
  # the default TTL, and takes one sent with 255.
  def test_gtsm_drops_below_255
    P.gtsm(@server)
    drops = netstat('TCPMinTTLDrop')
    refute connects?(client)
    assert_operator netstat('TCPMinTTLDrop'), :>, drops
    assert connects?(P.gtsm(client, nil))
  end

  def test_off_clears_gtsm
    s = P.gtsm(client)
    default = Socket.new(:INET, :STREAM).then { |d| d.getsockopt(:IP, :TTL).int.tap { d.close } }
    P.off(s)
    assert_equal [default, 0], [s.getsockopt(:IP, :TTL).int, s.getsockopt(:IP, :MINTTL).int]
    s.close
  end

  def test_ttl_and_check
    s = P.ttl(client, 254)
    assert_equal 254, s.getsockopt(:IP, :TTL).int
    s.close
    assert_nil P.check('k', 'x')
    assert_raise_message(/1 to 80 octets/) { P.check('', '10.0.0.2') }
    assert_raise(ArgumentError) { P.check('k' * 81, '10.0.0.2') }
    assert_raise(ArgumentError) { P.check(12, '10.0.0.2') }
  end
end
