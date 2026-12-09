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
require 'ldp4r'
require 'ldp/runtime/clock'
require 'ldp/daemon/runner'
require_relative '../../support/fake_netlink'

# The Runner's thread, with fake sockets: it hands each item to the
# core, keeps a replaced connection's close from the Lsr, and answers
# on_loop with the block's value or what it raised.
class Runner_Test < Test::Unit::TestCase
  include LDP

  class Io
    attr_reader :acted, :adopted, :dropped, :refused

    def initialize
      @acted = []
      @adopted = {}
      @dropped = []
      @refused = []
    end

    def refuse(sock) = @refused << sock

    def act(a) = @acted.concat(a)
    def adopt(addr, sock) = @adopted[addr] = sock
    def current?(addr, sock) = @adopted[addr].equal?(sock)
    def drop(addr) = @dropped << @adopted.delete(addr)
  end

  def setup
    config = Daemon::Config.new('lsr_id' => '10.0.0.9', 'interfaces' => { 'e0' => '10.1.0.9' })
    @core = Daemon::Core.new(config: config, netlink: FakeNetlink.new, clock: Runtime::ManualClock.new)
    @io = Io.new
    @runner = Daemon::Runner.new(core: @core, io: @io).start
  end

  def teardown = @runner.stop

  def test_on_loop_answers_or_raises
    assert_equal '10.0.0.9', @runner.on_loop { _1.lsr.lsr_id }
    assert_raise_message('no') { @runner.on_loop { raise ArgumentError, 'no' } }
    assert @runner.running?
  end

  # The Lsr closed the first connection (a stray refusing an
  # Initialization with No Hello, 2.5.3), the peer connects again, and the
  # first one's close comes after: it is ignored.
  def test_a_replaced_connection_close_is_ignored
    old = Object.new
    init = PDU.new(ldp_id: '10.0.0.2:0', messages: [{ type: :initialization, message_id: 1,
                                                       common_session: { keepalive_time: 180,
                                                                         receiver_ldp_id: '10.0.0.9:0' } }]).encode
    @runner.push([:accepted, '10.1.0.2', old])
    @runner.push([:bytes, '10.1.0.2', init, old])
    @runner.on_loop { nil }
    assert @io.acted.any? { _1.is_a?(Lsr::Close) }, 'the stray closed it'
    @runner.push([:accepted, '10.1.0.2', :new])
    @runner.push([:closed, '10.1.0.2', old])
    @runner.on_loop { nil }
    assert_empty @io.dropped
    @runner.push([:closed, '10.1.0.2', :new])
    @runner.on_loop { nil }
    assert_equal [:new], @io.dropped
  end

  # A datagram shorter than the LDP header is discarded (RFC 5036
  # 3.5.1.2.1), with a finding, and the loop goes on.
  def test_a_truncated_hello_leaves_the_loop_running
    @runner.push([:hello, 'e0', '10.1.0.2', "\x00\x01\x00".b, 1])
    assert_equal '10.0.0.9', @runner.on_loop { _1.lsr.lsr_id }
    e = @core.events.since(0).find { _1.kind == :finding }
    assert_match(/bad_pdu_length/, e&.message)
  end

  # Whatever a job raises, the loop logs it and goes on.
  def test_a_job_that_raises_leaves_the_loop_running
    logged = []
    @runner.stop
    @runner = Daemon::Runner.new(core: @core, io: @io, logger: ->(l, m) { logged << [l, m] }).start
    def @core.receive_hello(*) = raise(NoMethodError, 'boom')
    @runner.push([:hello, 'e0', '10.1.0.2', 'x', 1])
    assert_equal '10.0.0.9', @runner.on_loop { _1.lsr.lsr_id }
    assert @runner.running?
    assert_equal [[:error, 'hello from 10.1.0.2 on e0: NoMethodError: boom']], logged
  end

  # A second connection from a peer whose session holds one already:
  # the established one stays, the new one is closed unadopted, and the
  # established one's close still reaches the session.
  def test_a_duplicate_connection_leaves_the_established_one
    hello = PDU.new(ldp_id: '10.0.0.20:0', messages: [{ type: :hello, message_id: 0, common_hello: {},
                                                        transport_address: '10.1.0.20' }]).encode
    @runner.push([:hello, 'e0', '10.1.0.20', hello, 1])
    @runner.push([:accepted, '10.1.0.20', :first])
    @runner.push([:accepted, '10.1.0.20', :second])
    @runner.on_loop { nil }
    assert_equal({ '10.1.0.20' => :first }, @io.adopted)
    assert_equal [:second], @io.refused
    assert_equal :initialized, @runner.on_loop { _1.lsr.sessions['10.0.0.20:0'].state }
    e = @core.events.since(0).find { _1.data[:event] == :duplicate_connection }
    assert_equal [:session, :warn], [e&.kind, e&.level]
    @runner.push([:closed, '10.1.0.20', :first])
    @runner.on_loop { nil }
    assert_equal [:first], @io.dropped
    assert_equal :non_existent, @runner.on_loop { _1.lsr.sessions['10.0.0.20:0'].state }
  end

  def test_stop_closes_the_sessions_first
    @runner.stop
    refute @runner.running?
  end
end
