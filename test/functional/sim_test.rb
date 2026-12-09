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
require_relative '../support/ports'
require 'net/http'
require 'stringio'
require 'json'
require 'ldp4r'
require 'ldp/sim/server'

# ldp4r-sim from its HTTP API to the wire, as bgp4r's
# test/functional/sim_test.rb: the real program's API is called, and
# what the receiving LSR read off its socket is compared with what was
# asked. Unprivileged: both ends on the loopback, on a high port, the
# Hellos unicast and no socket bound to a device.
class Sim_Test < Test::Unit::TestCase
  include LDP

  SIM_ID = '127.0.0.9'
  # The sim's interface address is not its transport address, so a
  # connection from it is from an LSR with no adjacency (no_hello).
  SIM_IF = '127.0.0.19'
  RECV = '127.0.0.1'
  WAIT = 10

  # The receiving LSR: an LDP::Lsr on Io and the Runner, as ldp4rd's
  # core without the kernel. It keeps every PDU and Hello it read.
  class Receiver
    include LDP
    attr_reader :clock, :lsr, :pdus, :hellos

    def initialize(lsr)
      @clock = LDP::Runtime::MonotonicClock.new
      @lsr = lsr
      @pdus = Thread::Queue.new
      @hellos = Thread::Queue.new
      @framers = {}
    end

    def now = @clock.now
    def next_due = @lsr.next_due
    def tick = only(@lsr.tick(now))
    def update_routes(_routes) = []
    def clear_neighbor(_peer = nil) = only(@lsr.clear(now))

    def receive_hello(interface, source, octets, ttl: nil)
      @hellos << [source, octets, ttl]
      only(@lsr.receive_hello(interface, source, octets, now, ttl: ttl))
    end

    def connected(address) = (@framers[address] = Framer.new; only(@lsr.connected(address, now)))
    def accepted(address) = (@framers[address] = Framer.new; only(@lsr.accepted(address, now)))

    def receive(address, octets)
      ((@framers[address] ||= Framer.new) << octets).each { @pdus << [address, _1] if _1.is_a?(PDU) }
      only(@lsr.receive(address, octets, now))
    end

    def closed(address)
      @framers.delete(address)
      only(@lsr.closed(address, now))
    end

    private

    def only(actions) = actions.reject { _1.is_a?(Lsr::Event) }
  end

  def setup
    @port = TestPorts.free
    @receiver = Receiver.new(Lsr.new(lsr_id: RECV, interfaces: { 'lo' => RECV }, hello_interval: 1, hello_hold_time: 5))
    @recv_io = Daemon::Io.new(interfaces: { 'lo' => RECV }, transport_address: RECV, push: ->(j) { @runner.push(j) },
                              port: @port, device: false, hello_to: SIM_IF)
    @runner = Daemon::Runner.new(core: @receiver, io: @recv_io)
    @recv_io.start
    @runner.start
    @runner.on_loop { @runner.act(@receiver.lsr.start(@receiver.now)) }
    @stop = Thread::Queue.new
    started = Thread::Queue.new
    @err = StringIO.new
    @server = Thread.new do
      Sim::Server.new(StringIO.new, @err).start(%w[--api 127.0.0.1:0 --log /dev/null], stop: @stop, port: @port,
                                                device: false, on_start: ->(h) { started << h })
    end
    http = started.pop(timeout: WAIT) or flunk("ldp4r-sim did not start: #{@err.string}")
    @api = Net::HTTP.new('127.0.0.1', http.port)
  end

  def teardown
    return unless @stop

    @stop << :stop
    @server&.join(5)
    @runner&.stop
    @recv_io&.close
  end

  def get(path) = JSON.parse(@api.get(path).body)

  def post(path, body = {}, header: true)
    r = @api.post(path, JSON.generate(body), header ? { 'X-LDP4R' => 'routescope' } : {})
    [r.code.to_i, JSON.parse(r.body)]
  end

  def post!(path, body = {})
    code, answer = post(path, body)
    assert_equal 200, code, answer.inspect
    answer
  end

  def wait_for(what)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + WAIT
    until (v = yield)
      flunk "waited #{WAIT} s for #{what}" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.05
    end
    v
  end

  def start_peer(extra = {})
    post!('/api/peer', { 'interface' => 'lo', 'address' => SIM_IF, 'lsr_id' => SIM_ID, 'hello_to' => RECV,
                         'hello_interval' => 1, 'hello_hold_time' => 5 }.merge(extra))
  end

  def operational
    wait_for('the session') do
      get('/api/status').dig('peer', 'sessions')&.any? { _1['state'] == 'operational' } &&
        @runner.on_loop { @receiver.lsr.sessions.values.any?(&:operational?) }
    end
  end

  # The next PDU the receiver read whose messages include type.
  def read_pdu(type)
    wait_for("a PDU with #{type}") do
      pdu = nil
      until @receiver.pdus.empty?
        _, p = @receiver.pdus.pop
        break pdu = p if p.messages.any? { _1.name == type }
      end
      pdu
    end
  end

  def drain_pdus = (@receiver.pdus.pop until @receiver.pdus.empty?)

  def test_a_peer_comes_up_against_an_lsr
    start_peer
    operational
    s = get('/api/status')
    assert_equal [SIM_ID, 'active'], [s.dig('peer', 'lsr_id'), s.dig('peer', 'sessions', 0, 'role')]
    assert_operator get('/api/received')['pdus'], :>=, 1
  end

  def test_send_messages_arrive_as_sent
    start_peer
    operational
    drain_pdus
    a = post!('/api/send', 'messages' => [{ 'type' => 'label_mapping', 'fec' => [{ 'prefix' => '10.9.9.9/32' }],
                                             'label' => 40_000 }])
    pdu = read_pdu(:label_mapping)
    assert_equal a['hex'], pdu.encode.unpack1('H*'), 'the receiver read the octets the API answered'
    assert_equal 40_000, wait_for('the binding') {
      @runner.on_loop { @receiver.lsr.bindings.dig('10.9.9.9/32', :remote, "#{SIM_ID}:0") }
    }
  end

  def test_send_octets_with_a_length_that_lies
    start_peer
    operational
    drain_pdus
    octets = PDU.new(ldp_id: "#{SIM_ID}:0", messages: [{ type: :keepalive, message_id: 99, length: 9 }]).encode
    post!('/api/send', 'octets' => octets.unpack1('H*'))
    assert_equal octets, read_pdu(:keepalive).encode
    wait_for('a Notification back') { get('/api/received')['notifications'].any? }
  end

  def test_a_hello_with_a_ttl_of_its_own
    start_peer
    @receiver.hellos.pop(timeout: WAIT) # the peer's own
    @receiver.hellos.pop until @receiver.hellos.empty?
    a = post!('/api/send', 'messages' => [{ 'type' => 'hello', 'message_id' => 7, 'common_hello' => { 'hold_time' => 9 } }],
                           'ttl' => 7)
    got = wait_for('the Hello') do
      h = nil
      h = @receiver.hellos.pop until @receiver.hellos.empty? || (h && h[2] == 7)
      h if h && h[2] == 7
    end
    assert_equal [SIM_IF, a['hex']], [got[0], got[1].unpack1('H*')]
    assert_equal 9, PDU.new(got[1]).messages.first.common_hello.hold_time
  end

  # Each fault the receiver reads is Fault's octets, and its answer
  # comes back to /api/received.
  def test_an_advisory_fault_on_the_session
    start_peer
    operational
    drain_pdus
    a = post!('/api/fault', 'case' => 'unknown_tlv')
    assert_equal %w[unknown_tlv notify unknown_tlv], a.values_at('case', 'action', 'status').map(&:to_s)
    want = Fault.wire(:unknown_tlv, peer: "#{SIM_ID}:0", receiver: "#{RECV}:0")
    got = wait_for('the fault') do
      p = nil
      p = @receiver.pdus.pop[1] until @receiver.pdus.empty? || p&.encode == want
      p if p&.encode == want
    end
    assert_equal want, got.encode
    note = wait_for('the Notification') { get('/api/received')['notifications'].find { _1['status'] == 'unknown_tlv' } }
    assert_equal false, note['fatal']
    assert_equal 1, get('/api/sent').dig('faults', 'unknown_tlv')
  end

  def test_an_initialization_fault_replaces_the_next_initialization
    start_peer
    operational
    drain_pdus
    a = post!('/api/fault', 'case' => 'bad_keepalive_time')
    assert_equal [true, 'initialized'], a.values_at('armed', 'state')
    init = read_pdu(:initialization)
    assert_equal 0, init.messages.first.common_session.keepalive_time
    wait_for('the receiver\'s refusal') do
      get('/api/received')['notifications'].any? { _1['status'] == 'session_rejected_bad_keepalive_time' }
    end
  end

  def test_no_hello_from_an_address_with_no_adjacency
    start_peer
    operational
    a = post!('/api/fault', 'case' => 'no_hello')
    assert_equal SIM_IF, a['from']
    wait_for('the refusal') { get('/api/received')['notifications'].any? { _1['status'] == 'session_rejected_no_hello' } }
    assert_equal [{ 'to' => RECV, 'closed' => true }], get('/api/received')['probes'].map { _1.slice('to', 'closed') }
    operational
  end

  def test_labels_and_stop
    start_peer
    operational
    post!('/api/labels', 'action' => 'map', 'fec' => '10.8.8.8/32', 'label' => 40_008)
    wait_for('the binding') { @runner.on_loop { @receiver.lsr.bindings.dig('10.8.8.8/32', :remote, "#{SIM_ID}:0") } }
    drain_pdus
    assert_equal 'peer', post!('/api/stop')['stopped']
    shutdown = read_pdu(:notification)
    assert_equal :shutdown, shutdown.messages.first.status.code_name
    assert_nil get('/api/status')['peer']
  end

  def test_the_api_refuses
    code, a = post('/api/peer', {}, header: false)
    assert_equal [403, 'a POST needs X-LDP4R: routescope'], [code, a['error']]
    code, a = post('/api/send', { 'octets' => '00' })
    assert_equal 400, code
    assert_match(/no peer/, a['error'])
    start_peer
    code, = post('/api/peer', { 'interface' => 'lo', 'address' => SIM_IF })
    assert_equal 409, code
    assert_equal 404, @api.get('/api/nothing').code.to_i
    assert_equal Fault.names.map(&:to_s), get('/api/catalog')['faults'].map { _1['name'] }
  end
end
