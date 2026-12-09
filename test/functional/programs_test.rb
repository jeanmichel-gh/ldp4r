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
require 'json'
require 'socket'
require 'ldp4r'
require 'ldp/runtime/clock'
require 'ldp/daemon/runner'
require 'ldp/daemon/api'
require 'ldp/daemon/client'
require_relative '../support/fake_netlink'

# ldp4rd's API on its socket, with the Runner's thread started: calls
# over the socket, the event stream, and route changes coalesced. No
# root: the sockets to peers and the kernel are fakes.
class Programs_Test < Test::Unit::TestCase
  include LDP

  class Io
    attr_reader :acted

    def initialize = @acted = Queue.new
    def act(actions) = actions.each { @acted << _1 }
  end

  FEC = '10.0.0.4/32'

  def setup
    @nl = FakeNetlink.new
    config = Daemon::Config.new('lsr_id' => '10.0.0.9', 'interfaces' => { 'e0' => '10.1.0.9' })
    @core = Daemon::Core.new(config: config, netlink: @nl, clock: Runtime::MonotonicClock.new)
    @dumps = 0
    @routes = [Lsr::Route.new(prefix: FEC, metric: 20, protocol: 188, next_hops: [Lsr::NextHop.new(via: '10.1.0.2', dev: 'e0')])]
    @runner = Daemon::Runner.new(core: @core, io: Io.new, routes: lambda {
      @dumps += 1
      @routes
    })
    @path = "\0ldp4rd-functional-#{Process.pid}-#{rand(1 << 30)}"
    @api = Daemon::Api.new(@runner, path: @path, keepalive: 0.3).start
    @runner.on_loop(&:start)
    @runner.start
    @client = Daemon::Client.new(@path.sub("\0", '@'))
  end

  def teardown
    @client.close
    @api.stop
    @runner.stop
  end

  def test_a_call_over_the_socket
    r = @client.call('api.info')
    assert_include r['methods'], 'show.bindings'
    assert_equal '10.0.0.9', @client.call('show.configuration')['lsr_id']
    assert_raise_message(/unknown method/) { @client.call('show.nothing') }
  end

  # A burst of route changes is one dump.
  def test_route_changes_are_coalesced
    @runner.on_loop do
      5.times { @runner.push([:routes]) }
    end
    deadline = Time.now + 2
    Thread.pass until @runner.on_loop { |c| c.bindings.key?(FEC) } || Time.now > deadline
    assert @runner.on_loop { |c| c.bindings.key?(FEC) }
    assert_equal 1, @dumps
  end

  # The stream: what is kept since a sequence, then each new event, then
  # a keepalive when quiet.
  def test_the_event_stream
    seen = []
    @client.stream('events.subscribe', 'since' => 0) do |line|
      seen << line
      @runner.push([:routes]) if seen.size == 1
      !(line.key?('keepalive') && seen.any? { _1.dig('event', 'kind') == 'label' })
    end
    assert_equal({ 'replayed' => 0, 'kinds' => nil }, seen.first['result'].slice('replayed', 'kinds'))
    kinds = seen.filter_map { _1.dig('event', 'kind') }
    assert_include kinds, 'label', 'the FEC bound once the routes came'
    assert seen.last.key?('keepalive')
  end

  def test_a_bad_line_does_not_take_it_down
    s = UNIXSocket.new(@path)
    s.write("not json\n")
    assert_match(/bad JSON/, JSON.parse(s.gets)['error'])
    s.write("[1]\n")
    assert_match(/a request is a JSON object/, JSON.parse(s.gets)['error'])
    s.close
    assert @client.call('api.info')
  end
end
