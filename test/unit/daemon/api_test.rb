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
require 'tmpdir'
require 'json'
require 'ldp4r'
require 'ldp/daemon/runner'
require 'ldp/daemon/api'
require_relative '../../support/net'
require_relative '../../support/fake_netlink'
require_relative '../../support/core_net'

# The API's methods on a Runner that is not started, so each call runs
# inline on the manual clock, with a session up against a plain Lsr. The
# socket and the stream are in test/functional/programs_test.rb.
class Api_Test < Test::Unit::TestCase
  include LDP

  # The sockets: records what the API's calls make the core send.
  class Io
    attr_reader :acted

    def initialize = @acted = []
    def act(actions) = @acted.concat(actions)
  end

  FEC = '10.0.0.4/32'
  PEER = '10.0.0.2:0'

  def setup
    @clock = Runtime::ManualClock.new
    @nl = FakeNetlink.new
    @nl.put(FEC, 20, 188)
    config = Daemon::Config.new('lsr_id' => '10.0.0.9', 'interfaces' => { 'e0' => '10.1.0.9' })
    @core = Daemon::Core.new(config: config, netlink: @nl, clock: @clock)
    @io = Io.new
    @runner = Daemon::Runner.new(core: @core, io: @io)
    @api = Daemon::Api.new(@runner, path: "\0ldp4rd-unit")
    net = TestNet.new
    net.add(:us, CoreAsLsr.new(@core, @clock))
    net.add(:peer, Lsr.new(lsr_id: '10.0.0.2', interfaces: { 'e0' => '10.1.0.2' }))
    net.link(:l, [:us, 'e0'], [:peer, 'e0'])
    net.call(:peer) { |l, t| l.update_routes([Lsr::Route.new(prefix: FEC, metric: 10, protocol: 188, next_hops: [Lsr::NextHop.new(via: '10.5.0.4', dev: 'x')])], t) }
    @core.update_routes([Lsr::Route.new(prefix: FEC, metric: 20, protocol: 188, next_hops: [Lsr::NextHop.new(via: '10.1.0.2', dev: 'e0')])])
    net.start
    net.run_until(1)
  end

  def call(method, params = {})
    JSON.parse(JSON.generate(@api.handle({ 'id' => 1, 'method' => method, 'params' => params })))
  end

  # routescope docs/design/api-contract.md: the version, methods and
  # event kinds.
  def test_api_info_for_routescopes_contract
    r = call('api.info')['result']
    assert_equal LDP::VERSION, r['version']
    assert_equal %w[api.info clear.neighbor events.subscribe events.unsubscribe show.bindings show.configuration
                    show.discovery show.interfaces show.labels show.neighbors], r['methods']
    assert_equal %w[adjacency session label finding forwarding config overflow], r['event_kinds']
    assert_operator r['event_seq'], :>, 0
  end

  def test_show_neighbors_all_or_one
    assert_equal [[PEER, 'operational']], call('show.neighbors')['result'].map { [_1['peer_id'], _1['state']] }
    assert_empty call('show.neighbors', 'peer' => '10.0.0.7:0')['result']
  end

  def test_show_bindings_all_or_one
    all = call('show.bindings')['result']
    assert_include all.keys, FEC
    one = call('show.bindings', 'fec' => FEC)['result']
    assert_equal [FEC], one.keys
    assert_equal true, one.dig(FEC, 'overlay', 'installed')
  end

  def test_the_other_shows
    assert_equal ['e0'], call('show.discovery')['result'].map { _1['interface'] }
    assert_equal ['e0'], call('show.interfaces')['result'].map { _1['name'] }
    assert_include call('show.labels')['result']['overlays']['kernel'].keys, FEC
    assert_equal '10.0.0.9', call('show.configuration')['result']['lsr_id']
  end

  # It closes the session, and what the core sends goes to the sockets.
  def test_clear_neighbor
    assert_equal({ 'cleared' => [PEER] }, call('clear.neighbor', 'peer' => PEER)['result'])
    assert_include @io.acted.map(&:class), Lsr::Close
    assert_match(/no session with 10.0.0.7:0/, call('clear.neighbor', 'peer' => '10.0.0.7:0')['error'])
    assert_nil @nl.ip[[FEC, 19]], 'its overlay went with it'
  end

  def test_a_bad_request_is_answered
    assert_match(/unknown method "show.foo"/, call('show.foo')['error'])
    assert_match(/is a stream/, call('events.subscribe')['error'])
  end

  # A pathname socket: an Api that could not bind it does not delete the
  # one another ldp4rd answers on.
  def test_a_failed_bind_leaves_the_others_socket
    Dir.mktmpdir do |d|
      path = File.join(d, 'ldp4rd.sock')
      first = Daemon::Api.new(@runner, path: path).start
      second = Daemon::Api.new(@runner, path: path)
      assert_raise(Daemon::Api::InUse) { second.start }
      second.stop
      assert File.socket?(path), 'the first one still answers there'
      first.stop
      refute File.exist?(path), 'its own goes when it stops'
    end
  end


  # The keys never leave ldp4rd: show.configuration says which LSRs have
  # one, not what it is.
  def test_show_configuration_hides_the_passwords
    config = Daemon::Config.new('lsr_id' => '10.0.0.9', 'interfaces' => {}, 'passwords' => { '10.0.0.2' => 'sekrit-key' })
    core = Daemon::Core.new(config: config, netlink: FakeNetlink.new, clock: Runtime::ManualClock.new)
    api = Daemon::Api.new(Daemon::Runner.new(core: core, io: Io.new), path: "\0ldp4rd-unit-keys")
    shown = JSON.generate(api.handle({ 'id' => 1, 'method' => 'show.configuration' }))
    assert_not_include shown, 'sekrit-key'
    assert_equal({ '10.0.0.2' => 'redacted' }, JSON.parse(shown).dig('result', 'passwords'))
  end

  # A method that changes state is for root or ldp4rd's own user, by the
  # connecting process's credentials: an abstract socket has no file
  # permissions to keep anyone else in the namespace out.
  def test_clear_neighbor_needs_an_allowed_user
    other = Process.uid + 1
    r = @api.handle({ 'id' => 1, 'method' => 'clear.neighbor', 'params' => { 'peer' => PEER } }, peer_uid: other)
    allowed = [0, Process.uid].uniq.join(' or ')
    assert_equal "clear.neighbor changes ldp4rd's state: it is for uid #{allowed}, not #{other}", r[:error]
    assert_empty @io.acted
    assert_equal({ cleared: [PEER] },
                 @api.handle({ 'id' => 2, 'method' => 'clear.neighbor', 'params' => { 'peer' => PEER } },
                             peer_uid: Process.uid)[:result])
    assert @api.handle({ 'id' => 3, 'method' => 'show.labels' }, peer_uid: other).key?(:result), 'reads are for anyone'
  end

  # Over the socket, by SO_PEERCRED: this process's uid not allowed, the
  # clear is refused; a read is answered.
  def test_the_socket_checks_the_peers_credentials
    omit('runs as root: no other uid to be') if Process.uid.zero?
    path = "\0ldp4rd-unit-cred-#{Process.pid}"
    api = Daemon::Api.new(@runner, path: path, allowed_uids: [0]).start
    c = UNIXSocket.new(path)
    c.puts JSON.generate('id' => 1, 'method' => 'clear.neighbor', 'params' => { 'peer' => PEER })
    assert_match(/changes ldp4rd's state/, JSON.parse(c.gets)['error'])
    assert_empty @io.acted
  ensure
    c&.close
    api&.stop
  end

end
