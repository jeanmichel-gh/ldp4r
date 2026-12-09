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
require 'ldp/daemon/core'
require_relative '../../support/net'
require_relative '../../support/fake_netlink'
require_relative '../../support/core_net'

# ldp4rd's core on a manual clock, against a plain Lsr in TestNet.
class Core_Test < Test::Unit::TestCase
  include LDP

  R = Lsr::Route
  H = Lsr::NextHop
  FEC = '10.0.0.4/32'
  PEER = '10.0.0.2:0'

  # Us, 10.0.0.9, and a plain Lsr, 10.0.0.2, which routes FEC on and
  # so has a label for it. We route FEC to it, by OSPF at metric 20.
  def setup
    @clock = Runtime::ManualClock.new
    @nl = FakeNetlink.new
    @nl.put(FEC, 20, 188)
    config = Daemon::Config.new('lsr_id' => '10.0.0.9', 'interfaces' => { 'e0' => '10.1.0.9' })
    @core = Daemon::Core.new(config: config, netlink: @nl, clock: @clock)
    @net = TestNet.new
    @net.add(:us, CoreAsLsr.new(@core, @clock))
    @net.add(:peer, Lsr.new(lsr_id: '10.0.0.2', interfaces: { 'e0' => '10.1.0.2' }))
    @net.link(:l, [:us, 'e0'], [:peer, 'e0'])
    @net.call(:peer) { |l, t| l.update_routes([R.new(prefix: FEC, metric: 10, protocol: 188, next_hops: [H.new(via: '10.5.0.4', dev: 'x')])], t) }
    @core.update_routes([R.new(prefix: FEC, metric: 20, protocol: 188, next_hops: [H.new(via: '10.1.0.2', dev: 'e0')])])
  end

  def up
    @net.start
    @net.run_until(1)
  end

  def kinds = @core.events.since(0).map(&:kind).uniq

  def test_a_session_and_its_overlay
    up
    peer_label = @net.lsrs[:peer].bindings.dig(FEC, :local_label)
    assert_equal({ [FEC, 19] => { protocol: 193, next_hops: [{ via: '10.1.0.2', dev: 'e0', weight: 1, label: peer_label }] } },
                 @nl.ip.reject { _2[:protocol] == 188 })
    assert_equal 188, @nl.ip[[FEC, 20]][:protocol], "the IGP's route stays"
    assert_equal %i[adjacency forwarding label session], (kinds - [:finding]).sort
  end

  # RFC 5036 2.4.2: the core hands Targeted Hellos to the sockets, and
  # one it ignores (3.5.2.1) is on the stream, as a warning.
  def test_targeted_hellos_reach_the_sockets
    config = Daemon::Config.new('lsr_id' => '10.0.0.9', 'interfaces' => {}, 'targeted' => ['10.0.0.2'])
    core = Daemon::Core.new(config: config, netlink: FakeNetlink.new, clock: Runtime::ManualClock.new)
    assert_equal ['10.0.0.2'], core.start.grep(Lsr::SendTargetedHello).map(&:address)
    hello = PDU.new(ldp_id: '10.0.0.5:0', messages: [{ type: :hello, message_id: 0, common_hello: { targeted: true } }])
    core.receive_hello(nil, '10.0.0.5', hello.encode)
    e = core.events.since(0).find { _1.data[:event] == :targeted_ignored }
    refute_nil e, 'a Targeted Hello ignored is on the stream'
    assert_equal [:adjacency, :warn], [e.kind, e.level]
  end

  def test_the_events_in_bgp4rs_shape
    up
    e = @core.events.since(0).find { _1.kind == :session && _1.data[:to] == :operational }
    h = e.to_h
    assert_equal PEER, h[:peer]
    assert_match(/\A10.0.0.2:0 (openrec|opensent) -> operational: /, h[:message])
    assert_equal :session, h[:data][:event]
    assert_match(/\A\d{4}-\d\d-\d\dT/, h[:time])
  end

  def test_leftovers_are_cleared_at_start
    @nl.put(FEC, 19, 193)
    @nl.put_label(24_010, 193)
    up
    refute @nl.mpls.key?(24_010)
    assert_include @core.events.since(0).map(&:message), 'leftover label route 24010 deleted'
  end

  def test_the_show_methods
    up
    n = @core.neighbors.first
    assert_equal [PEER, :operational], [n[:peer_id], n[:state]]
    assert_operator n[:uptime], :>=, 0
    assert_equal [{ type: :link, interface: 'e0', peer: PEER, source: '10.1.0.2', transport_address: '10.0.0.2', hold_time: 15 }],
                 @core.discovery.map { _1.except(:expires_in) }
    assert_equal true, @core.bindings.dig(FEC, :overlay, :installed)
    assert_equal [{ name: 'e0', address: '10.1.0.9', hello_interval: 5, hello_hold_time: 15, adjacencies: 1 }], @core.interfaces
    l = @core.labels
    assert_equal l[:overlays][:kernel][FEC].slice(:metric, :next_hops), l[:overlays][:wanted][FEC].slice(:metric, :next_hops)
    assert_equal '10.0.0.9', @core.configuration[:lsr_id]
  end

  # A key another protocol holds shows as key_taken. Once it is free,
  # clearing the session brings the overlay back with it. (Kernel_Test's
  # test_retry holds the retry itself.)
  def test_key_taken_then_cleared
    @nl.put(FEC, 19, 187)
    up
    assert_equal({ installed: false, reason: :key_taken, protocol: 187 }, @core.bindings.dig(FEC, :overlay))
    assert_equal :warn, @core.events.since(0).find { _1.kind == :forwarding && _1.data[:reason] == :key_taken }.level
    @nl.ip.delete([FEC, 19])
    @net.call(:us) { |_, t| @clock.set(t); @core.clear_neighbor }
    @net.run_until(@net.now + 200)
    assert_equal 193, @nl.ip.dig([FEC, 19], :protocol)
  end

  # The session goes: the overlay with it at once, the IGP's route
  # stays. The Hellos still flow, so it comes back.
  def test_the_session_goes_and_comes_back
    up
    @net.cut(:us, :peer)
    assert_nil @nl.ip[[FEC, 19]]
    assert_equal 188, @nl.ip[[FEC, 20]][:protocol]
    assert_equal :next_hop_unlabelled, @core.bindings.dig(FEC, :overlay, :reason)
    @net.run_until(@net.now + 200)
    assert_equal 193, @nl.ip.dig([FEC, 19], :protocol)
  end
end
