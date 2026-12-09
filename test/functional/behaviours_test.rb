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
require_relative '../support/net'

# Our Lsr against each Behaviour, on a manual clock: what RFC 5036
# expects of us, as each script says. Every script has a test named for
# it.
class Behaviours_Test < Test::Unit::TestCase
  include LDP

  R = Lsr::Route
  H = Lsr::NextHop
  BEYOND = '10.0.0.7/32'
  PEER = '10.0.0.2:0'

  # Us, 10.0.0.9, and the peer, 10.0.0.2, on one link. The peer routes
  # BEYOND on, so it has a label of its own for it; we route BEYOND to
  # the peer. Our address is the higher, so we are active.
  def net_with(name, **opts)
    net = TestNet.new
    net.add(:us, Lsr.new(lsr_id: '10.0.0.9', interfaces: { 'e0' => '10.1.0.9' }))
    net.add(:peer, Behaviour.new(name, lsr_id: '10.0.0.2', interfaces: { 'e0' => '10.1.0.2' }, **opts))
    net.link(:l, [:us, 'e0'], [:peer, 'e0'])
    net.call(:peer) { |l, t| l.update_routes([R.new(prefix: BEYOND, metric: 10, protocol: 188, next_hops: [H.new(via: '10.5.0.7', dev: 'x')])], t) }
    net.call(:us) { |l, t| l.update_routes([R.new(prefix: BEYOND, metric: 20, protocol: 188, next_hops: [H.new(via: '10.1.0.2', dev: 'e0')])], t) }
    net.start
    net
  end

  def us(net) = net.lsrs[:us]
  def session(net) = us(net).sessions[PEER]

  def notifications(net, from)
    net.sent(from).flat_map { _2.pdu.messages }.grep(Message::Notification).map { _1.status.code_name }
  end

  def test_silent_hellos
    # RFC 5036 2.5.5
    net = net_with(:silent_hellos)
    net.run_until(1)
    assert session(net).operational?
    net.run_until(10)
    assert us(net).sessions.key?(PEER), 'held while the hold time runs'
    net.run_until(20)
    refute us(net).sessions.key?(PEER)
    assert_include notifications(net, :us), :hold_timer_expired
    assert_equal [[:us, PEER]], net.events(:adjacency_down).map { [_1[0], _1[1][:peer]] }.uniq
  end

  def test_silent_session
    # RFC 5036 2.5.6
    net = net_with(:silent_session)
    net.run_until(170)
    assert session(net).operational?, 'our KeepAlives still go; its stopped at 1 s'
    net.run_until(185)
    assert_include notifications(net, :us), :keepalive_timer_expired
    assert_include net.events(:session).select { _1[0] == :us }.map { _1[1][:reason] }, 'KeepAlive timer expired'
  end

  def test_nak_init
    # RFC 5036 2.5.3: 15 s, then longer, to at least 2 minutes.
    net = net_with(:nak_init)
    net.run_until(400)
    times = net.log.each_with_index.select { |(n, a), _| n == :us && a.is_a?(Lsr::Connect) }.map(&:last)
    assert_operator times.size, :>=, 5
    refute session(net).operational?
    s = session(net)
    assert_equal 120.0, s.backoff
    assert_include notifications(net, :peer), :session_rejected_advertisement_mode
  end

  def test_nak_init_waits
    net = net_with(:nak_init)
    connects = net.log.any? { |n, a| n == :us && a.is_a?(Lsr::Connect) } ? [0] : []
    t = 0
    while t < 400
      before = net.log.size
      t += 1
      net.run_until(t)
      connects << t if net.log[before..].any? { |n, a| n == :us && a.is_a?(Lsr::Connect) }
    end
    gaps = connects.each_cons(2).map { _2 - _1 }
    assert_equal [15, 30, 60, 120], gaps.first(4)
  end

  def test_label_churn
    net = net_with(:label_churn, period: 2.0)
    net.run_until(0.5)
    assert us(net).overlays.dig(BEYOND, :installed)
    net.run_until(2)
    refute us(net).overlays.dig(BEYOND, :installed), 'withdrawn at 1 s after Operational'
    net.run_until(4)
    assert us(net).overlays.dig(BEYOND, :installed), 'mapped again a period later'
    net.run_until(20)
    withdrawn = net.events(:label_withdrawn).count { _1[0] == :us && _1[1][:prefix] == BEYOND }
    assert_operator withdrawn, :>=, 4
    assert_operator net.events(:forwarding).count { _1[0] == :us }, :>=, 2 * withdrawn
  end

  def test_wrong_label
    # RFC 5036 2.6.2.2: kept, not used, never released.
    net = net_with(:wrong_label)
    net.run_until(0.5)
    before = us(net).overlays.dup
    net.run_until(3)
    b = us(net).bindings['10.0.0.77/32']
    assert_equal({ PEER => 31_999 }, b[:remote])
    assert_empty b[:in_use]
    assert_equal before, us(net).overlays
    assert_empty net.sent(:us).flat_map { _2.pdu.messages }.grep(Message::LabelRelease)
  end

  def test_address_withdraw
    net = net_with(:address_withdraw)
    net.run_until(0.5)
    assert us(net).overlays.dig(BEYOND, :installed)
    net.run_until(3)
    assert_equal({ installed: false, reason: :next_hop_unlabelled, next_hops: ['10.1.0.2'] }, us(net).overlays[BEYOND])
    assert_empty us(net).label_routes
    assert session(net).operational?
  end

  def test_no_end_of_lib
    # RFC 5919 4.1: recorded.
    net = net_with(:no_end_of_lib)
    net.run_until(70)
    s = session(net)
    assert s.operational?
    assert_include s.peer_capabilities, :unrecognized_notification
    assert_empty s.end_of_lib_received
    assert_equal [{ typed_wildcard: :prefix, family: 1 }], s.end_of_lib_sent
    assert_empty notifications(net, :peer).select { _1 == :end_of_lib }
  end

  def test_every_script_has_a_test
    missing = Behaviour::SCRIPTS.keys.reject { method_defined_here?("test_#{_1}") }
    assert_empty missing
  end

  private

  def method_defined_here?(name)
    self.class.instance_methods(false).include?(name.to_sym)
  end
end
