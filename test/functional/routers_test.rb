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

# Lsrs together in one process: a square, so a FEC has two paths.
#
#   a -- b -- d
#   |         |
#   c --------+
#
# d's loopback is the FEC. a routes it by b, then by c.
class Routers_Test < Test::Unit::TestCase
  include LDP

  R = Lsr::Route
  H = Lsr::NextHop
  FEC = '10.0.0.4/32'

  def route(via, dev, metric: 30) = R.new(prefix: FEC, metric: metric, protocol: 188, next_hops: [H.new(via: via, dev: dev)])

  def square(a: {}, d: {})
    net = TestNet.new
    net.add(:a, Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'ab' => '10.12.0.1', 'ac' => '10.13.0.1' }, **a))
    net.add(:b, Lsr.new(lsr_id: '10.0.0.2', interfaces: { 'ab' => '10.12.0.2', 'bd' => '10.24.0.2' }))
    net.add(:c, Lsr.new(lsr_id: '10.0.0.3', interfaces: { 'ac' => '10.13.0.3', 'cd' => '10.34.0.3' }))
    net.add(:d, Lsr.new(lsr_id: '10.0.0.4', interfaces: { 'bd' => '10.24.0.4', 'cd' => '10.34.0.4' }, **d))
    net.link(:ab, [:a, 'ab'], [:b, 'ab'])
    net.link(:ac, [:a, 'ac'], [:c, 'ac'])
    net.link(:bd, [:b, 'bd'], [:d, 'bd'])
    net.link(:cd, [:c, 'cd'], [:d, 'cd'])
    net.call(:b) { |l, t| l.update_routes([route('10.24.0.4', 'bd', metric: 20)], t) }
    net.call(:c) { |l, t| l.update_routes([route('10.34.0.4', 'cd', metric: 20)], t) }
    net.call(:a) { |l, t| l.update_routes([route('10.12.0.2', 'ab')], t) }
    net.start
    net.run_until(1)
    net
  end

  def test_every_session_comes_up
    net = square
    pairs = { a: 2, b: 2, c: 2, d: 2 }
    pairs.each { |n, count| assert_equal count, net.lsrs[n].sessions.values.count(&:operational?), n.to_s }
  end

  # RFC 5036 2.4.2: A and D are not adjacent. A sends Targeted Hellos
  # to D, which accepts them and answers; their session comes up beside
  # the link sessions, and A holds D's own label for D's FEC, as an
  # L3VPN's PE pair needs.
  def test_a_targeted_session_between_lsrs_not_adjacent
    net = square(a: { targeted: ['10.0.0.4'] }, d: { accept_targeted: true })
    a = net.lsrs[:a]
    d = net.lsrs[:d]
    assert a.sessions['10.0.0.4:0']&.operational?, 'A and D have a session'
    assert_equal [[:targeted, '10.0.0.4:0']], a.adjacencies.keys.select { _1[1] == '10.0.0.4:0' }
    assert_equal :targeted, d.adjacencies[[:targeted, '10.0.0.1:0']][:type]
    assert_equal %w[10.0.0.2:0 10.0.0.3:0 10.0.0.4:0], a.sessions.keys.sort
    assert_equal d.bindings.dig(FEC, :local_label) || 3, a.bindings.dig(FEC, :remote, '10.0.0.4:0')

    plain = square
    assert_nil plain.lsrs[:a].sessions['10.0.0.4:0'], 'no targeted session unless asked'
    refused = square(a: { targeted: ['10.0.0.4'] })
    assert_nil refused.lsrs[:a].sessions['10.0.0.4:0'], 'D does not accept Targeted Hellos'
  end

  def test_the_label_path
    net = square
    a = net.lsrs[:a]
    b = net.lsrs[:b]
    b_label = b.bindings.dig(FEC, :local_label)
    assert_equal [{ via: '10.12.0.2', dev: 'ab', weight: 1, label: b_label }], a.overlays.dig(FEC, :next_hops)
    # b pops to d, the egress, which mapped implicit null.
    assert_equal [{ via: '10.24.0.4', dev: 'bd', label: :pop }], b.label_routes.dig(b_label, :next_hops)
  end

  # Liberal retention (RFC 5036 2.6.2.2): a keeps c's label while b is
  # the next hop, and uses it at once when the IGP moves to c, with no
  # message.
  def test_a_next_hop_change_uses_the_label_already_kept
    net = square
    a = net.lsrs[:a]
    c_label = net.lsrs[:c].bindings.dig(FEC, :local_label)
    assert_equal c_label, a.bindings.dig(FEC, :remote, '10.0.0.3:0')
    sent = net.sent.size
    net.call(:a) { |l, t| l.update_routes([route('10.13.0.3', 'ac')], t) }
    assert_equal [{ via: '10.13.0.3', dev: 'ac', weight: 1, label: c_label }], a.overlays.dig(FEC, :next_hops)
    assert_equal ['10.0.0.3:0'], a.bindings.dig(FEC, :in_use)
    assert_equal sent, net.sent.size, 'nothing sent: the label was there'
  end

  # A link's sessions go: the IGP moves, and the label follows; the
  # labels of the gone session go with it.
  def test_a_link_down
    net = square
    a = net.lsrs[:a]
    net.cut(:a, :b)
    assert_nil a.bindings.dig(FEC, :remote, '10.0.0.2:0')
    assert_equal :next_hop_unlabelled, a.overlays.dig(FEC, :reason)
    net.call(:a) { |l, t| l.update_routes([route('10.13.0.3', 'ac')], t) }
    assert a.overlays.dig(FEC, :installed)
  end
end
