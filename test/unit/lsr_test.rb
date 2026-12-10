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

class Lsr_Test < Test::Unit::TestCase
  include LDP

  R = Lsr::Route
  H = Lsr::NextHop
  OSPF = 188

  def route(prefix, via, dev, metric: 20, protocol: OSPF, **opts)
    R.new(prefix: prefix, metric: metric, protocol: protocol, next_hops: [H.new(via: via, dev: dev)], **opts)
  end

  # u -- d, upstream and downstream. d's loopback 10.0.0.2 is the FEC.
  #   u: 10.0.0.1, e0 10.1.0.1
  #   d: 10.0.0.2, e0 10.1.0.2
  def pair(u_opts: {}, d_opts: {})
    net = TestNet.new
    net.add(:u, Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' }, **u_opts))
    net.add(:d, Lsr.new(lsr_id: '10.0.0.2', interfaces: { 'e0' => '10.1.0.2' }, **d_opts))
    net.link(:l, %i[u e0].then { [_1[0], 'e0'] }, [:d, 'e0'])
    net
  end

  # u -- m -- d: upstream, middle, downstream. The middle is the Lsr
  # under test; d's loopback is the FEC.
  def chain(m_opts: {})
    net = TestNet.new
    net.add(:u, Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' }))
    net.add(:m, Lsr.new(lsr_id: '10.0.0.5', interfaces: { 'e0' => '10.1.0.5', 'e1' => '10.2.0.5' }, **m_opts))
    net.add(:d, Lsr.new(lsr_id: '10.0.0.9', interfaces: { 'e1' => '10.2.0.9' }))
    net.link(:um, [:u, 'e0'], [:m, 'e0'])
    net.link(:md, [:m, 'e1'], [:d, 'e1'])
    net.call(:u) { |l, t| l.update_routes([route('10.0.0.9/32', '10.1.0.5', 'e0', metric: 30)], t) }
    net.call(:m) { |l, t| l.update_routes([route('10.0.0.9/32', '10.2.0.9', 'e1'), route('10.0.0.1/32', '10.1.0.1', 'e0')], t) }
    net
  end

  def m_label(net)
    net.lsrs[:m].bindings.dig('10.0.0.9/32', :local_label)
  end

  # d says something to m on its session, its label base unchanged.
  def from_d(net, *messages)
    s = net.lsrs[:d].sessions['10.0.0.5:0']
    net.call(:d) { |l, t| l.send(:send_to, s, messages, t) }
  end

  def withdraw_from_d(net)
    from_d(net, { type: :label_withdraw, fec: [{ prefix: '10.0.0.9/32' }], label: 3 })
  end

  def test_a_hello_makes_an_adjacency_and_a_session
    lsr = Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' })
    hello = PDU.new(ldp_id: '10.0.0.2:0', messages: [{ type: :hello, message_id: 0, common_hello: { hold_time: 0 },
                                                       transport_address: '10.0.0.2' }])
    acts = lsr.receive_hello('e0', '10.1.0.2', hello.encode, 0)
    adj = lsr.adjacencies[['e0', '10.0.0.2:0']]
    # RFC 5036 3.5.2: 0 means 15 s, and the smaller of the two is used.
    assert_equal 15, adj[:hold_time]
    assert_equal '10.0.0.2', adj[:transport_address]
    assert_equal :passive, lsr.sessions['10.0.0.2:0'].role
    assert_equal %i[adjacency_up session_created], acts.map(&:kind)
  end

  def g_hello(gtsm:, targeted: false, id: '10.0.0.2')
    PDU.new(ldp_id: "#{id}:0", messages: [{ type: :hello, message_id: 0,
                                            common_hello: { hold_time: 0, gtsm: gtsm, targeted: targeted },
                                            transport_address: id }]).encode
  end

  # RFC 6720 2.2: unless configured otherwise, a Link Hello sets G.
  def test_link_hellos_set_g_unless_gtsm_is_off
    on = Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' })
    off = Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' }, gtsm: false)
    assert_equal [true], on.start(0).map { _1.pdu.messages.first.common_hello.gtsm? }
    assert_equal [false], off.start(0).map { _1.pdu.messages.first.common_hello.gtsm? }
  end

  # RFC 6720 2.3: GTSM when both Hellos set G, and not when the peer's
  # does not, or when ours does not.
  def test_gtsm_when_both_hellos_set_g
    lsr = Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' })
    acts = lsr.receive_hello('e0', '10.1.0.2', g_hello(gtsm: true), 0)
    sec = acts.grep(Lsr::Secure)
    assert_equal [['10.0.0.2:0', '10.0.0.2', nil, 255]], sec.map(&:to_a)
    assert_equal [true, nil], lsr.sessions['10.0.0.2:0'].to_hash.values_at(:gtsm, :authentication)
    assert_empty lsr.receive_hello('e0', '10.1.0.2', g_hello(gtsm: true), 1).grep(Lsr::Secure), 'no change, no Secure'
    # The peer stops setting G: the next connection has no GTSM.
    acts = lsr.receive_hello('e0', '10.1.0.2', g_hello(gtsm: false), 2)
    assert_equal [['10.0.0.2:0', '10.0.0.2', nil, nil]], acts.grep(Lsr::Secure).map(&:to_a)
    assert_equal false, lsr.sessions['10.0.0.2:0'].gtsm

    plain = Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' })
    assert_empty plain.receive_hello('e0', '10.1.0.2', g_hello(gtsm: false), 0).grep(Lsr::Secure)
    off = Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' }, gtsm: false)
    assert_empty off.receive_hello('e0', '10.1.0.2', g_hello(gtsm: true), 0).grep(Lsr::Secure)
    assert_equal false, off.sessions['10.0.0.2:0'].gtsm
  end

  # RFC 6720 2.1: G is ignored in a Targeted Hello.
  def test_g_in_a_targeted_hello_is_ignored
    lsr = Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' })
    assert_empty lsr.receive_hello('e0', '10.1.0.2', g_hello(gtsm: true, targeted: true), 0).grep(Lsr::Secure)
  end

  # RFC 5036 2.9.2: the peer's password goes to the sockets before the
  # Connect; and the key never shows in a log line.
  def test_a_password_secures_the_session_before_it_connects
    lsr = Lsr.new(lsr_id: '10.0.0.9', interfaces: { 'e0' => '10.1.0.1' }, gtsm: false,
                  passwords: { '10.0.0.2' => 'sekrit' })
    acts = lsr.receive_hello('e0', '10.1.0.2', g_hello(gtsm: false), 0)
    sec = acts.grep(Lsr::Secure).first
    assert_equal ['10.0.0.2', 'sekrit', nil], [sec.address, sec.password, sec.min_ttl]
    assert_operator acts.index(sec), :<, acts.index { _1.is_a?(Lsr::Connect) }
    assert_equal :md5, lsr.sessions['10.0.0.2:0'].authentication
    refute_match(/sekrit/, sec.to_s + sec.inspect)
  end

  # RFC 5036 2.9.2: an LSR configured for MD5 ignores Hellos from an
  # LSR it has no password for.
  def test_a_hello_without_a_password_is_ignored
    lsr = Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' }, passwords: { '10.0.0.3' => 'x' })
    acts = lsr.receive_hello('e0', '10.1.0.2', g_hello(gtsm: true), 0)
    assert_empty lsr.adjacencies
    assert_empty lsr.sessions
    assert_equal [['hello_without_password']], acts.map { _1.data[:findings].map { |f| f[/\A\w+/] } }
  end

  def t_hello(id: '10.0.0.2', hold: 0, request: true, transport: id)
    PDU.new(ldp_id: "#{id}:0", messages: [{ type: :hello, message_id: 0,
                                            common_hello: { hold_time: hold, targeted: true, request_targeted: request },
                                            transport_address: transport }]).encode
  end

  def targeted_lsr(**o) = Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' }, **o)

  # RFC 5036 2.4.2 and 3.5.2: a Targeted Hello to each configured
  # address, T and R set, with the hold time we propose.
  def test_targeted_hellos_to_each_target
    lsr = targeted_lsr(targeted: ['10.0.0.2'])
    sent = lsr.start(0).grep(Lsr::SendTargetedHello)
    assert_equal ['10.0.0.2'], sent.map(&:address)
    c = sent.first.pdu.messages.first.common_hello
    assert_equal [true, true, 45], [c.targeted?, c.request_targeted?, c.hold_time]
    assert_equal '10.0.0.1', sent.first.pdu.messages.first.transport_address.address
    assert_equal ['10.0.0.2'], lsr.tick(5).grep(Lsr::SendTargetedHello).map(&:address), 'each hello_interval'
  end

  # 3.5.2.1: acceptable from an address we send to; 0 means 45 s.
  def test_a_targeted_hello_from_a_target_makes_an_adjacency_and_a_session
    lsr = targeted_lsr(targeted: ['10.0.0.2'])
    acts = lsr.receive_hello(nil, '10.0.0.2', t_hello, 0)
    adj = lsr.adjacencies[[:targeted, '10.0.0.2:0']]
    assert_equal [:targeted, nil, 45, '10.0.0.2'], adj.values_at(:type, :interface, :hold_time, :transport_address)
    assert_equal %i[adjacency_up session_created], acts.grep(Lsr::Event).map(&:kind)
    assert_empty acts.grep(Lsr::SendTargetedHello), 'we send to it already'
    lsr.receive_hello(nil, '10.0.0.2', t_hello(hold: 30), 1)
    assert_equal 30, lsr.adjacencies[[:targeted, '10.0.0.2:0']][:hold_time], 'the smaller'
  end

  # 3.5.2.1: from any other address, not acceptable unless configured.
  def test_a_targeted_hello_not_accepted_is_ignored
    lsr = targeted_lsr
    acts = lsr.receive_hello(nil, '10.0.0.2', t_hello, 0)
    assert_empty lsr.adjacencies
    assert_empty lsr.sessions
    assert_equal [:targeted_ignored], acts.map(&:kind)
  end

  # 3.5.2, R: an LSR that accepts Targeted Hellos answers one with R
  # set, at once and each interval, R clear, while the adjacency lives.
  def test_accept_targeted_answers_a_request
    lsr = targeted_lsr(accept_targeted: true)
    assert_empty lsr.start(0).grep(Lsr::SendTargetedHello), 'no target of its own'
    acts = lsr.receive_hello(nil, '10.0.0.2', t_hello, 0)
    answer = acts.grep(Lsr::SendTargetedHello)
    assert_equal ['10.0.0.2'], answer.map(&:address)
    assert_equal [true, false], answer.first.pdu.messages.first.common_hello.then { [_1.targeted?, _1.request_targeted?] }
    assert_equal :targeted, lsr.adjacencies[[:targeted, '10.0.0.2:0']][:type]
    assert_equal ['10.0.0.2'], lsr.tick(5).grep(Lsr::SendTargetedHello).map(&:address)
    assert_empty lsr.receive_hello(nil, '10.0.0.2', t_hello, 6).grep(Lsr::SendTargetedHello), 'answered already'
    # The adjacency goes after its hold time: no more answers, and the
    # session goes with it (2.5.5).
    out = lsr.tick(6 + 45)
    assert_include out.grep(Lsr::Event).map(&:kind), :session_deleted
    assert_empty lsr.tick(60).grep(Lsr::SendTargetedHello)
    # A Hello with R clear gets no answer.
    lsr2 = targeted_lsr(accept_targeted: true)
    assert_empty lsr2.receive_hello(nil, '10.0.0.2', t_hello(request: false), 0).grep(Lsr::SendTargetedHello)
  end

  # A peer with a link and a targeted adjacency keeps its session while
  # either lives; GTSM follows its Link Hellos.
  def test_link_and_targeted_adjacencies_of_one_peer
    lsr = targeted_lsr(targeted: ['10.0.0.2'])
    lsr.receive_hello('e0', '10.1.0.2', g_hello(gtsm: true), 0)
    acts = lsr.receive_hello(nil, '10.0.0.2', t_hello, 1)
    assert_empty acts.grep(Lsr::Secure), 'the targeted adjacency leaves GTSM as it was'
    assert_equal 2, lsr.adjacencies.size
    assert lsr.sessions['10.0.0.2:0'].gtsm
    out = lsr.tick(15)
    assert_equal [[:targeted, '10.0.0.2:0']], lsr.adjacencies.keys, 'the link adjacency went'
    refute_nil lsr.sessions['10.0.0.2:0'], 'the session stays on the targeted one'
    # GTSM ends with the last Link adjacency, at once (RFC 6720 2.1).
    assert_equal [nil], out.grep(Lsr::Secure).map(&:min_ttl)
    refute lsr.sessions['10.0.0.2:0'].gtsm
  end

  # 3.5.1.2.1: a datagram shorter than the header is discarded, with a
  # finding; the codec's constructor still refuses it.
  def test_a_truncated_hello_is_discarded
    lsr = targeted_lsr
    (0..9).each do |n|
      out = lsr.receive_hello('e0', '10.1.0.2', "\x00\x01".b.ljust(n, "\x00").byteslice(0, n), 0)
      assert_equal [:finding], out.map(&:kind), "#{n} octets"
      assert_match(/bad_pdu_length/, out.first.data[:findings].first)
    end
    assert_empty lsr.adjacencies
    assert_raise(ArgumentError) { PDU.new("\x00".b * 9) }
  end

  def test_the_smaller_hello_hold_time
    lsr = Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' }, hello_hold_time: 30)
    hello = PDU.new(ldp_id: '10.0.0.2:0', messages: [{ type: :hello, message_id: 0, common_hello: { hold_time: 45 } }])
    lsr.receive_hello('e0', '10.1.0.2', hello.encode, 0)
    adj = lsr.adjacencies[['e0', '10.0.0.2:0']]
    assert_equal 30, adj[:hold_time]
    # Without a Transport Address TLV, the Hello's source (2.5.2).
    assert_equal '10.1.0.2', adj[:transport_address]
  end

  def test_a_malformed_hello_is_dropped
    lsr = Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' })
    bad = PDU.new(ldp_id: '10.0.0.2:0', version: 2, messages: [{ type: :hello, message_id: 0, common_hello: {} }])
    acts = lsr.receive_hello('e0', '10.1.0.2', bad.encode, 0)
    assert_empty lsr.adjacencies
    assert_equal [:finding], acts.map(&:kind)
  end

  def test_hellos_each_interval_on_each_interface
    net = pair
    net.start
    net.run_until(11)
    hellos = net.log.select { |n, a| n == :u && a.is_a?(Lsr::SendHello) }
    assert_equal 3, hellos.size
    h = hellos.first[1].pdu.messages.first
    assert_equal 15, h.common_hello.hold_time
    assert_equal '10.0.0.1', h.transport_address.address
  end

  def test_two_lsrs_come_up_and_exchange_addresses
    net = pair
    net.start
    net.run_until(1)
    assert net.lsrs[:u].sessions['10.0.0.2:0'].operational?
    assert net.lsrs[:d].sessions['10.0.0.1:0'].operational?
    assert_equal :active, net.lsrs[:d].sessions['10.0.0.1:0'].role
    assert_equal %w[10.1.0.1 10.0.0.1], net.lsrs[:d].peer_addresses['10.0.0.1:0']
  end

  def test_the_last_adjacency_going_ends_the_session
    # RFC 5036 2.5.5
    net = pair
    net.start
    net.run_until(1)
    net.link(:gone, [:d, 'e0'])
    net.run_until(30)
    assert_empty net.lsrs[:u].sessions
    assert_equal [['10.0.0.2:0', :hold_timer_expired]],
                 net.sent(:u).flat_map { |_, a| a.pdu.messages.grep(Message::Notification).map { [a.peer, _1.status.code_name] } }
                    .select { _2 == :hold_timer_expired }
  end

  def test_independent_control_maps_a_fec_at_once
    # RFC 5036 2.6.1.1: before the next hop has given a label.
    net = chain
    net.hold { |from, act| from == :d && act.is_a?(Lsr::Send) && act.pdu.messages.any?(Message::LabelMapping) }
    net.start
    net.run_until(1)
    # m binds u's loopback first, 24000, then d's.
    assert_equal 24_001, m_label(net)
    assert_equal({ '10.0.0.5:0' => 24_001 }, net.lsrs[:u].bindings.dig('10.0.0.9/32', :remote))
  end

  def test_ordered_control_maps_only_after_the_next_hops_label
    # RFC 5036 2.6.1.2
    net = chain(m_opts: { control: :ordered })
    net.hold { |from, act| from == :d && act.is_a?(Lsr::Send) && act.pdu.messages.any?(Message::LabelMapping) }
    net.start
    net.run_until(1)
    assert_nil m_label(net)
    # As the egress, its own address is mapped at once.
    assert_equal 3, net.lsrs[:m].bindings.dig('10.0.0.5/32', :local_label)
    net.hold { false }
    net.release_held
    refute_nil m_label(net)
    assert_equal({ '10.0.0.5:0' => m_label(net) }, net.lsrs[:u].bindings.dig('10.0.0.9/32', :remote))
  end

  def test_ordered_control_after_a_loss
    # The owner's answer 3: the downstream mapping withdrawn while
    # upstream holds the label: withdrawn upstream, and mapped again only
    # when the downstream mapping comes back.
    net = chain(m_opts: { control: :ordered })
    net.start
    net.run_until(1)
    first = m_label(net)
    refute_nil first
    net.hold { |from, act| from == :u && act.is_a?(Lsr::Send) && act.pdu.messages.any?(Message::LabelRelease) }
    withdraw_from_d(net)
    assert_nil m_label(net)
    assert_nil net.lsrs[:u].bindings.dig('10.0.0.9/32', :remote, '10.0.0.5:0')
    w = net.sent(:m).select { _2.peer == '10.0.0.1:0' }.flat_map { _2.pdu.messages }.grep(Message::LabelWithdraw)
    assert_equal [['10.0.0.9/32', first]], w.map { [_1.fec.fec.first.prefix, _1.label.label] }
    from_d(net, { type: :label_mapping, fec: [{ prefix: '10.0.0.9/32' }], label: 3 })
    second = m_label(net)
    refute_nil second
    # A new label: the first waits for u's Release.
    refute_equal first, second
    assert_equal ['10.0.0.1:0'], net.lsrs[:m].labels[first][:withdrawn]
    assert_equal({ '10.0.0.5:0' => second }, net.lsrs[:u].bindings.dig('10.0.0.9/32', :remote))
  end

  def test_a_withdrawn_label_is_free_only_after_every_release
    # RFC 5036 A.1.4 (LRl.12, LRl.13) and A.2.3 (SWd.2): the delayed
    # Release of the design.
    net = chain(m_opts: { labels: 24_000..24_002 })
    net.start
    net.run_until(1)
    m = net.lsrs[:m]
    held = m_label(net)
    assert_equal 24_001, held
    net.hold { |from, act| from == :u && act.is_a?(Lsr::Send) && act.pdu.messages.any?(Message::LabelRelease) }
    net.call(:m) { |l, t| l.update_routes([route('10.0.0.1/32', '10.1.0.1', 'e0')], t) }
    assert_nil m_label(net)
    assert_equal ['10.0.0.1:0'], m.labels[held][:withdrawn]
    # New FECs take the free labels; the held one is never given.
    fecs = %w[10.0.0.20/32 10.0.0.21/32 10.0.0.22/32 10.0.0.23/32]
    net.call(:m) { |l, t| l.update_routes([route('10.0.0.1/32', '10.1.0.1', 'e0')] + fecs.map { route(_1, '10.2.0.9', 'e1') }, t) }
    given = fecs.map { m.bindings.dig(_1, :local_label) }
    assert_equal [24_002, nil, nil, nil], given
    assert_equal 0, m.free_labels
    assert_equal 3, net.events(:labels_exhausted).count { _1[0] == :m }
    # The Release comes: the label is free, and the next FEC waiting
    # takes it at once.
    net.hold { false }
    net.release_held
    assert_equal '10.0.0.21/32', m.labels[held][:fec]
    assert_empty m.labels[held][:withdrawn]
    assert_equal [24_002, 24_001, nil, nil], fecs.map { m.bindings.dig(_1, :local_label) }
  end

  def test_a_downstream_withdraw_during_a_held_release
    # The design: the label route goes at once; the label stays reserved
    # and is free only after the upstream Release.
    net = chain
    net.start
    net.run_until(1)
    m = net.lsrs[:m]
    label = m_label(net)
    assert_equal [{ via: '10.2.0.9', dev: 'e1', label: :pop }], m.label_routes.dig(label, :next_hops)
    withdraw_from_d(net)
    assert_nil m.label_routes[label]
    assert m.labels.key?(label)
    net.hold { |from, act| from == :u && act.is_a?(Lsr::Send) && act.pdu.messages.any?(Message::LabelRelease) }
    net.call(:m) { |l, t| l.update_routes([route('10.0.0.1/32', '10.1.0.1', 'e0')], t) }
    assert_equal ['10.0.0.1:0'], m.labels[label][:withdrawn]
    net.hold { false }
    net.release_held
    refute m.labels.key?(label)
  end

  def test_a_new_label_from_the_same_peer_releases_the_old
    # RFC 5036 A.1.2, LMp.10a
    net = chain
    net.start
    net.run_until(1)
    d = net.lsrs[:d]
    s = d.sessions['10.0.0.5:0']
    net.call(:d) { |l, t| l.send(:send_to, s, [{ type: :label_mapping, fec: [{ prefix: '10.0.0.77/32' }], label: 500 }], t) }
    net.call(:d) { |l, t| l.send(:send_to, s, [{ type: :label_mapping, fec: [{ prefix: '10.0.0.77/32' }], label: 501 }], t) }
    rel = net.sent(:m).flat_map { _2.pdu.messages }.grep(Message::LabelRelease)
    assert_equal [['10.0.0.77/32', 500]], rel.map { [_1.fec.fec.first.prefix, _1.label.label] }
    assert_equal 501, net.lsrs[:m].bindings.dig('10.0.0.77/32', :remote, '10.0.0.9:0')
  end

  def test_a_withdraw_is_answered_with_a_release
    # RFC 5036 3.5.10.1, A.1.5 LWd.2; the wildcard withdraws them all.
    net = chain
    net.start
    net.run_until(1)
    s = net.lsrs[:d].sessions['10.0.0.5:0']
    net.call(:d) { |l, t| l.send(:send_to, s, [{ type: :label_withdraw, fec: [{ wildcard: true }] }], t) }
    rel = net.sent(:m).flat_map { _2.pdu.messages }.grep(Message::LabelRelease)
    assert_equal [FEC::Wildcard], rel.map { _1.fec.fec.first.class }
    assert_empty(net.lsrs[:m].bindings.select { |_, b| b[:remote].key?('10.0.0.9:0') })
  end

  def test_liberal_retention_keeps_a_label_from_a_peer_that_is_not_the_next_hop
    # RFC 5036 2.6.2.2: and the next hop's change uses it at once.
    net = TestNet.new
    net.add(:a, Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1', 'e1' => '10.3.0.1' }))
    net.add(:b, Lsr.new(lsr_id: '10.0.0.2', interfaces: { 'e0' => '10.1.0.2' }))
    net.add(:c, Lsr.new(lsr_id: '10.0.0.3', interfaces: { 'e1' => '10.3.0.3' }))
    net.link(:ab, [:a, 'e0'], [:b, 'e0'])
    net.link(:ac, [:a, 'e1'], [:c, 'e1'])
    net.call(:b) { |l, t| l.update_routes([route('10.0.0.9/32', '10.9.0.9', 'x')], t) }
    net.call(:c) { |l, t| l.update_routes([route('10.0.0.9/32', '10.9.0.9', 'x')], t) }
    net.call(:a) { |l, t| l.update_routes([route('10.0.0.9/32', '10.1.0.2', 'e0')], t) }
    net.start
    net.run_until(1)
    a = net.lsrs[:a]
    assert_equal({ '10.0.0.2:0' => 24_000, '10.0.0.3:0' => 24_000 }, a.bindings.dig('10.0.0.9/32', :remote))
    assert_equal ['10.0.0.2:0'], a.bindings.dig('10.0.0.9/32', :in_use)
    assert_empty net.sent(:a).flat_map { _2.pdu.messages }.grep(Message::LabelRelease)
    net.call(:a) { |l, t| l.update_routes([route('10.0.0.9/32', '10.3.0.3', 'e1')], t) }
    assert_equal [{ via: '10.3.0.3', dev: 'e1', weight: 1, label: 24_000 }], a.overlays.dig('10.0.0.9/32', :next_hops)
    assert_equal ['10.0.0.3:0'], a.bindings.dig('10.0.0.9/32', :in_use)
  end

  def test_a_session_down_drops_the_peers_labels_and_its_holds
    net = chain
    net.start
    net.run_until(1)
    m = net.lsrs[:m]
    label = m_label(net)
    net.hold { |from, act| from == :u && act.is_a?(Lsr::Send) && act.pdu.messages.any?(Message::LabelRelease) }
    net.call(:m) { |l, t| l.update_routes([route('10.0.0.1/32', '10.1.0.1', 'e0')], t) }
    assert m.labels.key?(label)
    net.cut(:u, :m)
    refute m.labels.key?(label)
    assert_empty(m.bindings.select { |_, b| b[:remote].key?('10.0.0.1:0') })
  end

  def test_end_of_lib_only_to_a_peer_that_asked
    # RFC 5919 4
    net = pair
    net.start
    net.run_until(1)
    eol = net.sent(:u).flat_map { _2.pdu.messages }.grep(Message::Notification).select { _1.status.code_name == :end_of_lib }
    assert_equal 1, eol.size
    assert_equal [:end_of_lib], net.events(:end_of_lib).select { _1[0] == :d }.map { _1[1][:status] }
    lsr = Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' })
    s = Session.new(local_id: '10.0.0.1:0', peer_id: '10.0.0.2:0', local_address: '10.0.0.1', peer_address: '10.0.0.2')
    s.instance_variable_set(:@peer_capabilities, [])
    out = lsr.send(:session_up, s, 0)
    assert_equal [:address], out.grep(Lsr::Send).flat_map { _1.pdu.messages.map(&:name) }
    assert_empty s.end_of_lib_sent
  end

  def test_a_connection_without_a_hello_is_refused
    lsr = Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1' })
    lsr.accepted('10.0.0.9', 0)
    init = PDU.new(ldp_id: '10.0.0.9:0', messages: [{ type: :initialization, message_id: 1,
                                                       common_session: { receiver_ldp_id: '10.0.0.1:0' } }])
    acts = lsr.receive('10.0.0.9', init.encode, 1)
    assert_equal [:session_rejected_no_hello], acts.grep(Lsr::Send).flat_map { _1.pdu.messages.map { |m| m.status.code_name } }
    assert_equal ['10.0.0.9'], acts.grep(Lsr::Close).map(&:address)
    assert_empty lsr.sessions
  end

  def test_a_label_request_is_answered
    net = chain
    net.start
    net.run_until(1)
    s = net.lsrs[:u].sessions['10.0.0.5:0']
    net.call(:u) { |l, t| l.send(:send_to, s, [{ type: :label_request, fec: [{ prefix: '10.0.0.9/32' }] }, { type: :label_request, fec: [{ prefix: '10.0.0.66/32' }] }], t) }
    got = net.sent(:m).select { _2.peer == '10.0.0.1:0' }.last(2).flat_map { _2.pdu.messages }
    assert_equal %i[label_mapping notification], got.map(&:name)
    assert_equal m_label(net), got[0].label.label
    assert_equal :no_route, got[1].status.code_name
  end

  def test_every_local_label_is_in_the_block
    net = chain(m_opts: { labels: 30_000..30_009 })
    net.call(:m) { |l, t| l.update_routes((1..8).map { route("10.0.1.#{_1}/32", '10.2.0.9', 'e1') }, t) }
    net.start
    net.run_until(1)
    m = net.lsrs[:m]
    labels = m.bindings.values.filter_map { _1[:local_label] }
    assert_equal 8, labels.count { (30_000..30_009).cover?(_1) }
    assert(labels.all? { _1 == 3 || (30_000..30_009).cover?(_1) })
    assert(m.label_routes.keys.all? { (30_000..30_009).cover?(_1) })
  end

  def test_fecs_are_host_routes_unless_all
    net = chain
    net.call(:m) { |l, t| l.update_routes([route('10.0.0.9/32', '10.2.0.9', 'e1'), route('10.7.0.0/24', '10.2.0.9', 'e1')], t) }
    assert_nil net.lsrs[:m].bindings['10.7.0.0/24']
    all = chain(m_opts: { fecs: :all })
    all.call(:m) { |l, t| l.update_routes([route('10.7.0.0/24', '10.2.0.9', 'e1')], t) }
    assert_equal 24_000, all.lsrs[:m].bindings.dig('10.7.0.0/24', :local_label)
  end

  # The overlay's table, row by row (routescope docs/design/ldp.md).

  def overlay_net
    net = chain
    net.start
    net.run_until(1)
    net
  end

  def test_overlay_installed
    net = overlay_net
    o = net.lsrs[:u].overlays['10.0.0.9/32']
    assert_equal({ installed: true, metric: 29, next_hops: [{ via: '10.1.0.5', dev: 'e0', weight: 1, label: 24_001 }] }, o)
  end

  def test_overlay_metric_zero
    net = overlay_net
    net.call(:u) { |l, t| l.update_routes([route('10.0.0.9/32', '10.1.0.5', 'e0', metric: 0)], t) }
    assert_equal({ installed: false, reason: :metric_zero }, net.lsrs[:u].overlays['10.0.0.9/32'])
  end

  def test_overlay_not_eligible
    net = overlay_net
    net.call(:u) do |l, t|
      l.update_routes([route('10.0.0.9/32', '10.1.0.5', 'e0', protocol: 4), route('10.0.0.5/32', '10.1.0.5', 'e0', table: 100)], t)
    end
    assert_equal :not_eligible, net.lsrs[:u].overlays.dig('10.0.0.9/32', :reason)
    assert_equal :not_eligible, net.lsrs[:u].overlays.dig('10.0.0.5/32', :reason)
  end

  # routescope docs/design/ldp.md, amendment 1: a member with no label
  # is left out, and the others carry the prefix with their labels.
  def test_overlay_leaves_out_an_unlabelled_member
    net = overlay_net
    two = R.new(prefix: '10.0.0.9/32', metric: 30, protocol: OSPF,
                next_hops: [H.new(via: '10.1.0.5', dev: 'e0'), H.new(via: '10.1.0.99', dev: 'e0')])
    net.call(:u) { |l, t| l.update_routes([two], t) }
    assert_equal({ installed: true, metric: 29, next_hops: [{ via: '10.1.0.5', dev: 'e0', weight: 1, label: 24_001 }],
                   unlabelled: ['10.1.0.99'] }, net.lsrs[:u].overlays['10.0.0.9/32'])
  end

  # The member comes back with its label: ECMP again, nothing left out.
  def test_overlay_takes_a_member_back_with_its_label
    net = overlay_net
    two = R.new(prefix: '10.0.0.9/32', metric: 30, protocol: OSPF,
                next_hops: [H.new(via: '10.1.0.5', dev: 'e0'), H.new(via: '10.1.0.99', dev: 'e0')])
    net.call(:u) { |l, t| l.update_routes([two], t) }
    one = R.new(prefix: '10.0.0.9/32', metric: 30, protocol: OSPF, next_hops: [H.new(via: '10.1.0.5', dev: 'e0')])
    net.call(:u) { |l, t| l.update_routes([one], t) }
    assert_equal({ installed: true, metric: 29, next_hops: [{ via: '10.1.0.5', dev: 'e0', weight: 1, label: 24_001 }] },
                 net.lsrs[:u].overlays['10.0.0.9/32'])
  end

  # No member with a label or implicit null: no overlay, as before.
  def test_overlay_next_hop_unlabelled
    net = overlay_net
    none = R.new(prefix: '10.0.0.9/32', metric: 30, protocol: OSPF,
                 next_hops: [H.new(via: '10.1.0.98', dev: 'e0'), H.new(via: '10.1.0.99', dev: 'e0')])
    net.call(:u) { |l, t| l.update_routes([none], t) }
    assert_equal({ installed: false, reason: :next_hop_unlabelled, next_hops: ['10.1.0.98', '10.1.0.99'] },
                 net.lsrs[:u].overlays['10.0.0.9/32'])
  end

  # The members left are all implicit null, one left out: the overlay is
  # installed, with no label, since it steers away from the unlabelled
  # member and so is not the IGP's route.
  def test_overlay_of_implicit_null_with_a_member_left_out
    net = overlay_net
    m = net.lsrs[:m]
    two = R.new(prefix: '10.0.0.9/32', metric: 30, protocol: OSPF,
                next_hops: [H.new(via: '10.2.0.9', dev: 'e1'), H.new(via: '10.2.0.99', dev: 'e1')])
    net.call(:m) { |l, t| l.update_routes([two, route('10.0.0.1/32', '10.1.0.1', 'e0')], t) }
    assert_equal({ installed: true, metric: 29, next_hops: [{ via: '10.2.0.9', dev: 'e1', weight: 1, label: nil }],
                   unlabelled: ['10.2.0.99'] }, m.overlays['10.0.0.9/32'])
  end

  # Ordered control maps a FEC once one member has a label, since the
  # label route and the overlay forward on the usable members alone.
  def test_ordered_maps_with_one_member_labelled
    net = chain(m_opts: { control: :ordered })
    net.start
    net.run_until(1)
    m = net.lsrs[:m]
    two = R.new(prefix: '10.0.0.9/32', metric: 30, protocol: OSPF,
                next_hops: [H.new(via: '10.2.0.9', dev: 'e1'), H.new(via: '10.2.0.99', dev: 'e1')])
    net.call(:m) { |l, t| l.update_routes([two, route('10.0.0.1/32', '10.1.0.1', 'e0')], t) }
    net.run_until(2)
    assert m.bindings.dig('10.0.0.9/32', :local_label), 'm still maps 10.0.0.9/32'
    assert net.lsrs[:u].bindings.dig('10.0.0.9/32', :remote, '10.0.0.5:0'), 'u holds m\'s label'
  end

  # At transit too: the label route swaps or pops on the usable members,
  # and a member with no label is left out.
  def test_label_route_leaves_out_an_unlabelled_member
    net = overlay_net
    m = net.lsrs[:m]
    label = m_label(net)
    two = R.new(prefix: '10.0.0.9/32', metric: 30, protocol: OSPF,
                next_hops: [H.new(via: '10.2.0.9', dev: 'e1'), H.new(via: '10.2.0.99', dev: 'e1')])
    net.call(:m) { |l, t| l.update_routes([two, route('10.0.0.1/32', '10.1.0.1', 'e0')], t) }
    assert_equal [{ via: '10.2.0.9', dev: 'e1', label: :pop }], m.label_routes.dig(label, :next_hops)
  end

  def test_overlay_implicit_null
    net = overlay_net
    net.call(:u) { |l, t| l.update_routes([route('10.0.0.5/32', '10.1.0.5', 'e0')], t) }
    assert_equal({ installed: false, reason: :implicit_null }, net.lsrs[:u].overlays['10.0.0.5/32'])
  end

  def test_overlay_multipath_with_a_label_and_implicit_null
    net = TestNet.new
    net.add(:a, Lsr.new(lsr_id: '10.0.0.1', interfaces: { 'e0' => '10.1.0.1', 'e1' => '10.3.0.1' }))
    net.add(:b, Lsr.new(lsr_id: '10.0.0.2', interfaces: { 'e0' => '10.1.0.2' }))
    net.add(:c, Lsr.new(lsr_id: '10.0.0.3', interfaces: { 'e1' => '10.3.0.3' }, addresses: ['10.0.0.9']))
    net.link(:ab, [:a, 'e0'], [:b, 'e0'])
    net.link(:ac, [:a, 'e1'], [:c, 'e1'])
    net.call(:b) { |l, t| l.update_routes([route('10.0.0.9/32', '10.9.0.9', 'x')], t) }
    two = R.new(prefix: '10.0.0.9/32', metric: 30, protocol: OSPF,
                next_hops: [H.new(via: '10.1.0.2', dev: 'e0', weight: 1), H.new(via: '10.3.0.3', dev: 'e1', weight: 2)])
    net.call(:a) { |l, t| l.update_routes([two], t) }
    net.start
    net.run_until(1)
    assert_equal({ installed: true, metric: 29,
                   next_hops: [{ via: '10.1.0.2', dev: 'e0', weight: 1, label: 24_000 },
                               { via: '10.3.0.3', dev: 'e1', weight: 2, label: nil }] },
                 net.lsrs[:a].overlays['10.0.0.9/32'])
  end

  def test_overlay_removed_when_the_igp_route_goes
    net = overlay_net
    before = net.events(:forwarding).size
    net.call(:u) { |l, t| l.update_routes([], t) }
    assert_nil net.lsrs[:u].overlays['10.0.0.9/32']
    assert_equal before + 1, net.events(:forwarding).size
  end

  # The kernel uses the route of lowest metric for a prefix (a backup
  # at a higher metric sits beside it in a dump), whatever the order.
  def test_the_route_of_lowest_metric_is_used
    primary = route('10.0.0.9/32', '10.1.0.5', 'e0', metric: 10)
    backup = route('10.0.0.9/32', '10.2.0.5', 'e1', metric: 20)
    [[primary, backup], [backup, primary]].each do |dump|
      lsr = Lsr.new(lsr_id: '10.0.0.1')
      lsr.update_routes(dump, 0)
      assert_equal [['10.1.0.5', 'e0']], lsr.send(:next_hops, '10.0.0.9/32').map { _1.values_at(:via, :dev) },
                   dump.map(&:metric).inspect
    end
  end

  def test_our_own_ldp_routes_are_not_fecs
    lsr = Lsr.new(lsr_id: '10.0.0.1')
    lsr.update_routes([route('10.0.0.9/32', '10.1.0.5', 'e0', protocol: Lsr::PROTO_LDP)], 0)
    assert_empty lsr.overlays
    assert_nil lsr.bindings['10.0.0.9/32']
  end

  def test_bad_settings_are_refused
    assert_raise(ArgumentError) { Lsr.new(lsr_id: '10.0.0.1', control: :eager) }
    assert_raise(ArgumentError) { Lsr.new(lsr_id: '10.0.0.1', fecs: :some) }
  end
end
