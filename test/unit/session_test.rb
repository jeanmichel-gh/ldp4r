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

class Session_Test < Test::Unit::TestCase
  include LDP

  A_ID = '10.0.0.3:0'
  B_ID = '10.0.0.2:0'

  def active(**opts)
    Session.new(local_id: A_ID, peer_id: B_ID, local_address: '10.88.0.3', peer_address: '10.88.0.2', **opts)
  end

  def passive(**opts)
    Session.new(local_id: B_ID, peer_id: A_ID, local_address: '10.88.0.2', peer_address: '10.88.0.3', **opts)
  end

  def sends(actions)
    actions.grep(Session::Send).map(&:pdu)
  end

  def names(actions)
    sends(actions).flat_map { _1.messages.map(&:name) }
  end

  def pdu(id, *messages)
    PDU.new(ldp_id: id, messages: messages.each_with_index.map { |m, i| { message_id: i + 1 }.merge(m) })
  end

  def init_from(id, to, **cs)
    { type: :initialization, common_session: { keepalive_time: 180, receiver_ldp_id: to }.merge(cs),
      optional: [{ type: :unrecognized_notification }] }
  end

  # Delivers each side's Sends to the other until neither has more.
  def converse(a, b, first, now = 1)
    queue = [[b, first]]
    until queue.empty?
      to, acts = queue.shift
      other = to.equal?(a) ? b : a
      sends(acts).each { queue << [other, to.receive(_1.encode, now)] }
    end
  end

  def up_pair(**opts)
    a = active(**opts)
    b = passive
    a.start(0)
    b.connected(0)
    converse(a, b, a.connected(0))
    [a, b]
  end

  def test_the_higher_transport_address_is_active
    # RFC 5036 2.5.2
    assert_equal :active, Session.role('10.88.0.3', '10.88.0.2')
    assert_equal :passive, Session.role('10.88.0.2', '10.88.0.3')
    assert_equal :active, Session.role('10.0.0.10', '9.255.255.255')
    assert_nil Session.role('10.0.0.1', '2001:db8::1')
  end

  def test_only_the_active_side_connects
    assert_equal [Session::Connect.new('10.88.0.2')], active.start(0)
    assert_empty passive.start(0)
  end

  def test_the_active_side_sends_initialization_and_goes_to_opensent
    s = active
    s.start(0)
    acts = s.connected(0)
    assert_equal [:initialization], names(acts)
    assert_equal %i[non_existent initialized opensent], [acts.grep(Session::StateChange).first.from] + acts.grep(Session::StateChange).map(&:to)
    init = sends(acts).first.messages.first
    assert_equal B_ID, init.common_session.receiver_ldp_id
    assert_equal Session::CAPABILITIES, init.tlvs.grep(TLV::Capability).map(&:name)
  end

  def test_both_sides_come_up
    a, b = up_pair
    assert_equal :operational, a.state
    assert_equal :operational, b.state
    assert_equal({ initialization: 1, keepalive: 1 }, a.sent)
    assert_equal({ initialization: 1, keepalive: 1 }, b.received)
    assert_equal Session::CAPABILITIES, a.peer_capabilities
    assert_equal :downstream_unsolicited, a.mode
  end

  def test_initialization_and_keepalive_in_one_pdu
    s = active
    s.start(0)
    s.connected(0)
    acts = s.receive(pdu(B_ID, init_from(B_ID, A_ID), { type: :keepalive }).encode, 1)
    assert_equal [:keepalive], names(acts)
    assert_equal :operational, s.state
  end

  def test_the_smaller_keepalive_time_and_max_pdu_length
    # RFC 5036 3.5.3
    s = active(keepalive_time: 90, max_pdu_length: 6000)
    s.start(0)
    s.connected(0)
    s.receive(pdu(B_ID, init_from(B_ID, A_ID, keepalive_time: 30, max_pdu_length: 5000), { type: :keepalive }).encode, 1)
    assert_equal 30, s.keepalive_time
    assert_equal 5000, s.max_pdu_length
    s2 = active
    s2.start(0)
    s2.connected(0)
    s2.receive(pdu(B_ID, init_from(B_ID, A_ID, max_pdu_length: 255), { type: :keepalive }).encode, 1)
    assert_equal 4096, s2.max_pdu_length
  end

  def test_a_peer_proposing_on_demand_comes_up_in_downstream_unsolicited
    # RFC 5036 3.5.3: when the proposals differ, Downstream Unsolicited
    # on an ordinary link. The design's on_demand_proposed is recorded.
    s = passive
    s.connected(0)
    acts = s.receive(pdu(A_ID, init_from(A_ID, B_ID, downstream_on_demand: true)).encode, 1)
    assert_equal %i[initialization keepalive], names(acts)
    init = sends(acts).first.messages.first
    refute init.common_session.downstream_on_demand?
    assert_equal [:on_demand_proposed], acts.grep(Session::Findings).flat_map { _1.findings.map(&:name) }
    s.receive(pdu(A_ID, { type: :keepalive }).encode, 2)
    assert_equal :operational, s.state
    assert_equal :downstream_unsolicited, s.mode
  end

  def test_out_of_state_sends_shutdown_and_closes
    # RFC 5036 2.5.3: before the session is up, another message gets a
    # Shutdown and the connection closes.
    s = active
    s.start(0)
    s.connected(0)
    acts = s.receive(pdu(B_ID, { type: :address, address_list: ['10.0.0.2'] }).encode, 1)
    assert_equal [:shutdown], sends(acts).flat_map { _1.messages.map { |m| m.status.code_name } }
    assert_equal 1, acts.grep(Session::Close).size
    assert_equal :non_existent, s.state
  end

  def test_no_hello_refuses_the_initialization
    # RFC 5036 2.5.3, 1c: a connection no Hello named.
    s = Session.new(local_id: B_ID, peer_id: nil, local_address: '10.88.0.2', peer_address: '10.88.0.9')
    s.connected(0)
    acts = s.receive(pdu('10.0.0.9:0', init_from('10.0.0.9:0', B_ID)).encode, 1)
    st = sends(acts).first.messages.first.status
    assert_equal :session_rejected_no_hello, st.code_name
    assert st.fatal?
    assert_equal :non_existent, s.state
  end

  def test_the_initialization_of_another_ldp_identifier_is_refused
    s = passive
    s.connected(0)
    acts = s.receive(pdu('10.0.0.9:0', init_from('10.0.0.9:0', B_ID)).encode, 1)
    assert_equal :bad_ldp_identifier, sends(acts).first.messages.first.status.code_name
    assert_equal :non_existent, s.state
  end

  def test_a_zero_keepalive_time_is_refused
    s = passive
    s.connected(0)
    acts = s.receive(pdu(A_ID, init_from(A_ID, B_ID, keepalive_time: 0)).encode, 1)
    assert_equal :session_rejected_bad_keepalive_time, sends(acts).first.messages.first.status.code_name
    assert_equal :non_existent, s.state
  end

  def test_a_keepalive_each_third_of_the_keepalive_time
    a, = up_pair
    assert_equal 61.0, a.next_due
    assert_empty a.tick(60)
    assert_equal [:keepalive], names(a.tick(61))
    assert_equal 121.0, a.next_due
  end

  def test_the_keepalive_timer_closes_the_session
    # RFC 5036 2.5.6
    a, b = up_pair
    a.tick(61)
    assert_equal :operational, b.state
    acts = b.tick(181)
    assert_equal [:keepalive_timer_expired], sends(acts).flat_map { _1.messages.map { |m| m.status.code_name } }
    assert_equal :non_existent, b.state
  end

  def test_each_pdu_restarts_the_keepalive_timer
    _, b = up_pair
    b.receive(pdu(A_ID, { type: :keepalive }).encode, 100)
    b.tick(181)
    assert_equal :operational, b.state
    b.tick(280)
    assert_equal :non_existent, b.state
  end

  def test_no_answer_to_initialization_times_out
    s = active
    s.start(0)
    s.connected(0)
    assert_equal 180.0, s.next_due
    s.tick(180)
    assert_equal :non_existent, s.state
  end

  def test_the_backoff_after_a_nak
    # RFC 5036 2.5.3: no less than 15 s after a NAK, growing to no less
    # than 2 minutes.
    s = active
    t = 0.0
    waits = []
    5.times do
      assert_equal [Session::Connect], s.start(t).map(&:class)
      s.connected(t)
      s.receive(pdu(B_ID, { type: :notification, status: { code: :session_rejected_max_pdu_length } }).encode, t)
      assert_equal :non_existent, s.state
      waits << s.retry_at - t
      assert_empty s.start(s.retry_at - 1)
      t = s.retry_at
    end
    assert_equal [15.0, 30.0, 60.0, 120.0, 120.0], waits
  end

  def test_a_failed_connect_backs_off
    s = active
    s.start(0)
    s.closed(0, 'connection refused')
    assert_equal 15.0, s.retry_at
    assert_equal 15.0, s.next_due
    assert_equal [Session::Connect], s.tick(15).map(&:class)
  end

  def test_an_operational_session_resets_the_backoff
    s = active
    s.start(0)
    s.closed(0)
    s.start(15)
    s.connected(15)
    s.receive(pdu(B_ID, init_from(B_ID, A_ID), { type: :keepalive }).encode, 16)
    assert_nil s.backoff
    s.closed(20)
    assert_nil s.retry_at
    assert_equal [Session::Connect], s.start(20).map(&:class)
  end

  def test_a_shutdown_received_is_answered_and_closes
    # RFC 5036 2.5.4: OPERATIONAL, receive Shutdown: transmit Shutdown
    # and close.
    a, = up_pair
    acts = a.receive(pdu(B_ID, { type: :notification, status: { code: :shutdown } }).encode, 5)
    assert_equal [:shutdown], sends(acts).flat_map { _1.messages.map { |m| m.status.code_name } }
    assert_equal :non_existent, a.state
  end

  def test_messages_go_to_the_label_base_only_when_operational
    a, = up_pair
    acts = a.receive(pdu(B_ID, { type: :label_mapping, fec: [{ prefix: '10.0.0.2/32' }], label: 3 }).encode, 5)
    assert_equal [:label_mapping], acts.grep(Session::Received).map { _1.message.name }
    assert_equal 1, a.received[:label_mapping]
  end

  def test_messages_are_packed_under_the_max_pdu_length
    a, = up_pair
    maps = (1..400).map { { type: :label_mapping, fec: [{ prefix: "10.1.#{_1 / 256}.#{_1 % 256}/32" }], label: 24_000 + _1 } }
    pdus = sends(a.send_messages(maps, 5))
    assert_operator pdus.size, :>, 1
    pdus.each { assert_operator _1.encode.bytesize, :<=, 4096 + 4 }
    assert_equal 400, pdus.sum { _1.messages.size }
    ids = pdus.flat_map { _1.messages.map(&:message_id) }
    assert_equal ids.uniq, ids
  end

  def test_end_of_lib_is_noted_both_ways
    a, b = up_pair
    eol = { type: :notification, status: { code: :end_of_lib }, fec: [{ typed_wildcard: :prefix, family: 1 }] }
    converse(a, b, a.send_messages([eol], 5), 5)
    assert_equal [{ typed_wildcard: :prefix, family: 1 }], a.end_of_lib_sent
    assert_equal [{ typed_wildcard: :prefix, family: 1 }], b.end_of_lib_received
    assert_equal :operational, b.state
  end

  # 3.5.3: the negotiated Max PDU Length is the framer's limit from the
  # next PDU on, in the same read as the Initialization too.
  def test_the_negotiated_max_pdu_length_frames_what_follows
    maps = lambda do |n|
      pdu(B_ID, *(1..n).map { { type: :label_mapping, fec: [{ prefix: "10.1.#{_1 / 256}.#{_1 % 256}/32" }], label: 24_000 + _1 } })
    end
    big = maps.(170)
    assert_include (4097..5000), big.encode.bytesize - 4
    over = maps.(200)
    assert_operator over.encode.bytesize - 4, :>, 5000
    init = pdu(B_ID, init_from(B_ID, A_ID, max_pdu_length: 5000), { type: :keepalive }).encode
    [[init + big.encode], [init, big.encode]].each do |reads|
      s = active(max_pdu_length: 5000)
      s.start(0)
      s.connected(0)
      acts = reads.flat_map { s.receive(_1, 1) }
      assert_equal :operational, s.state, "#{reads.size} reads"
      assert_equal 170, acts.grep(Session::Received).size, "#{reads.size} reads"
    end
    s = active(max_pdu_length: 5000)
    s.start(0)
    s.connected(0)
    s.receive(init + over.encode, 1)
    assert_equal :non_existent, s.state, 'over 5000 is still a Bad PDU Length'
  end

  def test_a_capability_message_changes_the_peers_capabilities
    # RFC 5561 6
    a, = up_pair
    a.receive(pdu(B_ID, { type: :capability, optional: [{ type: :typed_wildcard_capability, state: false }] }).encode, 5)
    assert_equal %i[dynamic_announcement unrecognized_notification], a.peer_capabilities
  end

  def test_an_unknown_tlv_with_u_clear_is_notified_and_the_message_ignored
    # RFC 5036 3.3
    a, = up_pair
    m = { type: :label_mapping, fec: [{ prefix: '10.0.0.2/32' }], label: 3 }
    acts = a.receive(pdu(B_ID, m.merge(optional: [{ type: 0x0999, value: 'ab'.b }])).encode, 5)
    assert_empty acts.grep(Session::Received)
    assert_equal [:unknown_tlv], sends(acts).flat_map { _1.messages.map { |n| n.status.code_name } }
    assert_equal :operational, a.state
  end

  def test_the_strict_policy_escalates_where_the_rule_allows
    # several_fec_elements is :record; :strict makes it :ignore_message.
    w = { type: :label_withdraw, fec: [{ prefix: '10.0.0.2/32' }, { prefix: '10.0.0.4/32' }] }
    [[:rfc, 1], [:lenient, 1], [:strict, 0]].each do |policy, delivered|
      a, = up_pair(policy: policy)
      acts = a.receive(pdu(B_ID, w).encode, 5)
      assert_equal delivered, acts.grep(Session::Received).size, policy
      assert_equal [:several_fec_elements], a.findings.map(&:name), policy
    end
  end

  def test_a_bad_pdu_length_from_the_framer_closes
    a, = up_pair
    acts = a.receive(['0001ffff0a0000020000'].pack('H*'), 5)
    assert_equal [:bad_pdu_length], sends(acts).flat_map { _1.messages.map { |m| m.status.code_name } }
    assert_equal :non_existent, a.state
  end

  def test_an_unknown_policy_is_refused
    assert_raise(ArgumentError) { active(policy: :loose) }
  end
end
