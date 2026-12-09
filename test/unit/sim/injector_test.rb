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
require_relative '../../support/sim_net'

# The injector against an LDP::Lsr in memory: each action reaches the
# target as asked, and each catalog entry, whatever its state, is met
# the way Fault says.
class Injector_Test < Test::Unit::TestCase
  include LDP

  def setup
    @net = SimNet.new
  end

  def up
    @net.start_peer
    @net.run_until(6)
    assert @net.operational?, 'the session came up'
  end

  def session_messages = @net.to_target.flat_map { _1.messages.map(&:name) }

  def test_a_peer_comes_up_as_a_well_behaved_lsr
    row = @net.start_peer
    assert_equal({ lsr_id: SimNet::SIM_ID, interface: 'e0', transport_address: SimNet::SIM_ID },
                 row.slice(:lsr_id, :interface, :transport_address))
    assert @net.io.started
    assert_equal({ 'e0' => SimNet::SIM_IF }, @net.io.options[:interfaces])
    @net.run_until(6)
    assert @net.operational?
    s = @net.sim.status[:peer][:sessions].first
    assert_equal [:operational, :active], s.values_at(:state, :role)
    assert_include session_messages, :initialization
    assert_operator @net.sim.sent[:hellos], :>=, 1
  end

  def test_a_second_peer_is_busy
    @net.start_peer
    assert_raise(Sim::Busy) { @net.act('peer', 'interface' => 'e1', 'address' => '10.2.0.9') }
  end

  def test_unknown_keys_and_no_peer_are_refused
    assert_raise_message(/peer takes .*; not colour/) { @net.act('peer', 'colour' => 'blue') }
    assert_raise_message(/no peer/) { @net.act('send', 'octets' => '00') }
    assert_raise_message(/unknown action/) { @net.sim.act('dance', {}) }
  end

  def test_send_messages_on_the_session
    up
    a = @net.act('send', 'messages' => [{ 'type' => 'label_mapping', 'fec' => [{ 'prefix' => '10.9.9.9/32' }], 'label' => 40_000 }])
    assert_equal 'tcp', a[:transport]
    assert_equal 40_000, @net.target.bindings.dig('10.9.9.9/32', :remote, "#{SimNet::SIM_ID}:0")
  end

  # Any field: a message ID given is kept, a length that lies is sent.
  def test_send_any_field
    up
    @net.to_target.clear
    @net.act('send', 'messages' => [{ 'type' => 'keepalive', 'message_id' => 77, 'length' => 9 }])
    m = @net.to_target.first.messages.first
    assert_equal [77, 9], [m.message_id, m.length]
  end

  def test_send_octets_as_they_are
    up
    octets = PDU.new(ldp_id: "#{SimNet::SIM_ID}:0", messages: [{ type: :keepalive, message_id: 5 }]).encode
    a = @net.act('send', 'octets' => octets.unpack1('H*'))
    assert_equal octets.unpack1('H*'), a[:hex]
    assert_equal octets, @net.to_target.last.encode
  end

  def test_send_a_hello_with_any_ttl
    @net.start_peer
    a = @net.act('send', 'messages' => [{ 'type' => 'hello', 'message_id' => 3, 'common_hello' => { 'hold_time' => 7 } }],
                         'ttl' => 9, 'to' => '10.1.0.1')
    assert_equal ['udp', '10.1.0.1', 9], a.values_at(:transport, :to, :ttl)
    octets, ttl = @net.hellos_to_target.last
    assert_equal 9, ttl
    assert_equal 7, PDU.new(octets).messages.first.common_hello.hold_time
  end

  # A TTL of its own on the session, for hold seconds, then the
  # session's own: 255, since both Hellos set G (RFC 6720 2.3).
  def test_a_ttl_of_its_own_on_the_session
    up
    a = @net.act('send', 'octets' => '00', 'transport' => 'tcp', 'ttl' => 200, 'hold' => 2)
    assert_equal 200, a[:ttl]
    assert_equal [[@net.now, 200]], @net.ttls
    @net.run_until(@net.now + 3)
    assert_equal [200, 255], @net.ttls.map(&:last)
    assert_in_delta 2, @net.ttls[1][0] - @net.ttls[0][0], 0.001
    assert_raise_message(/ttl: 0 is not an integer in 1..255/) { @net.act('send', 'octets' => '00', 'transport' => 'tcp', 'ttl' => 0) }
  end

  # gtsm_ttl: a KeepAlive with TTL 254, on a session with GTSM.
  def test_gtsm_ttl_needs_gtsm_and_sends_with_254
    up
    a = @net.act('fault', 'case' => 'gtsm_ttl')
    assert_equal [:drop, 254, 3], a.values_at(:action, :ttl, :hold)
    assert_equal [254], @net.ttls.map(&:last)
    @net.run_until(@net.now + 4)
    assert_equal [254, 255], @net.ttls.map(&:last)

    @net = SimNet.new
    @net.start_peer('gtsm' => false)
    @net.run_until(6)
    assert @net.operational?
    assert_raise_message(/needs GTSM/) { @net.act('fault', 'case' => 'gtsm_ttl') }
  end

  def test_a_peer_with_a_password
    @net.start_peer('passwords' => { SimNet::TARGET_ID => 'sekrit' }, 'gtsm' => false)
    @net.run_until(6)
    assert_equal [[SimNet::TARGET_ID, 'sekrit', nil]], @net.secures.map { [_1.address, _1.password, _1.min_ttl] }
    assert_raise_message(/a password is 1 to 80 octets/) do
      SimNet.new.start_peer('passwords' => { SimNet::TARGET_ID => '' })
    end
    assert_raise_message(/gtsm is true or false/) { SimNet.new.start_peer('gtsm' => 'yes') }
  end

  def test_labels_map_withdraw_release
    up
    @net.act('labels', 'action' => 'map', 'fec' => '10.7.7.7', 'label' => 40_001)
    assert_equal 40_001, @net.target.bindings.dig('10.7.7.7/32', :remote, "#{SimNet::SIM_ID}:0")
    @net.act('labels', 'action' => 'withdraw', 'fec' => '10.7.7.7/32', 'label' => 40_001)
    assert_nil @net.target.bindings.dig('10.7.7.7/32', :remote, "#{SimNet::SIM_ID}:0")
    assert_raise_message(/map needs label/) { @net.act('labels', 'action' => 'map', 'fec' => '10.7.7.7') }
  end

  # Every catalog entry the target can meet: what it answers is what
  # Fault says, whatever the state the entry needs.
  def test_each_fault_is_met_as_the_catalog_says
    skip_names = %i[advertisement_mode max_pdu_length end_of_lib_unasked gtsm_ttl hello_without_password
                    two_transport_addresses]
    Fault.catalog.each do |e|
      next if skip_names.include?(e[:name])

      @net = SimNet.new
      up
      before = @net.notifications.size
      a = @net.act('fault', 'case' => e[:name].to_s)
      assert_equal e[:name], a[:case]
      assert_equal true, a[:armed], e[:name].to_s if e[:state] && e.dig(:context, :adjacencies) != []
      # A session cleared opens again on the next Hello tick, within 5 s.
      @net.run_until(@net.now + 6)
      got = @net.notifications.drop(before)
      case e[:action]
      when :close, :notify
        assert_include got, e[:status], "#{e[:name]}: #{got}"
      when :record
        # An armed entry first clears the Operational session: its
        # Shutdown comes back.
        assert_empty got - %i[end_of_lib] - (a[:armed] ? %i[shutdown] : []), "#{e[:name]}: #{got}"
        assert @net.operational?, "#{e[:name]}: the session came up with it" if a[:armed]
      end
      assert_equal 1, @net.sim.sent[:faults][e[:name]], e[:name].to_s
    end
  end

  # The Initialization replaced: the target never read the peer's own.
  def test_an_initialization_fault_replaces_the_initialization
    up
    @net.to_target.clear
    @net.act('fault', 'case' => 'bad_keepalive_time')
    assert_equal({ case: :bad_keepalive_time, state: :initialized }, @net.sim.status[:peer][:armed])
    @net.run_until(@net.now + 6)
    inits = @net.to_target.flat_map(&:messages).grep(Message::Initialization)
    assert_equal [0], inits.map { _1.common_session.keepalive_time }
    assert_nil @net.sim.status[:peer][:armed]
  end

  def test_an_openrec_fault_follows_the_initialization
    up
    @net.to_target.clear
    @net.act('fault', 'case' => 'out_of_state')
    @net.run_until(@net.now + 6)
    names = @net.to_target.map { _1.messages.map(&:name) }
    assert_equal [[:notification], [:initialization], [:label_mapping]], names.first(3), 'a Shutdown, then the new session'
    assert_include @net.notifications, :shutdown
  end

  def test_one_fault_armed_at_a_time
    @net.start_peer
    @net.act('fault', 'case' => 'bad_keepalive_time')
    assert_raise_message(/waits for the next session/) { @net.act('fault', 'case' => 'out_of_state') }
  end

  def test_a_udp_fault
    @net.start_peer
    a = @net.act('fault', 'case' => 'two_transport_addresses', 'to' => '10.1.0.1')
    assert_equal 1, a[:sent]
    octets, ttl = @net.hellos_to_target.last
    assert_equal 1, ttl
    assert_equal 2, PDU.new(octets).messages.first.tlvs.count { _1.name == :transport_address }
  end

  def test_behave_then_stop_the_script_then_the_peer
    up
    a = @net.act('behave', 'name' => 'wrong_label', 'after' => 1)
    assert_equal :wrong_label, a[:behaviour]
    assert_raise(Sim::Busy) { @net.act('behave', 'name' => 'label_churn') }
    @net.run_until(@net.now + 2)
    assert_equal 31_999, @net.target.bindings.dig('10.0.0.77/32', :remote, "#{SimNet::SIM_ID}:0")
    assert_equal({ stopped: 'script', behaviour: :wrong_label }, @net.act('stop', 'script' => true))
    assert_nil @net.sim.status[:peer][:behaviour]
    assert_equal 'peer', @net.act('stop')[:stopped]
    assert @net.ios.first.closed
    assert_nil @net.sim.status[:peer]
    assert_include session_messages, :notification, 'a Shutdown'
  end

  def test_a_peer_on_a_script_from_the_start
    @net.start_peer('behaviour' => 'nak_init')
    @net.run_until(20)
    refute @net.operational?
    sent = @net.to_target.flat_map(&:messages).grep(Message::Notification).map { _1.status.code_name }
    assert_include sent, :session_rejected_advertisement_mode, 'the peer refuses the target\'s Initialization'
    assert_equal 0, @net.target.sessions.values.count(&:operational?)
  end

  def test_the_catalog
    c = @net.sim.catalog
    assert_equal Fault.names, c[:faults].map { _1[:name] }
    refute c[:faults].first.key?(:build)
    assert_equal Behaviour::SCRIPTS.keys, c[:behaviours].map { _1[:name] }
  end

  def test_events_since
    up
    e = @net.sim.events_since('since' => '0')
    assert_include e[:events].map { _1[:kind] }, 'session'
    assert_raise(Sim::Refused) { @net.sim.events_since('since' => 'x') }
  end
end
