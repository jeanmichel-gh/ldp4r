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

# Each Fault sent to our Lsr, in the session state the entry names: what
# our receiver does, against what the RFC expects (the fault matrix's
# required column, in one process; step 5 sends them over the wire).
class Faults_Test < Test::Unit::TestCase
  include LDP

  US = '10.0.0.1'
  PEER = '10.0.0.2:0'
  PEER_ADDRESS = '10.1.0.2'

  # The entries our receiver cannot be set up to meet yet, and why.
  NOT_REACHED = {
    advertisement_mode: 'ldp4rd accepts the mode the 3.5.3 rule picks, always; it never sends this',
    max_pdu_length: 'ldp4rd accepts every Max PDU Length; it never sends this',
    end_of_lib_unasked: 'ldp4rd always announces Unrecognized Notification',
    gtsm_ttl: 'the kernel drops it, by IP_MINTTL: the fault matrix runs it against ldp4rd'
  }.freeze

  def lsr
    Lsr.new(lsr_id: US, interfaces: { 'e0' => '10.1.0.1' })
  end

  def hello
    PDU.new(ldp_id: PEER, messages: [{ type: :hello, message_id: 0, common_hello: { hold_time: 15 },
                                       transport_address: PEER_ADDRESS }]).encode
  end

  def init_from_peer
    PDU.new(ldp_id: PEER, messages: [Fault.init("#{US}:0")]).encode
  end

  # Our Lsr, passive (10.1.0.2 > 10.0.0.1 is not the case: our
  # transport address 10.0.0.1 is lower, so the peer connects), in the
  # state an entry needs. Answers [lsr, now].
  def in_state(state)
    l = lsr
    l.receive_hello('e0', PEER_ADDRESS, hello, 0)
    l.accepted(PEER_ADDRESS, 0)
    return l if state == :initialized

    l.receive(PEER_ADDRESS, init_from_peer, 1)
    return l if state == :openrec

    l.receive(PEER_ADDRESS, PDU.new(ldp_id: PEER, messages: [{ type: :keepalive, message_id: 2 }]).encode, 2)
    assert l.sessions[PEER].operational?
    l
  end

  # What a refused message must not change: bindings, labels held,
  # forwarding wanted, and the peer's addresses.
  def protocol_state(l)
    plain({ bindings: l.bindings, labels: l.labels, label_routes: l.label_routes,
            overlays: l.overlays, peer_addresses: l.peer_addresses })
  end

  # A deep copy, of plain hashes and arrays.
  def plain(o)
    case o
    when Hash then o.to_h { [plain(_1), plain(_2)] }
    when Array then o.map { plain(_1) }
    else o
    end
  end

  def statuses(actions)
    actions.grep(Lsr::Send).flat_map { _1.pdu.messages }.grep(Message::Notification).map(&:status)
  end

  def test_each_fault_against_our_receiver
    Fault.catalog.each do |e|
      next if NOT_REACHED.key?(e[:name])

      name = e[:name]
      octets = Fault.wire(name, peer: PEER, receiver: "#{US}:0")
      if e[:transport] == :udp
        # hello_without_password: a receiver with MD5 for another LSR.
        l = e.dig(:context, :no_password) ? Lsr.new(lsr_id: US, interfaces: { 'e0' => '10.1.0.1' },
                                                   passwords: { '10.0.0.250' => 'x' }) : lsr
        acts = l.receive_hello('e0', PEER_ADDRESS, octets, 0)
        check_udp(e, l, acts)
        next
      end
      if name == :no_hello
        l = lsr
        l.accepted('10.1.0.99', 0)
        acts = l.receive('10.1.0.99', octets, 1)
      else
        l = in_state(e[:state] || :operational)
        before = protocol_state(l)
        acts = l.receive(PEER_ADDRESS, octets, 3)
      end
      found = acts.select { _1.is_a?(Lsr::Event) && _1.kind == :finding }.flat_map { _1.data[:findings] }
      assert(found.any? { _1.start_with?("#{name}:") }, "#{name}: no finding in #{found}")
      st = statuses(acts)
      case e[:action]
      when :close
        assert_equal [e[:status]], st.map(&:code_name), name.to_s
        assert st.first.fatal?, name.to_s
        assert_equal 1, acts.grep(Lsr::Close).size, name.to_s
        refute l.sessions[PEER]&.state.then { _1 && _1 != :non_existent }, name.to_s
      when :notify
        assert_equal [e[:status]], st.map(&:code_name), name.to_s
        refute st.first.fatal?, name.to_s
        assert l.sessions[PEER].operational?, name.to_s
        # Amendment 2: an advisory finding answers with a Notification
        # and changes nothing else. The Label Mapping or Address it came
        # in is not applied.
        assert_equal before, protocol_state(l), "#{name}: the refused message changed state"
        assert_empty acts.select { _1.is_a?(Lsr::Event) && %i[label_received forwarding].include?(_1.kind) }, name.to_s
      when :record
        assert_empty st.map(&:code_name) - %i[end_of_lib], name.to_s
        assert_empty acts.grep(Lsr::Close), name.to_s
        refute_equal :non_existent, l.sessions[PEER].state, name.to_s
      else
        flunk "#{name}: no check for #{e[:action]}"
      end
    end
  end

  def check_udp(e, l, acts)
    case e[:action]
    when :use_first
      # RFC 7552 6.1: the first of the Hello's family.
      assert_equal '10.0.0.2', l.adjacencies[['e0', PEER]][:transport_address], e[:name]
      assert_include acts.select { _1.is_a?(Lsr::Event) }.map(&:kind), :finding
    when :ignore_message
      # RFC 5036 2.9.2: ignored, so no adjacency and no session.
      assert_empty l.adjacencies, e[:name]
      assert_empty l.sessions, e[:name]
      found = acts.select { _1.is_a?(Lsr::Event) && _1.kind == :finding }.flat_map { _1.data[:findings] }
      assert(found.any? { _1.start_with?("#{e[:name]}:") }, e[:name].to_s)
    else
      flunk "#{e[:name]}: no check for #{e[:action]}"
    end
  end

  def test_the_entries_not_reached_are_named
    assert_empty NOT_REACHED.keys - Fault.names
  end
end
