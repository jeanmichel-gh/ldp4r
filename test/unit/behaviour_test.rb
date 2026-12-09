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

class Behaviour_Test < Test::Unit::TestCase
  include LDP

  def test_each_script_says_what_it_is
    Behaviour::SCRIPTS.each_key do |name|
      b = Behaviour.new(name, lsr_id: '10.0.0.2', interfaces: { 'e0' => '10.1.0.2' })
      refute_empty b.description
      refute_empty b.expect
      assert_match(/\ARFC \d+ /, b.rfc)
    end
  end

  def test_an_unknown_script_is_refused
    assert_raise(ArgumentError) { Behaviour.new(:rude, lsr_id: '10.0.0.2') }
  end

  def test_it_answers_as_an_lsr
    b = Behaviour.new(:silent_hellos, lsr_id: '10.0.0.2', interfaces: { 'e0' => '10.1.0.2' })
    assert_equal '10.0.0.2', b.transport_address
    assert_equal({ 'e0' => '10.1.0.2' }, b.interfaces)
    assert_equal [Lsr::SendHello], b.start(0).map(&:class)
    assert_equal 5.0, b.next_due
  end

  def test_silent_hellos_stops_only_the_hellos
    b = Behaviour.new(:silent_hellos, after: 0, lsr_id: '10.0.0.2', interfaces: { 'e0' => '10.1.0.2' })
    b.start(0)
    b.send(:outgoing, [Lsr::Event.new(:session, { to: :operational })], 0)
    b.tick(0)
    assert_empty b.tick(5).grep(Lsr::SendHello)
  end

  def test_no_end_of_lib_keeps_the_rest_of_the_pdu
    b = Behaviour.new(:no_end_of_lib, lsr_id: '10.0.0.2')
    pdu = PDU.new(ldp_id: '10.0.0.2:0', messages: [{ type: :address, message_id: 1, address_list: ['10.0.0.2'] },
                                                   { type: :notification, message_id: 2, status: { code: :end_of_lib } }])
    out = b.send(:outgoing, [Lsr::Send.new('p', '10.1.0.1', pdu)], 0)
    assert_equal [[:address]], out.map { _1.pdu.messages.map(&:name) }
  end

  # nak_init on a real socket: the Initialization may come in pieces,
  # or behind another PDU. It is answered once it is whole.
  PEER = '10.0.0.9'

  def nak_init_waiting
    b = Behaviour.new(:nak_init, lsr_id: '10.0.0.2', interfaces: { 'e0' => '10.1.0.2' })
    b.start(0)
    hello = PDU.new(ldp_id: "#{PEER}:0", messages: [{ type: :hello, message_id: 1, common_hello: { hold_time: 15 },
                                                      transport_address: PEER }])
    b.receive_hello('e0', '10.1.0.9', hello.encode, 0)
    b.accepted(PEER, 0)
    b
  end

  def peer_init
    PDU.new(ldp_id: "#{PEER}:0", messages: [{ type: :initialization, message_id: 1,
                                              common_session: { keepalive_time: 30, receiver_ldp_id: '10.0.0.2:0' } }]).encode
  end

  def naks(out) = out.grep(Lsr::Send).flat_map { _1.pdu.messages }.grep(Message::Notification).map { _1.status.code_name }

  def test_nak_init_answers_a_whole_initialization
    out = nak_init_waiting.receive(PEER, peer_init, 1)
    assert_equal [:session_rejected_advertisement_mode], naks(out)
    assert_include out.grep(Lsr::Close).map(&:reason), 'Initialization refused'
  end

  def test_nak_init_answers_an_initialization_in_pieces
    [[5], [3, 11], [1, 2, 3]].each do |cuts|
      b = nak_init_waiting
      init = peer_init
      at = 0
      cuts.each do |c|
        out = b.receive(PEER, init.byteslice(at, c), 1)
        assert_empty out.grep(Lsr::Close), "cut at #{cuts}: nothing yet"
        assert_empty naks(out), "cut at #{cuts}: the Lsr inside does not answer"
        at += c
      end
      out = b.receive(PEER, init.byteslice(at..), 1)
      assert_equal [:session_rejected_advertisement_mode], naks(out), "cut at #{cuts}"
      assert_include out.grep(Lsr::Close).map(&:reason), 'Initialization refused', "cut at #{cuts}"
    end
  end

  # FRR sends its Initialization and a KeepAlive in one segment. Only
  # the refusal goes back; the Lsr inside sees neither.
  def test_nak_init_answers_an_initialization_with_a_keepalive_behind
    keepalive = PDU.new(ldp_id: "#{PEER}:0", messages: [{ type: :keepalive, message_id: 2 }]).encode
    out = nak_init_waiting.receive(PEER, peer_init + keepalive, 1)
    assert_equal [[:notification]], out.grep(Lsr::Send).map { _1.pdu.messages.map(&:name) }
    assert_equal [:session_rejected_advertisement_mode], naks(out)
  end

  def test_nak_init_starts_afresh_on_a_new_connection
    b = nak_init_waiting
    b.receive(PEER, peer_init.byteslice(0, 7), 1)
    b.closed(PEER, 2)
    b.accepted(PEER, 3)
    out = b.receive(PEER, peer_init, 4)
    assert_equal [:session_rejected_advertisement_mode], naks(out), 'the old half is gone'
  end

  # What came after the refused Initialization goes with its connection,
  # even before the socket's close is seen.
  def test_nak_init_drops_what_followed_the_refusal
    b = nak_init_waiting
    keepalive = PDU.new(ldp_id: "#{PEER}:0", messages: [{ type: :keepalive, message_id: 2 }]).encode
    b.receive(PEER, peer_init + keepalive.byteslice(0, 6), 1)
    b.accepted(PEER, 2)
    out = b.receive(PEER, peer_init, 3)
    assert_equal [:session_rejected_advertisement_mode], naks(out)
  end


  # ldp4r-sim's /api/behave: a script over an Lsr already Operational.
  def test_adopt_an_operational_lsr
    b = nak_init_waiting
    lsr = b.lsr
    keepalive = PDU.new(ldp_id: "#{PEER}:0", messages: [{ type: :keepalive, message_id: 2 }]).encode
    lsr.receive(PEER, peer_init, 1)
    lsr.receive(PEER, keepalive, 1)
    assert lsr.sessions.values.first.operational?
    s = Behaviour.new(:wrong_label, after: 2, lsr: lsr)
    assert_same lsr, s.lsr
    assert_equal [], s.adopt(10)
    assert_operator s.next_due, :<=, 12
    out = s.tick(12)
    sent = out.grep(Lsr::Send).flat_map { _1.pdu.messages }.map(&:name)
    assert_include sent, :label_mapping
    assert_equal [], Behaviour.new(:wrong_label, lsr: Lsr.new(lsr_id: '10.0.0.3')).adopt(0), 'nothing Operational'
  end

end
