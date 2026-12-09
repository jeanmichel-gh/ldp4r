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
require_relative '../../support/handshake'

# The scripted peer's handshake (test/interop/peer.rb), RFC 5036 2.5.4.
class Handshake_Test < Test::Unit::TestCase
  include LDP

  PEER = '10.0.0.2:0'

  def pdu(*types)
    PDU.new(ldp_id: PEER, messages: types.each_with_index.map do |t, i|
      t == :initialization ? { type: t, message_id: i + 1, common_session: { receiver_ldp_id: '10.0.0.1:0' } } : { type: t, message_id: i + 1 }
    end)
  end

  def test_the_active_side_sends_initialization_first
    h = Handshake.new(active: true)
    assert_equal [:initialization], h.start
    assert_equal :opensent, h.state
  end

  def test_initialization_and_keepalive_in_one_pdu
    # Each message in the state the one before it left.
    h = Handshake.new(active: true)
    h.start
    sends, findings = h.receive(pdu(:initialization, :keepalive))
    assert_equal [:keepalive], sends
    assert_empty findings
    assert_equal :operational, h.state
  end

  def test_the_passive_side_in_two_pdus
    h = Handshake.new(active: false)
    assert_empty h.start
    assert_equal [%i[initialization keepalive], []], h.receive(pdu(:initialization))
    assert_equal :openrec, h.state
    h.receive(pdu(:keepalive))
    assert_equal :operational, h.state
  end

  def test_out_of_state_stops_the_handshake
    h = Handshake.new(active: true)
    h.start
    sends, findings = h.receive(pdu(:keepalive, :initialization))
    assert_empty sends
    assert_equal [:out_of_state], findings.map(&:name)
    assert_equal :opensent, h.state
  end
end
