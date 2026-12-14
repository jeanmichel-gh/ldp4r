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

class Fault_Test < Test::Unit::TestCase
  include LDP

  PEER = '10.0.0.2:0'
  RECEIVER = '10.0.0.1:0'

  def findings(name)
    Validation.check(Fault.wire(name, peer: PEER, receiver: RECEIVER), **Fault.context(name, peer: PEER))
  end

  # The catalog and Validation agree: each entry makes one finding, the
  # one it is named for, with the action and status it expects.
  def test_each_entry_makes_its_one_finding
    Fault.catalog.each do |e|
      f = findings(e[:name])
      assert_equal [e[:name]], f.map(&:name), e[:name]
      assert_equal e[:action], f.first.action, e[:name]
      assert_equal e[:status], f.first.status, e[:name]
    end
  end

  def test_every_finding_has_an_entry
    assert_equal Validation::RULES.keys.sort, Fault.names.sort
  end

  def test_expect_is_the_rules_action
    Fault.catalog.each do |e|
      action, status = Validation::RULES.fetch(e[:name])
      action = :discard if e[:transport] == :udp && Validation::MALFORMED.include?(e[:name])
      assert_equal [action, status], [e[:action], e[:status]], e[:name]
    end
  end

  def test_each_entry_says_what_it_is
    Fault.catalog.each do |e|
      assert_match(/\ARFC \d+ \d/, e[:rfc], e[:name])
      refute_empty e[:description], e[:name]
      assert_include %i[tcp udp], e[:transport]
      assert_include [nil, :initialized, :openrec, :opensent], e[:state]
    end
  end

  def test_build_and_wire
    pdu = Fault.build(:bad_version, peer: PEER, receiver: RECEIVER)
    assert_equal 2, pdu.version
    assert_equal pdu.encode, Fault.wire(:bad_version, peer: PEER, receiver: RECEIVER)
    init = Fault.build(:bad_keepalive_time, peer: PEER, receiver: RECEIVER).messages.first
    assert_equal RECEIVER, init.common_session.receiver_ldp_id
  end

  def test_an_unknown_name_is_refused
    assert_raise(ArgumentError) { Fault.entry(:nonsense) }
  end

  def test_the_crafting_helpers
    ka = PDU.new(ldp_id: PEER, messages: [{ type: :keepalive, message_id: 1 }]).encode
    assert_equal ka.byteslice(0, 5), Fault.truncate(ka, 5)
    assert_equal ka + "\x00\x00".b, Fault.pad(ka, 2)
    assert_equal 99, PDU.new(Fault.pdu_length(ka, 99)).length
    assert_equal 0x3f00, PDU.new(Fault.retype(ka, 0x3f00)).messages.first.type
    two = PDU.new(Fault.duplicate(ka))
    assert_equal %i[keepalive keepalive], two.messages.map(&:name)
    assert_empty Validation.check(two)
  end

  # duplicate works out the PDU Length, so one past two octets raises
  # rather than wrapping (CLAUDE.md, Conventions). pdu_length is the way
  # to send a length that lies.
  def test_duplicate_raises_when_the_pdu_length_does_not_fit
    big = PDU.new(ldp_id: PEER, messages: [{ type: :keepalive, message_id: 1, trailer: 'x'.b * 40_000 }]).encode
    e = assert_raise(ArgumentError) { Fault.duplicate(big) }
    assert_match(/past its field/, e.message)
    fits = PDU.new(ldp_id: PEER, messages: [{ type: :keepalive, message_id: 1, trailer: 'x'.b * 30_000 }]).encode
    assert_equal Fault.duplicate(fits).bytesize - 4, Fault.duplicate(fits).unpack1('@2n')
  end
end
