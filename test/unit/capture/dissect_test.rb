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
require 'ldp/capture/dissect'

class Dissect_Test < Test::Unit::TestCase
  include LDP

  def pdu = PDU.new(ldp_id: '10.0.0.1:0', messages: [{ type: :keepalive, message_id: 5 }, { type: :label_mapping, message_id: 6, fec: [{ prefix: '10.9.9.9/32' }], label: 16 }])

  # Every field's octets are in the PDU where its offset says.
  def test_offsets_index_the_pdu
    top = Capture.pdu_fields(pdu, pdu: true)
    walk = ->(f, &blk) { blk.(f); (f[:children] || []).each { walk.(_1, &blk) } }
    hex = pdu.to_shex
    walk.(top) do |f|
      assert_equal true, f[:pdu]
      assert_operator f[:offset] + f[:length], :<=, pdu.encode.bytesize, f[:name]
      assert_equal f[:value], hex[f[:offset] * 2, f[:length] * 2], f[:name] if f[:value].is_a?(String)
    end
    assert_equal ['version', 'PDU length', 'LSR ID', 'label space', 'Keepalive', 'Label Mapping'], top[:children].map { _1[:name] }
  end

  def test_base_moves_offsets
    assert_equal 42, Capture.pdu_fields(pdu, base: 42)[:offset]
    assert_nil Capture.pdu_fields(pdu)[:pdu]
  end

  def test_the_summary
    assert_equal 'LDP, Label-Space-ID: 10.0.0.1:0, pdu-length: 42: Keepalive, Label Mapping', Capture.pdu_summary(pdu)
  end

  # Octets inside the PDU length that are not whole messages.
  def test_octets_past_the_messages
    p = PDU.new(pdu.to_hash.merge(trailer: 'xy'.b))
    last = Capture.pdu_fields(p)[:children].last
    assert_equal ['data', 46, 2, '7879'], last.values_at(:name, :offset, :length, :value)
  end
end
