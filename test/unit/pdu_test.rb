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
require 'ldp/pdu'
require_relative '../support/pcap'

class PDU_Test < Test::Unit::TestCase
  include LDP

  FIXTURE = File.expand_path('../fixtures/frr-frr.pcap', __dir__)

  # Every PDU in a TCP stream, cut by its PDU Length.
  def pdus(stream)
    out = []
    at = 0
    while at < stream.bytesize
      len = stream.byteslice(at + 2, 2).unpack1('n')
      out << stream.byteslice(at, 4 + len)
      at += 4 + len
    end
    out
  end

  def test_every_pdu_frr_sent_comes_back_byte_for_byte
    wires = Pcap.hellos(FIXTURE) + Pcap.streams(FIXTURE).values.flat_map { pdus(_1) }
    assert_operator wires.size, :>=, 20
    kinds = []
    wires.each do |w|
      pdu = PDU.new(w)
      assert_equal w, pdu.encode, 'from the wire'
      assert_equal w, PDU.new(pdu.to_hash).encode, 'from its hash'
      assert_equal w, PDU.new(pdu).encode, 'from another instance'
      assert_empty pdu.trailer
      kinds.concat(pdu.messages.map(&:name))
    end
    assert_equal %i[address hello initialization keepalive label_mapping], kinds.uniq.sort
  end

  def test_three_mappings_in_one_pdu
    stream = Pcap.streams(FIXTURE).values.first
    pdu = PDU.new(pdus(stream).find { _1.bytesize == 93 })
    assert_equal [6, 7, 8], pdu.messages.map(&:message_id)
    assert_equal 'LDP, Label-Space-ID: 10.0.0.2:0, pdu-length: 89', pdu.to_s
  end

  def test_build_a_pdu
    pdu = PDU.new(ldp_id: '10.0.0.1:0', messages: [{ type: :keepalive, message_id: 4 }])
    assert_equal '0001000e0a0000010000' '0201000400000004', pdu.to_shex
  end

  def test_a_wrong_version_and_a_lying_length_go_out
    pdu = PDU.new(version: 2, length: 99, ldp_id: '10.0.0.1:0', messages: [{ type: :keepalive, message_id: 4 }])
    assert_equal '00020063', pdu.to_shex[0, 8]
    back = PDU.new(pdu.encode)
    assert_equal 2, back.version
    assert_equal 99, back.length
    assert_equal 1, back.messages.size
    assert_equal pdu.to_hash, back.to_hash
  end

  def test_what_is_not_a_whole_message_is_the_trailer
    w = PDU.new(ldp_id: '10.0.0.1:0', messages: [{ type: :keepalive, message_id: 4 }]).encode
    cut = w.byteslice(0, w.bytesize - 3)
    pdu = PDU.new(cut)
    assert_empty pdu.messages
    assert_equal 5, pdu.trailer.bytesize
    assert_equal pdu.trailer, pdu.cut
    assert_equal cut, pdu.encode
    past = w + "\xff\xff".b
    assert_equal "\xff\xff".b, PDU.new(past).trailer
    assert_empty PDU.new(past).cut, 'octets past the PDU Length are not inside it'
  end

  def test_a_message_past_the_pdu_length_is_read_only_inside_it
    w = PDU.new(ldp_id: '10.0.0.1:0', length: 14, messages: [{ type: :keepalive, message_id: 4, trailer: "\x01\x02\x03\x04".b }]).encode
    pdu = PDU.new(w)
    assert_equal 8, pdu.messages.first.length, 'Message Length as sent'
    assert_equal 8, pdu.messages.first.encode.bytesize, 'what was inside the PDU'
    assert_equal w, pdu.encode
  end

  def test_a_message_length_under_4_stops_the_reading
    # 3.5: a message holds at least its Message ID, 4 octets after the
    # Message Length; a length of 2 cannot be a message.
    w = ['0001000e0a0000010000' '0201000200000004'].pack('H*')
    pdu = PDU.new(w)
    assert_empty pdu.messages
    assert_equal w.byteslice(10..), pdu.cut
    assert_equal w, pdu.encode
  end

  def test_fewer_than_ten_octets_cannot_be_a_pdu
    assert_raise(ArgumentError) { PDU.new("\x00\x01".b) }
  end
end
