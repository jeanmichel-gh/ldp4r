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
require 'ldp/framer'
require_relative '../support/pcap'

class Framer_Test < Test::Unit::TestCase
  include LDP

  FIXTURE = File.expand_path('../fixtures/frr-frr.pcap', __dir__)

  def keepalive = PDU.new(ldp_id: '10.0.0.1:0', messages: [{ type: :keepalive, message_id: 4 }]).encode
  def mapping = PDU.new(ldp_id: '10.0.0.1:0', messages: [{ type: :label_mapping, fec: [{ prefix: '10.0.0.2/32' }], label: 16 }]).encode

  def test_a_pdu_cut_at_every_octet
    two = keepalive + mapping
    (1...two.bytesize).each do |cut|
      f = Framer.new
      got = (f << two.byteslice(0, cut)) + (f << two.byteslice(cut..))
      assert_equal [keepalive, mapping], got.map(&:encode), "cut at #{cut}"
      assert_empty f.pending
    end
  end

  def test_one_octet_at_a_time_and_frrs_streams
    Pcap.streams(FIXTURE).each_value do |stream|
      f = Framer.new
      got = stream.each_char.flat_map { f << _1 }
      assert_equal 5, got.size
      assert_equal stream, got.map(&:encode).join
    end
  end

  def test_a_segment_with_two_pdus
    # FRR sent its Initialization and KeepAlive in one 69-octet segment.
    seg = Pcap.segments(FIXTURE).find { _1.proto == :tcp && _1.payload.bytesize == 69 }.payload
    assert_equal %i[initialization keepalive], (Framer.new << seg).map { _1.messages.first.name }
  end

  def test_a_length_past_the_maximum_is_a_finding_and_stops
    f = Framer.new
    big = [1, 4097].pack('nn') + "\0".b * 6
    out = f << (keepalive + big)
    assert_equal 2, out.size
    assert_instance_of PDU, out[0]
    assert_equal :bad_pdu_length, out[1].name
    assert_true f.stopped?
    assert_equal [], f << keepalive
    assert_equal big.bytesize, f.pending.bytesize, "what it held at the stop"
  end

  def test_the_maximum_is_the_sessions
    f = Framer.new(max: 20)
    assert_equal :bad_pdu_length, (f << mapping).first.name
    assert_equal 1, (Framer.new(max: 4096) << mapping).size
  end

  def test_a_length_under_six_is_a_finding
    assert_equal :bad_pdu_length, (Framer.new << [1, 5].pack('nn')).first.name
  end

  # RFC 5036 3.5.1.2.1: a PDU Length under 14 is fatal. The framer stops
  # on it, and a valid PDU after it in the same read never comes out.
  def test_a_length_under_fourteen_stops_before_the_next_pdu
    (6..13).each do |len|
      bad = [1, len].pack('nn') + "\x0a\x00\x00\x01\x00\x00".b + ("\x00".b * (len - 6))
      f = Framer.new
      out = f << (bad + keepalive)
      assert_equal [:bad_pdu_length], out.map(&:name), "PDU Length #{len}"
      assert f.stopped?
      assert_empty f << keepalive
    end
    assert_equal [PDU], (Framer.new << keepalive).map(&:class), 'a KeepAlive PDU is 14'
  end
end
