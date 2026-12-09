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
require 'ldp/capture/stream'
require 'ldp/capture/frame'
require_relative '../../support/frames'

# routescope docs/design/ldp.md, "Capture: frames, not messages", Tests:
# a PDU cut across two and across three segments, segments out of order,
# a retransmission and a gap, each with frame, spans and pieces checked.
class Stream_Test < Test::Unit::TestCase
  include LDP

  A = '10.0.0.1'
  B = '10.0.0.2'
  ISN = 1000

  def mapping(label) = PDU.new(ldp_id: "#{A}:0", messages: [{ type: :label_mapping, message_id: label, fec: [{ prefix: '10.9.9.9/32' }], label: label }]).encode

  def setup
    @s = Capture::Stream.new
    @n = 0
    feed(Frames.tcp(A, B, ISN, flags: [:syn]))
    @seq = ISN + 1
  end

  # A segment of payload at the stream's next sequence number, or at seq.
  def feed(frame)
    @n += 1
    f = Capture::Frame.new(frame)
    @last = f
    @s.feed("f#{@n}", f.segment)
  end

  def send_seg(octets, seq: @seq)
    r = feed(Frames.tcp(A, B, seq, octets))
    @seq = [seq + octets.bytesize, @seq].max
    r
  end

  # Where the payload starts in a frame: Ethernet 14, IPv4 20, TCP 20.
  OFF = 54

  def test_a_whole_pdu_in_one_segment
    pdu = mapping(16)
    r = send_seg(pdu)
    assert_equal 1, r[:pdus].size
    p = r[:pdus].first
    assert_equal pdu.unpack1('H*'), p[:pdu_hex]
    assert_equal ['f2'], p[:spans]
    assert_equal [{ frame: 'f2', offset: OFF, pdu_offset: 0, length: pdu.bytesize }], p[:pieces]
    assert_match(/Label Mapping/, p[:summary])
    assert_empty p[:errors]
    assert_equal true, p[:fields].first[:pdu]
  end

  def test_a_pdu_across_two_segments
    pdu = mapping(16)
    first = send_seg(pdu.byteslice(0, 13))
    assert_equal({ continuation: true, pdus: [], next_pdu: { octets: 13, of: pdu.bytesize } }, first)
    r = send_seg(pdu.byteslice(13..))
    p = r[:pdus].first
    assert_equal %w[f2 f3], p[:spans]
    assert_equal [{ frame: 'f2', offset: OFF, pdu_offset: 0, length: 13 },
                  { frame: 'f3', offset: OFF, pdu_offset: 13, length: pdu.bytesize - 13 }], p[:pieces]
    assert_equal pdu.unpack1('H*'), p[:pdu_hex]
  end

  # Cut inside the PDU header's length field, then inside a TLV.
  def test_a_pdu_across_three_segments
    pdu = mapping(17)
    assert send_seg(pdu.byteslice(0, 3))[:continuation]
    assert_equal({ continuation: true, pdus: [], next_pdu: { octets: 20, of: pdu.bytesize } }, send_seg(pdu.byteslice(3, 17)))
    p = send_seg(pdu.byteslice(20..))[:pdus].first
    assert_equal %w[f2 f3 f4], p[:spans]
    assert_equal [[0, 3], [3, 17], [20, pdu.bytesize - 20]], p[:pieces].map { [_1[:pdu_offset], _1[:length]] }
  end

  # A field cut by the boundary is found in both segments through pieces.
  def test_a_field_cut_by_a_boundary
    pdu = mapping(18)
    cut = pdu.bytesize - 2 # inside the label's value
    send_seg(pdu.byteslice(0, cut))
    p = send_seg(pdu.byteslice(cut..))[:pdus].first
    label = p[:fields].first[:children].last[:children].find { _1[:name] == 'Generic Label' }
    value = label[:children].find { _1[:name] == 'value' }
    a = value[:offset]
    b = a + value[:length]
    hit = p[:pieces].select { _1[:pdu_offset] < b && _1[:pdu_offset] + _1[:length] > a }
    assert_equal %w[f2 f3], hit.map { _1[:frame] }
  end

  def test_the_end_of_one_and_the_start_of_the_next
    one = mapping(16)
    two = mapping(17)
    r = send_seg(one + two.byteslice(0, 9))
    assert_equal 1, r[:pdus].size
    assert_equal({ octets: 9, of: two.bytesize }, r[:next_pdu])
    p = send_seg(two.byteslice(9..))[:pdus].first
    assert_equal %w[f2 f3], p[:spans]
    assert_equal({ frame: 'f2', offset: OFF + one.bytesize, pdu_offset: 0, length: 9 }, p[:pieces].first)
  end

  def test_two_whole_pdus_in_one_segment
    r = send_seg(mapping(16) + mapping(17))
    assert_equal 2, r[:pdus].size
    assert_equal [OFF, OFF + mapping(16).bytesize], r[:pdus].map { _1[:pieces].first[:offset] }
  end

  # The decode rides on the segment whose arrival completes the PDU.
  def test_out_of_order
    pdu = mapping(16)
    second = @seq + 10
    assert_equal({ out_of_order: true }, send_seg(pdu.byteslice(10..), seq: second))
    r = send_seg(pdu.byteslice(0, 10), seq: ISN + 1)
    p = r[:pdus].first
    assert_equal %w[f3 f2], p[:spans], 'in sequence order'
    assert_equal pdu.unpack1('H*'), p[:pdu_hex]
  end

  def test_a_retransmission_is_not_decoded_twice
    pdu = mapping(16)
    send_seg(pdu)
    assert_equal({ retransmission: true }, send_seg(pdu, seq: ISN + 1))
    assert_equal 1, send_seg(mapping(17))[:pdus].size, 'the stream goes on'
  end

  def test_a_partial_retransmission_decodes_only_the_new_octets
    one = mapping(16)
    two = mapping(17)
    send_seg(one)
    r = send_seg(one.byteslice(5..) + two, seq: ISN + 1 + 5)
    assert r[:retransmission]
    assert_equal [two.unpack1('H*')], r[:pdus].map { _1[:pdu_hex] }
    assert_equal OFF + one.bytesize - 5, r[:pdus].first[:pieces].first[:offset]
  end

  # A segment tcpdump dropped: the stream waits, then gives up on it,
  # unsynced, and finds its place again at a segment that starts a PDU.
  def test_a_gap
    pdu = mapping(16)
    @seq += pdu.bytesize # the lost segment
    r = nil
    (Capture::Stream::HOLD + 1).times { r = send_seg('x'.b * 10) }
    assert r[:gap]
    assert r[:unsynced]
    refute r.key?(:pdus)
    p = send_seg(mapping(17))[:pdus].first
    assert_equal mapping(17).unpack1('H*'), p[:pdu_hex], 'synced again'
  end

  # The capture began inside the session: no SYN seen.
  def test_a_capture_begun_inside_a_session
    s = Capture::Stream.new
    pdu = mapping(16)
    tail = Capture::Frame.new(Frames.tcp(A, B, 5000, pdu.byteslice(7..), sport: 1, dport: 646)).segment
    assert_equal({ unsynced: true }, s.feed('g1', tail))
    head = Capture::Frame.new(Frames.tcp(A, B, 5000 + pdu.bytesize - 7, pdu, sport: 1, dport: 646)).segment
    assert_equal pdu.unpack1('H*'), s.feed('g2', head)[:pdus].first[:pdu_hex]
  end

  # The design finds a PDU again only at a segment's start: new octets
  # behind ones seen already are not a start, though a header is there.
  def test_unsynced_finds_a_header_only_at_a_segments_start
    s = Capture::Stream.new
    seg = ->(seq, octets) { Capture::Frame.new(Frames.tcp(A, B, seq, octets, sport: 1, dport: 646)).segment }
    assert_equal({ unsynced: true }, s.feed('g1', seg.(5000, 'x'.b * 10)))
    r = s.feed('g2', seg.(5005, 'x'.b * 5 + mapping(16)))
    assert r[:unsynced]
    assert_nil r[:pdus]
  end

  def test_a_length_past_the_maximum_unsyncs
    bad = [1, 5000].pack('nn') + 'x'.b * 10
    r = send_seg(bad)
    assert r[:unsynced]
    assert_match(/no LDP header where one should start: version 1, length 5000/, r[:errors].first)
  end

  # RFC 5036 3.5.3: the smaller Max PDU Length proposed, read from the
  # two Initializations.
  def test_the_negotiated_maximum
    init = ->(max) { PDU.new(ldp_id: "#{A}:0", messages: [{ type: :initialization, message_id: 1, common_session: { keepalive_time: 30, max_pdu_length: max, receiver_ldp_id: "#{B}:0" } }]).encode }
    send_seg(init.(1000))
    big = PDU.new(ldp_id: "#{A}:0", messages: [{ type: :address, message_id: 2, address_list: Array.new(260) { "10.1.#{_1 / 250}.#{_1 % 250 + 1}" } }]).encode
    assert_operator big.bytesize, :>, 1000
    assert send_seg(big)[:unsynced], 'past the 1000 proposed'
  end

  def init_both(max)
    init = ->(from, to) { PDU.new(ldp_id: "#{from}:0", messages: [{ type: :initialization, message_id: 1, common_session: { keepalive_time: 30, max_pdu_length: max, receiver_ldp_id: "#{to}:0" } }]).encode }
    send_seg(init.(A, B))
    feed(Frames.tcp(B, A, @back, init.(B, A), sport: 646, dport: 40_000))
    @back += init.(B, A).bytesize
  end

  def pdu_of(length)
    # The LDP ID 6, the message header 8, the list's TLV header 4 and
    # family 2, then 4 per address.
    n = (length - 20) / 4
    PDU.new(ldp_id: "#{A}:0", messages: [{ type: :address, message_id: 2, address_list: Array.new(n) { "10.1.#{_1 / 250}.#{_1 % 250 + 1}" } }]).encode
  end

  # Max PDU Length belongs to one connection: the next on the same
  # endpoints negotiates afresh (RFC 5036 3.5.3).
  def test_a_new_connection_negotiates_afresh
    feed(Frames.tcp(B, A, 7000, flags: [:syn], sport: 646, dport: 40_000))
    @back = 7001
    init_both(300)
    big = pdu_of(404)
    assert_equal 404, big.byteslice(2, 2).unpack1('n')
    assert send_seg(big)[:unsynced], 'past the 300 agreed'
    feed(Frames.tcp(A, B, 50_000, flags: [:syn]))
    @seq = 50_001
    feed(Frames.tcp(B, A, 9000, flags: [:syn], sport: 646, dport: 40_000))
    @back = 9001
    init_both(500)
    r = send_seg(big)
    refute r[:unsynced], r.inspect
    assert_equal 1, r[:pdus].size
    assert_empty r[:pdus].first[:errors]
  end

  # A connection closed both ways is retired: the next, captured without
  # its SYN, starts from the default.
  def test_a_closed_connection_is_retired
    feed(Frames.tcp(B, A, 7000, flags: [:syn], sport: 646, dport: 40_000))
    @back = 7001
    init_both(300)
    feed(Frames.tcp(A, B, @seq, flags: [:fin]))
    feed(Frames.tcp(B, A, @back, flags: [:fin], sport: 646, dport: 40_000))
    @seq = 60_000
    r = send_seg(pdu_of(404))
    refute r[:unsynced], r.inspect
    assert_equal 1, r[:pdus]&.size, r.inspect
  end

  def test_a_reset_connection_is_retired
    feed(Frames.tcp(B, A, 7000, flags: [:syn], sport: 646, dport: 40_000))
    @back = 7001
    init_both(300)
    feed(Frames.tcp(B, A, @back, flags: [:rst], sport: 646, dport: 40_000))
    @seq = 60_000
    assert_equal 1, send_seg(pdu_of(404))[:pdus]&.size
  end

  def test_directions_are_apart
    pdu = mapping(16)
    send_seg(pdu.byteslice(0, 10))
    feed(Frames.tcp(B, A, 7000, flags: [:syn], sport: 646, dport: 40_000))
    back = feed(Frames.tcp(B, A, 7001, mapping(20), sport: 646, dport: 40_000))
    assert_equal 1, back[:pdus].size
    assert_equal 1, send_seg(pdu.byteslice(10..))[:pdus].size
  end
end
