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
require 'ldp/capture/frame'
require_relative '../../support/frames'

class Frame_Test < Test::Unit::TestCase
  include LDP

  def hello = PDU.new(ldp_id: '10.0.0.1:0', messages: [{ type: :hello, message_id: 1, common_hello: { hold_time: 15 }, transport_address: '10.0.0.1' }]).encode

  def test_a_hello_in_the_frames_offsets
    raw = Frames.udp('10.0.0.1', '224.0.0.2', hello)
    f = Capture::Frame.new(raw)
    assert f.ldp?
    assert_nil f.segment
    assert_equal %w[Ethernet IPv4 UDP], f.fields.first(3).map { _1[:name] }
    ldp = f.fields.last
    assert_equal 42, ldp[:offset]
    assert_nil ldp[:pdu]
    assert_equal hello.unpack1('H*'), raw.unpack1('H*')[ldp[:offset] * 2, ldp[:length] * 2]
    assert_match(/Hello/, f.summary)
  end

  def test_a_tcp_segment
    raw = Frames.tcp('10.0.0.1', '10.0.0.2', 7, 'abc'.b, sport: 40_000, dport: 646)
    s = Capture::Frame.new(raw).segment
    assert_equal '10.0.0.1:40000>10.0.0.2:646', s.flow
    assert_equal '10.0.0.1:40000|10.0.0.2:646', s.connection
    assert_equal [7, 54, 'abc'], [s.seq, s.offset, s.payload]
    refute s.syn
    assert Capture::Frame.new(Frames.tcp('10.0.0.1', '10.0.0.2', 7, flags: [:syn])).segment.syn
  end

  def test_not_ldp
    f = Capture::Frame.new(Frames.udp('10.0.0.1', '10.0.0.2', 'x'.b, sport: 53, dport: 53))
    refute f.ldp?
    assert_equal 'not LDP', f.to_h[:summary]
    refute Capture::Frame.new(Frames.tcp('10.0.0.1', '10.0.0.2', 1, 'x'.b, sport: 22, dport: 22)).segment
  end

  def test_a_frame_cut_short_never_raises
    raw = Frames.udp('10.0.0.1', '224.0.0.2', hello)
    (0...raw.bytesize).each { |n| assert_kind_of Hash, Capture::Frame.new(raw.byteslice(0, n)).to_h }
  end

  def test_a_wrong_ip_checksum
    raw = Frames.udp('10.0.0.1', '224.0.0.2', hello)
    raw.setbyte(24, raw.getbyte(24) ^ 0xff)
    assert_include Capture::Frame.new(raw).errors, 'IPv4 header checksum is wrong'
  end
end
