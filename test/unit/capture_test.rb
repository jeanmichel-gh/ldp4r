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
require 'json'
require 'stringio'
require 'tmpdir'
require 'ldp4r'
require 'ldp/capture'
require_relative '../support/frames'

# ldp4r capture, from a pcap file: the capture line, then one packet per
# frame with its frame ID, and the decode on the segment that completes
# a PDU.
class Capture_Test < Test::Unit::TestCase
  include LDP

  A = '10.0.0.1'
  B = '10.0.0.2'
  FIXTURE = File.expand_path('../fixtures/frr-frr.pcap', __dir__)
  RUN = '00112233aabbccdd'

  def mapping(label) = PDU.new(ldp_id: "#{A}:0", messages: [{ type: :label_mapping, message_id: label, fec: [{ prefix: '10.9.9.9/32' }], label: label }]).encode

  def capture(path, *args)
    out = StringIO.new
    status = Capture.run(['capture', '-r', path, *args], out: out, run_id: RUN)
    [status, out.string.lines.map { JSON.parse(_1, symbolize_names: true) }]
  end

  def capture_frames(frames)
    path = File.join(Dir.mktmpdir, 'c.pcap')
    File.binwrite(path, Frames.pcap(frames))
    capture(path)
  end

  def test_the_capture_line
    status, lines = capture(FIXTURE)
    assert_equal 0, status
    c = lines.first[:capture]
    assert_equal({ interface: nil, file: FIXTURE, link: 'ethernet', unit: 'frame', run: RUN }, c.except(:filter))
    assert_match(/tcp port 646 or udp port 646/, c[:filter])
  end

  def test_one_packet_per_frame_with_its_id
    _, lines = capture(FIXTURE)
    packets = lines.drop(1).map { _1[:packet] }
    assert_equal (1..packets.size).map { "ldp:#{RUN}:#{_1}" }, packets.map { _1[:frame] }
    assert packets.all? { _1[:link] == 'ethernet' && _1[:hex].is_a?(String) }
    hello = packets.first
    assert_match(/Hello/, hello[:summary])
    refute hello.key?(:pdu_hex), 'a Hello is decoded in the frame'
    assert_nil hello[:fields].last[:pdu]
    init = packets.find { _1[:summary].include?('Initialization') }
    assert_equal [init[:frame]], init[:spans]
    assert_equal true, init[:fields].last[:pdu]
    piece = init[:pieces].first
    assert_equal init[:pdu_hex][0, piece[:length] * 2], init[:hex][piece[:offset] * 2, piece[:length] * 2]
  end

  # FRR sends Initialization and Keepalive in one segment: both decoded.
  def test_two_pdus_in_one_frame
    _, lines = capture(FIXTURE)
    two = lines.drop(1).map { _1[:packet] }.find { _1[:pdus] }
    assert_equal 2, two[:pdus].size
    assert_equal two[:pdus].first[:pdu_hex], two[:pdu_hex]
  end

  def test_a_pdu_across_two_frames_on_the_wire
    pdu = mapping(16)
    _, lines = capture_frames([Frames.tcp(A, B, 99, flags: [:syn]), Frames.tcp(A, B, 100, pdu.byteslice(0, 12)),
                               Frames.tcp(A, B, 112, pdu.byteslice(12..))])
    _, _, first, second = lines.map { _1[:packet] }
    assert first[:continuation]
    assert_match(/LDP continuation: 12 of #{pdu.bytesize} octets/, first[:summary])
    refute first.key?(:pdu_hex)
    assert_equal ["ldp:#{RUN}:2", "ldp:#{RUN}:3"], second[:spans]
    assert_equal pdu.unpack1('H*'), second[:pdu_hex]
    # Every piece's octets are where it says, in its frame's hex.
    frames = lines.drop(1).to_h { [_1[:packet][:frame], _1[:packet][:hex]] }
    second[:pieces].each do |p|
      assert_equal second[:pdu_hex][p[:pdu_offset] * 2, p[:length] * 2], frames[p[:frame]][p[:offset] * 2, p[:length] * 2]
    end
  end

  def test_the_end_of_one_and_the_start_of_the_next
    one = mapping(16)
    _, lines = capture_frames([Frames.tcp(A, B, 99, flags: [:syn]), Frames.tcp(A, B, 100, one + mapping(17).byteslice(0, 6))])
    p = lines.last[:packet]
    assert_equal one.unpack1('H*'), p[:pdu_hex]
    assert_match(/and the start of the next PDU: 6 of #{mapping(17).bytesize} octets/, p[:summary])
    assert_equal({ octets: 6, of: mapping(17).bytesize }, p[:next_pdu])
  end

  def test_a_retransmission
    pdu = mapping(16)
    _, lines = capture_frames([Frames.tcp(A, B, 99, flags: [:syn]), Frames.tcp(A, B, 100, pdu), Frames.tcp(A, B, 100, pdu)])
    p = lines.last[:packet]
    assert p[:retransmission]
    assert_match(/retransmission\z/, p[:summary])
    refute p.key?(:pdu_hex)
  end

  # Validation's findings go to errors: here bad_version (RFC 5036 3.5.1.2.1).
  def test_a_hello_with_a_finding
    hello = PDU.new(ldp_id: "#{A}:0", messages: [{ type: :hello, message_id: 1, common_hello: { hold_time: 15 }, transport_address: A }])
    bad = PDU.new(hello.to_hash.merge(version: 2))
    _, lines = capture_frames([Frames.udp(A, '224.0.0.2', hello.encode), Frames.udp(A, '224.0.0.2', bad.encode)])
    assert_empty lines[1][:packet][:errors]
    assert_match(/version/, lines[2][:packet][:errors].join)
  end

  def test_not_a_pcap
    path = File.join(Dir.mktmpdir, 'x')
    File.binwrite(path, 'x' * 24)
    status, lines = capture(path)
    assert_equal 1, status
    assert_match(/not a pcap stream/, lines.first[:error])
  end

  # A missing file is its own error, not a missing tcpdump.
  def test_a_missing_file_says_so
    assert_equal [1, [{ error: 'No such file or directory @ rb_sysopen - /nonexistent.pcap' }]],
                 capture('/nonexistent.pcap')
  end

  def test_the_program
    out = IO.popen([RbConfig.ruby, File.expand_path('../../exe/ldp4r', __dir__), 'capture', '-r', FIXTURE, '-c', '3'], &:read)
    assert_equal 4, out.lines.size
    assert_equal 3, JSON.parse(out.lines.last)['packet']['seq']
  end

  def test_the_tcpdump_command
    assert_equal %w[tcpdump -U -n -s 0 -y LINUX_SLL -w - -i any tcp port 646], Capture.tcpdump(interface: 'any', filter: 'tcp port 646')
  end
end
