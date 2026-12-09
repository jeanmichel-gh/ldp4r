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
require 'open3'
require_relative 'lab'

# ldp4r capture on a live session (step 4c): tcpdump on our side of the
# link while ldp4rd and FRR's ldpd bring a session up and exchange
# labels. Every frame gets its line and its frame ID; both sides' Hellos,
# Initializations and FRR's Label Mappings are decoded; every PDU's
# pieces are where they say, in their frames' hex.
#
#   sudo env "PATH=$PATH" ruby -I. test/interop/capture_test.rb
class Capture_Interop_Test < Test::Unit::TestCase
  OUR_LSR = '10.255.0.1'
  OURS = '10.88.0.3'
  LOOPBACK = "#{OUR_LSR}/32".freeze
  FRR_LOOPBACK = "#{Lab::FRR_LSR}/32".freeze
  SOCKET = '@ldp4rd-capture-interop'
  EXE = File.join(Lab::ROOT, 'exe')

  def setup
    why = Lab.missing || ('needs the kernel\'s MPLS' unless File.exist?('/proc/sys/net/mpls/platform_labels')) ||
          ('needs tcpdump' unless system('command -v tcpdump >/dev/null'))
    return unless why

    flunk "LDP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['LDP4R_REQUIRE_FRR']
    omit(why)
  end

  def test_capture_a_session_with_frr
    Lab.open('cp', ours: OURS, routes: [LOOPBACK]) { exercise(_1) }
  end

  private

  def exercise(lab)
    puts "\nFRR #{lab.frr_version}"
    ns = lab.ours_ns
    sh "ip netns exec #{ns} sh -c 'sysctl -qw net.mpls.platform_labels=32000; sysctl -qw net.mpls.conf.#{Lab::IF}.input=1; " \
       "ip addr add #{OUR_LSR}/32 dev lo; ip route add #{FRR_LOOPBACK} via #{Lab::FRR_ADDR} proto ospf metric 20'"
    out = File.join(lab.dir, 'capture.jsonl')
    cap = spawn(*lab.ours_cmd(RbConfig.ruby, File.join(EXE, 'ldp4r'), 'capture', '-i', Lab::IF), out: out, err: File::NULL)
    # The capture line comes once tcpdump has the interface open.
    assert lab.wait_for(20) { File.size?(out) }, 'no capture line'

    file = File.join(lab.dir, 'ldp4rd.yml')
    File.write(file, JSON.generate('lsr_id' => OUR_LSR, 'transport_address' => OURS, 'interfaces' => { Lab::IF => OURS },
                                   'addresses' => [OUR_LSR], 'socket' => SOCKET))
    log = File.join(lab.dir, 'ldp4rd.log')
    pid = spawn(*lab.ours_cmd(RbConfig.ruby, File.join(EXE, 'ldp4rd'), '-f', file, '--log', log), err: log)
    rows = lab.wait_for(60) do
      r = lab.frr_json('show mpls ldp binding json')&.fetch('bindings', nil)
      r if r&.any? { _1['prefix'] == LOOPBACK && _1['neighborId'] == OUR_LSR && _1['inUse'] == 1 }
    end
    assert rows, "no labels exchanged: #{lab.frr('show mpls ldp binding')}\n#{File.read(log)}"
    # FRR's Label Mappings and a Keepalive or two after them.
    lab.wait_for(5) { false }
    Process.kill('TERM', cap)
    Process.wait(cap)
    cap = nil
    check(File.readlines(out).map { JSON.parse(_1, symbolize_names: true) })
  ensure
    [cap, pid].compact.each do |p|
      Process.kill('TERM', p) rescue nil
      Process.wait(p) rescue nil
    end
  end

  def check(lines)
    c = lines.first[:capture]
    assert c, "the first line: #{lines.first}"
    assert_equal [Lab::IF, 'ethernet', 'frame'], c.values_at(:interface, :link, :unit)
    assert_match(/\A\h{16}\z/, c[:run])
    packets = lines.drop(1).map { _1[:packet] }
    puts "#{packets.size} frames; #{packets.count { _1[:pdu_hex] }} complete a PDU, " \
         "#{packets.count { _1[:continuation] }} continue one, #{packets.count { _1[:retransmission] }} retransmitted"
    assert_equal (1..packets.size).map { "ldp:#{c[:run]}:#{_1}" }, packets.map { _1[:frame] }
    errors = packets.reject { _1[:errors].empty? }
    assert_empty errors.map { [_1[:frame], _1[:summary], _1[:errors]] }, 'findings on the wire'
    summaries = packets.flat_map { |p| p[:pdus] ? p[:pdus].map { _1[:summary] } : [p[:summary]] }
    [OUR_LSR, Lab::FRR_LSR].each do |lsr|
      assert summaries.any? { _1.include?("Label-Space-ID: #{lsr}:0") && _1.end_with?(': Hello') }, "#{lsr}'s Hello"
      assert summaries.any? { _1.include?("Label-Space-ID: #{lsr}:0") && _1.include?('Initialization') }, "#{lsr}'s Initialization"
    end
    assert summaries.any? { _1.include?("Label-Space-ID: #{Lab::FRR_LSR}:0") && _1.include?('Label Mapping') }, "FRR's Label Mapping"

    hex = packets.to_h { [_1[:frame], _1[:hex]] }
    packets.each do |p|
      Array(p[:pdus] || (p[:pdu_hex] && [p])).each do |pdu|
        assert_equal pdu[:pieces].map { _1[:frame] }.uniq, pdu[:spans]
        assert_equal pdu[:pdu_hex].size / 2, pdu[:pieces].sum { _1[:length] }
        pdu[:pieces].each do |piece|
          assert_equal pdu[:pdu_hex][piece[:pdu_offset] * 2, piece[:length] * 2],
                       hex.fetch(piece[:frame])[piece[:offset] * 2, piece[:length] * 2], "#{p[:frame]}: #{piece}"
        end
        assert_equal true, pdu[:fields].last[:pdu], "#{p[:frame]}: the PDU's fields index pdu_hex"
      end
    end
  end

  def sh(cmd)
    system(cmd) or raise "failed: #{cmd}"
  end
end
