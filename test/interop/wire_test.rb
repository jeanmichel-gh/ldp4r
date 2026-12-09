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

# The wire test of the codec (routescope docs/design/protocol-conventions.md,
# amendment 1, stage 1): a peer built on the codec alone against FRR's
# ldpd, in network namespaces. Each side originates and each reads the
# other's: discovery, the session from either role, addresses and label
# mappings both ways, End-of-LIB, and a Shutdown.
#
#   sudo env "PATH=$PATH" ruby -I. test/interop/wire_test.rb
#   sudo env "PATH=$PATH" LDP4R_FRR_IMAGE=quay.io/frrouting/frr:10.7.1 ruby -I. test/interop/wire_test.rb
class Wire_Test < Test::Unit::TestCase
  OUR_LSR = '10.255.0.1'
  LOOPBACK = "#{OUR_LSR}/32".freeze
  LINK = '10.88.0.0/24'.freeze
  MAPPINGS = [{ prefix: LINK, label: 24_000 }, { prefix: LOOPBACK, label: 24_001 }].freeze

  def setup
    why = Lab.missing
    return unless why

    flunk "LDP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['LDP4R_REQUIRE_FRR']
    omit(why)
  end

  def test_active_we_connect
    run_case('wa', ours: '10.88.0.3', role: 'active')
  end

  def test_passive_frr_connects
    run_case('wp', ours: '10.88.0.1', role: 'passive')
  end

  private

  def run_case(name, ours:, role:)
    Lab.open(name, ours: ours, routes: [LOOPBACK]) { exercise(_1, name, ours: ours, role: role) }
  end

  def exercise(lab, name, ours:, role:)
    puts "\n#{name}: FRR #{lab.frr_version}"
    config = { iface: Lab::IF, local: ours, lsr: OUR_LSR, mappings: MAPPINGS }
    stdin, stdout, stderr, thread = Open3.popen3(*lab.ours_cmd(RbConfig.ruby, '-I', Lab::ROOT, File.join(__dir__, 'peer.rb'),
                                                               JSON.generate(config)))
    events = Queue.new
    log = []
    reader = Thread.new { stdout.each_line { events << JSON.parse(_1) } }
    take = lambda do |timeout, &want|
      deadline = Time.now + timeout
      while Time.now < deadline
        e = begin
          events.pop(timeout: 0.5)
        rescue ArgumentError
          events.pop
        end
        next unless e

        log << e
        return e if want.(e)
      end
      nil
    end

    discovered = take.(30) { _1['state'] == 'discovered' }
    assert_not_nil discovered, "no Hello from FRR: #{stderr_now(stderr)}"
    assert_equal "#{Lab::FRR_LSR}:0", discovered['peer']
    assert_equal Lab::FRR_ADDR, discovered['peer_address']
    assert_equal role, discovered['role']
    assert_not_nil take.(60) { _1['state'] == 'operational' }, "no session: #{log.last(5)}"

    # FRR's side: the session, our capabilities, our messages, our
    # labels. FRR 10.7.1 keys its neighbors by LSR ID, and lists its
    # counts and capabilities as arrays of one-key objects (measured).
    neighbor = lab.wait_for(30) do
      n = lab.frr_json('show mpls ldp neighbor detail json')&.dig(OUR_LSR)
      n if n && n['state'] == 'OPERATIONAL' && count(n['receivedMessages'], 'labelMapping') >= MAPPINGS.size
    end
    assert neighbor, "FRR has no session with #{OUR_LSR}: #{lab.frr('show mpls ldp neighbor detail')}"
    assert_equal %w[0x0506 0x050B 0x0603], neighbor['receivedCapabilities'].map { _1['tlvType'] }.sort
    assert_equal 1, count(neighbor['receivedMessages'], 'address')
    assert_equal 1, count(neighbor['receivedMessages'], 'notification'), 'our End-of-LIB'
    puts "FRR sent: #{neighbor['sentMessages'].reduce(:merge).to_json}"
    puts "FRR received: #{neighbor['receivedMessages'].reduce(:merge).to_json}"
    rows = lab.wait_for(30) do
      r = lab.frr_json('show mpls ldp binding json')&.fetch('bindings', nil)
      r if r && MAPPINGS.all? { |m| r.any? { _1['prefix'] == m[:prefix] && _1['neighborId'] == OUR_LSR && _1['remoteLabel'] == m[:label].to_s } }
    end
    assert rows, "FRR did not take our labels: #{lab.frr('show mpls ldp binding')}"
    puts "FRR's bindings: #{rows.to_json}"
    # FRR routes our loopback to us, so it uses our label: it swaps its
    # own to ours (its label table, measured: 16 LDP 10.88.0.x 24001).
    loopback = rows.find { _1['prefix'] == LOOPBACK && _1['neighborId'] == OUR_LSR }
    assert_equal 1, loopback['inUse']
    assert_match(/\b#{loopback['localLabel']}\s+LDP\s+#{Regexp.escape(ours)}\s+24001\b/, lab.frr('show mpls table'))

    # Our side: FRR's address and its implicit null for its LSR ID, every
    # PDU read without a finding and written back byte for byte.
    seen = take.(20) { |e| e['event'] == 'in' && e['pdu']['messages'].any? { _1['type'] == 'label_mapping' && _1['fec'] == [{ 'prefix' => "#{Lab::FRR_LSR}/32" }] } }
    assert seen, 'no Label Mapping from FRR for its LSR ID'
    mapping = seen['pdu']['messages'].find { _1['fec'] == [{ 'prefix' => "#{Lab::FRR_LSR}/32" }] }
    assert_equal 3, mapping['label'], 'implicit null for its own address (RFC 5036 3.10.2)'
    take.(3) { false }
    received = log.select { _1['event'] == 'in' }
    kinds = received.flat_map { |e| e['pdu']['messages'].map { _1['type'] } }.uniq
    puts "received from FRR: #{kinds.sort.join(', ')}; #{received.size} PDUs"
    assert_empty %w[hello initialization keepalive address label_mapping] - kinds
    addresses = received.flat_map { |e| e['pdu']['messages'].filter_map { _1['address_list'] } }.flatten
    assert_include addresses, Lab::FRR_ADDR
    received.each do |e|
      assert_true e['round_trip'], "not written back: #{e['hex']}"
      assert_empty e['findings'], e['hex']
    end

    # A Shutdown from us ends FRR's session.
    stdin.puts 'stop'
    assert_not_nil take.(10) { _1['state'] == 'shutdown sent' }
    gone = lab.wait_for(20) do
      n = lab.frr('show mpls ldp neighbor')
      !n.include?(OUR_LSR) || n.match?(/#{Regexp.escape(OUR_LSR)}\s+(?!OPERATIONAL)\S+/)
    end
    assert gone, "FRR kept the session: #{lab.frr('show mpls ldp neighbor')}"
  ensure
    stdin&.close
    Process.kill('TERM', thread.pid) rescue nil if thread&.alive?
    reader&.kill
  end

  # A count from FRR's array of one-key objects: [{ "keepalive": 1 }, ...].
  def count(list, key)
    Array(list).find { _1.key?(key) }&.fetch(key).to_i
  end

  def stderr_now(stderr)
    stderr.read_nonblock(65_536)
  rescue IO::WaitReadable, EOFError
    ''
  end
end
