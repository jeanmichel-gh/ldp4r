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

# The wire test of Session and Lsr (step 2, amendment 1's stage 1): an
# LDP::Lsr on real sockets against FRR's ldpd, in network namespaces,
# from either role. Each side originates and each reads the other's:
# the session, the addresses, a label for each side's loopback, and the
# label base each side builds from them.
#
#   sudo env "PATH=$PATH" ruby -I. test/interop/lsr_test.rb
#   sudo env "PATH=$PATH" LDP4R_FRR_IMAGE=quay.io/frrouting/frr:10.7.1 ruby -I. test/interop/lsr_test.rb
class Lsr_Interop_Test < Test::Unit::TestCase
  OUR_LSR = '10.255.0.1'
  LOOPBACK = "#{OUR_LSR}/32".freeze
  FRR_LOOPBACK = "#{Lab::FRR_LSR}/32".freeze

  def setup
    why = Lab.missing
    return unless why

    flunk "LDP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['LDP4R_REQUIRE_FRR']
    omit(why)
  end

  def test_lsr_active
    run_case('la', ours: '10.88.0.3', role: 'active')
  end

  def test_lsr_passive
    run_case('lp', ours: '10.88.0.1', role: 'passive')
  end

  private

  def run_case(name, ours:, role:)
    Lab.open(name, ours: ours, routes: [LOOPBACK]) { exercise(_1, name, ours: ours, role: role) }
  end

  def exercise(lab, name, ours:, role:)
    puts "\n#{name}: FRR #{lab.frr_version}"
    # FRR's loopback, as our IGP would give it: via FRR, on the link.
    routes = [{ prefix: FRR_LOOPBACK, metric: 20, protocol: 188, next_hops: [{ via: Lab::FRR_ADDR, dev: Lab::IF }] }]
    config = { iface: Lab::IF, local: ours, lsr: OUR_LSR, routes: routes, hold_hellos: role == 'passive' }
    stdin, stdout, stderr, thread = Open3.popen3(*lab.ours_cmd(RbConfig.ruby, '-I', Lab::ROOT,
                                                               File.join(__dir__, 'lsr_driver.rb'), JSON.generate(config)))
    lines = Queue.new
    log = []
    reader = Thread.new { stdout.each_line { lines << JSON.parse(_1) } }
    take = lambda do |timeout, &want|
      deadline = Time.now + timeout
      while Time.now < deadline
        e = begin
          lines.pop(timeout: 0.5)
        rescue ArgumentError
          lines.pop
        end
        next unless e

        log << e
        return e if want.(e)
      end
      nil
    end
    up = take.(60) { _1['kind'] == 'session' && _1.dig('data', 'to') == 'operational' }
    unless up
      stdin.puts 'dump'
      dump = take.(5) { _1.key?('dump') }&.fetch('dump')
      seen = log.reject { _1['action'] == 'SendHello' }
      flunk "no session in 60 s, #{log.count { _1['action'] == 'SendHello' }} Hellos sent.\n" \
            "what our Lsr did:\n#{seen.map(&:to_json).join("\n")}\n" \
            "its adjacencies: #{dump&.fetch('adjacencies', nil).to_json}\nits sessions: #{dump&.fetch('sessions', nil).to_json}\n" \
            "#{lab.state}\n#{stderr_now(stderr)}"
    end
    created = log.find { _1['kind'] == 'session_created' }
    assert_equal role, created.dig('data', 'role')

    # FRR's side.
    neighbor = lab.wait_for(30) do
      n = lab.frr_json('show mpls ldp neighbor detail json')&.dig(OUR_LSR)
      n if n && n['state'] == 'OPERATIONAL'
    end
    assert neighbor, "FRR has no session with #{OUR_LSR}: #{lab.frr('show mpls ldp neighbor detail')}"
    assert_equal %w[0x0506 0x050B 0x0603], neighbor['receivedCapabilities'].map { _1['tlvType'] }.sort
    rows = lab.wait_for(30) do
      r = lab.frr_json('show mpls ldp binding json')&.fetch('bindings', nil)
      r if r&.any? { _1['prefix'] == LOOPBACK && _1['neighborId'] == OUR_LSR }
    end
    assert rows, "FRR has no label from us: #{lab.frr('show mpls ldp binding')}"
    puts "FRR's bindings: #{rows.select { _1['neighborId'] == OUR_LSR }.to_json}"
    ours_row = rows.find { _1['prefix'] == LOOPBACK && _1['neighborId'] == OUR_LSR }
    assert_equal 1, ours_row['inUse'], 'FRR routes our loopback to us'
    # Independent control: a label of ours for FRR's loopback, from the
    # block, before or after FRR's own.
    frr_row = rows.find { _1['prefix'] == FRR_LOOPBACK && _1['neighborId'] == OUR_LSR }
    assert frr_row, 'FRR has our label for its loopback'
    assert_include (24_000..31_999), frr_row['remoteLabel'].to_i
    puts "FRR's label table:\n#{lab.frr('show mpls table')}"

    # Our side.
    sleep 2
    stdin.puts 'dump'
    dump = take.(10) { _1.key?('dump') }&.fetch('dump')
    assert dump, 'no dump'
    puts "our bindings: #{dump['bindings'].to_json}"
    puts "our label routes: #{dump['label_routes'].to_json}"
    puts "our overlays: #{dump['overlays'].to_json}"
    s = dump['sessions'].fetch("#{Lab::FRR_LSR}:0")
    assert_equal 'operational', s['state']
    assert_equal 180, s['keepalive_time']
    assert_equal %w[dynamic_announcement typed_wildcard_capability unrecognized_notification], s['peer_capabilities'].sort
    b = dump['bindings'].fetch(FRR_LOOPBACK)
    assert_equal({ "#{Lab::FRR_LSR}:0" => 3 }, b['remote'], 'FRR: implicit null for its own address')
    assert_equal ["#{Lab::FRR_LSR}:0"], b['in_use']
    assert_equal frr_row['remoteLabel'].to_i, b['local_label']
    # Our label for FRR's loopback pops toward FRR; no overlay, since the
    # only next hop's label is implicit null.
    assert_equal [{ 'via' => Lab::FRR_ADDR, 'dev' => Lab::IF, 'label' => 'pop' }],
                 dump['label_routes'].fetch(b['local_label'].to_s)['next_hops']
    assert_equal({ 'installed' => false, 'reason' => 'implicit_null' }, dump['overlays'][FRR_LOOPBACK])
    findings = log.select { _1['kind'] == 'finding' }
    assert_empty findings, findings.to_json

    # A Shutdown from us ends FRR's session.
    stdin.puts 'stop'
    assert take.(10) { _1['stopped'] }
    gone = lab.wait_for(20) do
      n = lab.frr('show mpls ldp neighbor')
      !n.include?(OUR_LSR) || n.match?(/#{Regexp.escape(OUR_LSR)}\s+(?!OPERATIONAL)\S+/)
    end
    assert gone, "FRR kept the session: #{lab.frr('show mpls ldp neighbor')}"
    puts "FRR sent: #{neighbor['sentMessages'].reduce(:merge).to_json}"
  ensure
    stdin&.close
    Process.kill('TERM', thread.pid) rescue nil if thread&.alive?
    reader&.kill
  end

  def stderr_now(stderr)
    stderr.read_nonblock(65_536)
  rescue IO::WaitReadable, EOFError
    ''
  end
end
