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
require 'rbconfig'
require_relative 'lab'

# The required wire test of step 4 (routescope docs/design/ldp.md,
# Tests; amendment 1's stage 1): ldp4rd, the program, against FRR's
# ldpd in network namespaces. Each side originates and each reads the
# other's, and ldp4rd's routes are read back from the kernel:
#
# - FRR's loopback, by our IGP (an OSPF route) via FRR: FRR maps it with
#   implicit null, so our label for it pops, and it has no overlay;
# - BEYOND, which FRR routes on: FRR maps a label of its own, so our
#   overlay pushes it at OSPF's metric minus one, and our label swaps
#   to it;
# - our loopback: FRR has our implicit null for it, in use.
#
# Then a second ldp4rd in the namespace is refused, and a TERM takes
# ldp4rd's routes out of the kernel and ends FRR's session, leaving
# OSPF's routes.
#
#   sudo env "PATH=$PATH" ruby -I. test/interop/daemon_test.rb
#   sudo env "PATH=$PATH" LDP4R_FRR_IMAGE=quay.io/frrouting/frr:10.7.1 ruby -I. test/interop/daemon_test.rb
class Daemon_Interop_Test < Test::Unit::TestCase
  OUR_LSR = '10.255.0.1'
  OURS = '10.88.0.3'
  LOOPBACK = "#{OUR_LSR}/32".freeze
  FRR_LOOPBACK = "#{Lab::FRR_LSR}/32".freeze
  BEYOND = '10.0.0.77/32'
  SOCKET = '@ldp4rd-interop'
  EXE = File.join(Lab::ROOT, 'exe')

  def setup
    why = Lab.missing || ('needs the kernel\'s MPLS' unless File.exist?('/proc/sys/net/mpls/platform_labels'))
    return unless why

    flunk "LDP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['LDP4R_REQUIRE_FRR']
    omit(why)
  end

  def test_ldp4rd_against_frr
    Lab.open('dm', ours: OURS, routes: [LOOPBACK], beyond: [BEYOND]) { exercise(_1) }
  end

  private

  def exercise(lab)
    puts "\nFRR #{lab.frr_version}"
    ns = lab.ours_ns
    sh "ip netns exec #{ns} sh -c 'sysctl -qw net.mpls.platform_labels=32000; sysctl -qw net.mpls.conf.#{Lab::IF}.input=1; " \
       "ip addr add #{OUR_LSR}/32 dev lo; " \
       "ip route add #{FRR_LOOPBACK} via #{Lab::FRR_ADDR} proto ospf metric 20; " \
       "ip route add #{BEYOND} via #{Lab::FRR_ADDR} proto ospf metric 20'"
    ospf = ospf_routes(ns)
    file = File.join(lab.dir, 'ldp4rd.yml')
    File.write(file, JSON.generate('lsr_id' => OUR_LSR, 'transport_address' => OURS, 'interfaces' => { Lab::IF => OURS },
                                   'addresses' => [OUR_LSR], 'socket' => SOCKET))
    log = File.join(lab.dir, 'ldp4rd.log')
    pid = spawn(*lab.ours_cmd(RbConfig.ruby, File.join(EXE, 'ldp4rd'), '-f', file, '--log', log), err: log)

    n = lab.wait_for(60) { cli(lab, 'show.neighbors')&.find { _1['state'] == 'operational' } }
    assert n, "no session: #{cli(lab, 'show.neighbors')}\n#{File.read(log)}"
    assert_equal "#{Lab::FRR_LSR}:0", n['peer_id']
    assert_equal 'active', n['role'], 'our transport address is the higher'

    # FRR's side: our implicit null for our loopback, in use.
    rows = lab.wait_for(30) do
      r = lab.frr_json('show mpls ldp binding json')&.fetch('bindings', nil)
      r if r&.any? { _1['prefix'] == LOOPBACK && _1['neighborId'] == OUR_LSR } &&
           r.any? { _1['prefix'] == BEYOND && _1['neighborId'] == OUR_LSR }
    end
    assert rows, "FRR has not our labels: #{lab.frr('show mpls ldp binding')}"
    puts "FRR's bindings: #{rows.to_json}"
    ours_row = rows.find { _1['prefix'] == LOOPBACK && _1['neighborId'] == OUR_LSR }
    assert_equal 'imp-null', ours_row['remoteLabel']
    assert_equal 1, ours_row['inUse']
    frr_beyond = rows.find { _1['prefix'] == BEYOND }['localLabel'].to_i
    assert_operator frr_beyond, :>=, 16, "FRR's own label for BEYOND"

    # Ours, from the kernel: the overlay for BEYOND pushes FRR's label,
    # at OSPF's metric minus one; none for FRR's loopback.
    overlay = lab.wait_for(30) { ip_json(ns, "route show #{BEYOND}").find { _1['protocol'] == 'ldp' } }
    assert overlay, "no overlay for #{BEYOND}: #{ip_json(ns, 'route show')}\n#{cli(lab, 'show.bindings').to_json}"
    assert_equal 19, overlay['metric']
    assert_equal Lab::FRR_ADDR, overlay['gateway']
    assert_equal({ 'encap_type' => 'mpls', 'dst' => frr_beyond.to_s }, overlay['encap'])
    assert_empty ip_json(ns, "route show #{FRR_LOOPBACK}").select { _1['protocol'] == 'ldp' }
    b = cli(lab, 'show.bindings')
    assert_equal({ 'installed' => false, 'reason' => 'implicit_null' }, b.dig(FRR_LOOPBACK, 'overlay'))

    # And our label routes: pop toward FRR for its loopback, swap to
    # FRR's label for BEYOND.
    labels = ip_json(ns, '-f mpls route show').to_h { [_1['dst'].to_i, _1] }
    pop = labels.fetch(b.dig(FRR_LOOPBACK, 'local_label'))
    assert_equal ['ldp', Lab::FRR_ADDR, nil], [pop['protocol'], pop.dig('via', 'host'), pop['to']]
    swap = labels.fetch(b.dig(BEYOND, 'local_label'))
    assert_equal ['ldp', Lab::FRR_ADDR, frr_beyond.to_s], [swap['protocol'], swap.dig('via', 'host'), swap['to']]
    puts "our kernel: #{ip_json(ns, 'route show proto ldp').to_json} #{labels.values.to_json}"
    puts "FRR's label table:\n#{lab.frr('show mpls table')}"
    findings = cli(lab, 'show.neighbors').first['received']
    puts "we received: #{findings.to_json}"

    # A second ldp4rd in the namespace stops before touching a route.
    out, st = Open3.capture2e(*lab.ours_cmd(RbConfig.ruby, File.join(EXE, 'ldp4rd'), '-f', file, '-s', '@ldp4rd-second'))
    assert_equal 1, st.exitstatus
    assert_match(/already has a writer in this network namespace/, out)
    assert overlay == ip_json(ns, "route show #{BEYOND}").find { _1['protocol'] == 'ldp' }, 'the first kept its routes'

    # TERM: ldp4rd's routes go, FRR's session ends, OSPF's routes stay.
    Process.kill('TERM', pid)
    Process.wait(pid)
    pid = nil
    assert_empty ip_json(ns, 'route show proto ldp')
    assert_empty ip_json(ns, '-f mpls route show')
    assert_equal ospf, ospf_routes(ns)
    gone = lab.wait_for(20) do
      t = lab.frr('show mpls ldp neighbor')
      !t.include?(OUR_LSR) || t.match?(/#{Regexp.escape(OUR_LSR)}\s+(?!OPERATIONAL)\S+/)
    end
    assert gone, "FRR kept the session: #{lab.frr('show mpls ldp neighbor')}"
    puts File.read(log).lines.grep(/forwarding|session/).first(12).join
  ensure
    if pid
      Process.kill('TERM', pid) rescue nil
      Process.wait(pid) rescue nil
    end
  end

  def cli(lab, method)
    out, _err, st = Open3.capture3(*lab.ours_cmd(RbConfig.ruby, File.join(EXE, 'ldp4r-cli'), '-s', SOCKET, method))
    st.success? ? JSON.parse(out) : nil
  end

  def ip_json(ns, cmd)
    out, = Open3.capture2("ip -n #{ns} -j -d #{cmd}")
    out.strip.empty? ? [] : JSON.parse(out)
  end

  def ospf_routes(ns) = ip_json(ns, 'route show proto ospf')

  def sh(cmd)
    system(cmd) or raise "failed: #{cmd}"
  end
end
