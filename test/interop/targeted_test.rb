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

# The wire test of targeted sessions (amendment 1): ldp4rd and FRR's
# ldpd with Extended Discovery only, RFC 5036 2.4.2. FRR runs LDP on no
# interface, and ldp4rd on none, so only Targeted Hellos bring the
# session up. Each way: ldp4rd targets FRR, which accepts; then FRR
# targets ldp4rd, which accepts.
class Targeted_Interop_Test < Test::Unit::TestCase
  OUR_LSR = '10.255.0.1'
  OURS = '10.88.0.3'
  SOCKET = '@ldp4rd-targeted'
  EXE = File.join(Lab::ROOT, 'exe')

  def setup
    why = Lab.missing || ('needs the kernel\'s MPLS' unless File.exist?('/proc/sys/net/mpls/platform_labels'))
    return unless why

    flunk "LDP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['LDP4R_REQUIRE_FRR']
    omit(why)
  end

  def test_targeted_sessions_with_frr
    Lab.open('tg', ours: OURS, ldp_interfaces: []) { exercise(_1) }
  end

  private

  def exercise(lab)
    puts "\nFRR #{lab.frr_version}"
    ns = lab.ours_ns
    sh "ip netns exec #{ns} sh -c 'sysctl -qw net.mpls.platform_labels=32000; ip addr add #{OUR_LSR}/32 dev lo'"

    # ldp4rd targets FRR; FRR accepts and answers (3.5.2, R).
    lab.frr_ldp('address-family ipv4', 'discovery targeted-hello accept')
    pid = start_ours(lab, 'targeted' => [Lab::FRR_ADDR])
    up(lab, 'ldp4rd targeting FRR')
    d = cli(lab, 'show.discovery')
    assert_equal [['targeted', nil, "#{Lab::FRR_LSR}:0", Lab::FRR_ADDR]],
                 d.map { _1.values_at('type', 'interface', 'peer', 'transport_address') }
    puts "ours: #{d.to_json}"
    frr = lab.frr('show mpls ldp discovery detail')
    puts "FRR's discovery:\n#{frr}"
    assert_match(/#{Regexp.escape(OURS)}/, frr, 'FRR has a targeted adjacency with us')
    labels(lab)
    stop(pid)

    # FRR targets ldp4rd, which accepts it, and answers.
    lab.frr_ldp('address-family ipv4', 'no discovery targeted-hello accept', expect: 'mpls ldp')
    lab.frr_ldp('address-family ipv4', "neighbor #{OURS} targeted")
    pid = start_ours(lab, 'accept_targeted' => true)
    up(lab, 'FRR targeting ldp4rd')
    d = cli(lab, 'show.discovery')
    assert_equal [['targeted', "#{Lab::FRR_LSR}:0"]], d.map { _1.values_at('type', 'peer') }
    labels(lab)
  ensure
    stop(pid) if pid
  end

  def start_ours(lab, extra)
    file = File.join(lab.dir, 'ldp4rd.yml')
    File.write(file, JSON.generate({ 'lsr_id' => OUR_LSR, 'transport_address' => OURS, 'interfaces' => {},
                                     'addresses' => [OUR_LSR], 'socket' => SOCKET }.merge(extra)))
    @log = File.join(lab.dir, 'ldp4rd.log')
    spawn(*lab.ours_cmd(RbConfig.ruby, File.join(EXE, 'ldp4rd'), '-f', file, '--log', @log), err: @log)
  end

  def up(lab, what)
    n = lab.wait_for(60) { cli(lab, 'show.neighbors')&.find { _1['state'] == 'operational' } }
    assert n, "#{what}: no session: #{cli(lab, 'show.neighbors')}\n#{lab.frr('show mpls ldp discovery')}\n" \
              "#{File.read(@log).then { _1[-3000..] || _1 }}\n#{lab.frr('show running-config')}"
    assert_equal "#{Lab::FRR_LSR}:0", n['peer_id']
    puts "#{what}: up, #{n['role']}"
  end

  # Each side has the other's label for its loopback: the session
  # carries labels as a link session does.
  def labels(lab)
    ours = lab.wait_for(30) do
      cli(lab, 'show.bindings')&.dig("#{Lab::FRR_LSR}/32", 'remote', "#{Lab::FRR_LSR}:0")
    end
    refute_nil ours, "no label from FRR for its loopback: #{cli(lab, 'show.bindings')}"
    rows = lab.wait_for(30) do
      r = lab.frr_json('show mpls ldp binding json')&.fetch('bindings', nil)
      r if r&.any? { _1['prefix'] == "#{OUR_LSR}/32" && _1['neighborId'] == OUR_LSR }
    end
    assert rows, "FRR has not our label: #{lab.frr('show mpls ldp binding')}"
  end

  def stop(pid)
    Process.kill('TERM', pid)
    Process.wait(pid)
  rescue Errno::ESRCH, Errno::ECHILD
    nil
  end

  def cli(lab, method)
    out, _err, st = Open3.capture3(*lab.ours_cmd(RbConfig.ruby, File.join(EXE, 'ldp4r-cli'), '-s', SOCKET, method))
    st.success? ? JSON.parse(out) : nil
  end

  def sh(cmd)
    system(cmd) or raise "failed: #{cmd}"
  end
end
