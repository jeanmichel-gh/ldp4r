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

# The wire test of step 6 (amendment 1): ldp4rd and FRR's ldpd with
# TCP MD5 (RFC 5036 2.9.2) and GTSM (RFC 6720), each side originating
# and each reading the other's. What is on the wire is read off it.
class Auth_Interop_Test < Test::Unit::TestCase
  OUR_LSR = '10.255.0.1'
  OURS = '10.88.0.3'
  SOCKET = '@ldp4rd-auth'
  EXE = File.join(Lab::ROOT, 'exe')
  KEY = 'ldp4r-sekrit'

  def setup
    why = Lab.missing || ('needs the kernel\'s MPLS' unless File.exist?('/proc/sys/net/mpls/platform_labels')) ||
          ('needs tcpdump' unless system('which tcpdump > /dev/null 2>&1'))
    return unless why

    flunk "LDP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['LDP4R_REQUIRE_FRR']
    omit(why)
  end

  def test_md5_and_gtsm_with_frr
    Lab.open('au', ours: OURS) { exercise(_1) }
  end

  private

  def exercise(lab)
    puts "\nFRR #{lab.frr_version}"
    ns = lab.ours_ns
    sh "ip netns exec #{ns} sh -c 'sysctl -qw net.mpls.platform_labels=32000; ip addr add #{OUR_LSR}/32 dev lo'"
    lab.frr_ldp("neighbor #{OUR_LSR} password #{KEY}")
    # Every LDP segment of the session, both ways, from its SYN.
    pcap = File.join(lab.dir, 'auth.pcap')
    dump = spawn('ip', 'netns', 'exec', ns, 'tcpdump', '-i', Lab::IF, '-U', '-w', pcap, 'tcp port 646',
                 %i[out err] => File::NULL)
    sleep 1
    file = File.join(lab.dir, 'ldp4rd.yml')
    File.write(file, JSON.generate('lsr_id' => OUR_LSR, 'transport_address' => OURS, 'interfaces' => { Lab::IF => OURS },
                                   'addresses' => [OUR_LSR], 'socket' => SOCKET,
                                   'passwords' => { Lab::FRR_LSR => KEY }))
    log = File.join(lab.dir, 'ldp4rd.log')
    pid = spawn(*lab.ours_cmd(RbConfig.ruby, File.join(EXE, 'ldp4rd'), '-f', file, '--log', log), err: log)

    n = lab.wait_for(60) { cli(lab, 'show.neighbors')&.find { _1['state'] == 'operational' } }
    assert n, "no session with MD5 and GTSM: #{cli(lab, 'show.neighbors')}\n#{File.read(log)}"
    assert_equal ['md5', true], n.values_at('authentication', 'gtsm'), 'FRR set G, and so did we'
    puts "FRR: #{lab.frr('show mpls ldp neighbor detail').lines.grep(/md5|auth|ttl|gtsm/i).join.strip}"
    sleep 1
    Process.kill('INT', dump)
    Process.wait(dump)
    dump = nil
    lines, = Open3.capture2('tcpdump', '-nn', '-v', '-r', pcap)
    segments = lines.split(/\n(?=\d\d:)/)
    from_us = segments.grep(/ #{Regexp.escape(OURS)}\.\d+ > #{Regexp.escape(Lab::FRR_ADDR)}\./)
    from_frr = segments.grep(/ #{Regexp.escape(Lab::FRR_ADDR)}\.\d+ > #{Regexp.escape(OURS)}\./)
    puts "on the wire: #{from_us.size} segments from us, #{from_frr.size} from FRR; first:\n#{segments.first}"
    refute_empty from_us
    refute_empty from_frr
    # RFC 2385: every segment carries the digest; RFC 6720 2.3 with RFC
    # 5082 3: every one goes with TTL 255.
    (from_us + from_frr).each do |seg|
      assert_match(/md5/, seg, "a segment without MD5:\n#{seg}")
      assert_match(/ttl 255,/, seg, "a segment not at 255:\n#{seg}")
    end

    # Another key on FRR's side: the session goes, and does not come back.
    # We are the active side, so FRR's kernel drops our SYNs (RFC 2385:
    # no answer), and counts them.
    fails = md5_failures(lab)
    lab.frr_ldp("neighbor #{OUR_LSR} password other-key")
    lab.frr('clear mpls ldp neighbor')
    down = lab.wait_for(30) { cli(lab, 'show.neighbors')&.none? { _1['state'] == 'operational' } }
    assert down, "the session stayed: #{cli(lab, 'show.neighbors')}"
    sleep 20
    assert_empty cli(lab, 'show.neighbors').select { _1['state'] == 'operational' }, 'up again with the wrong key'
    assert_operator md5_failures(lab), :>, fails, 'FRR\'s kernel dropped our segments, signed with the other key'
    puts "FRR's TCPMD5Failure + TCPMD5NotFound: #{fails} -> #{md5_failures(lab)}"
  ensure
    [dump, pid].compact.each do |p|
      Process.kill('TERM', p) rescue nil
      Process.wait(p) rescue nil
    end
  end

  def md5_failures(lab)
    out = lab.frr_ns('cat /proc/net/netstat')
    heads, values = out.lines.select { _1.start_with?('TcpExt:') }.map(&:split)
    %w[TCPMD5Failure TCPMD5NotFound].sum { values[heads.index(_1)].to_i }
  end

  def cli(lab, method)
    out, _err, st = Open3.capture3(*lab.ours_cmd(RbConfig.ruby, File.join(EXE, 'ldp4r-cli'), '-s', SOCKET, method))
    st.success? ? JSON.parse(out) : nil
  end

  def sh(cmd)
    system(cmd) or raise "failed: #{cmd}"
  end
end
