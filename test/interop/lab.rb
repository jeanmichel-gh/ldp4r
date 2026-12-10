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

require 'json'
require 'fileutils'
require 'tmpdir'
require 'open3'

# One link between our network namespace and FRR's ldpd, for the wire
# test. FRR runs natively in a second namespace (CI: the runner's Ubuntu
# package), or from an image in a container when LDP4R_FRR_IMAGE names
# one (ospflab: quay.io/frrouting/frr:10.7.1, since the native ldpd there
# is confined by AppArmor). Needs root and iproute2.
#
#   lab = Lab.new('w1').start(ours: '10.88.0.3')
#   lab.frr_json('show mpls ldp neighbor json')
#   lab.stop
#
# LDP4R_REQUIRE_FRR: fail rather than omit when the tier cannot run
# (routescope docs/design/protocol-conventions.md, part 10).
class Lab
  ROOT = File.expand_path('../..', __dir__)
  FRR = '/usr/lib/frr'
  IF = 'ldp0'
  FRR_ADDR = '10.88.0.2'
  FRR_LSR = '10.0.0.2'
  BEYOND_IF = 'beyond0'
  BEYOND_ADDR = '10.89.0.1/24'
  BEYOND_VIA = '10.89.0.2'
  PREFIX = 24

  def self.image
    ENV['LDP4R_FRR_IMAGE'].to_s.empty? ? nil : ENV['LDP4R_FRR_IMAGE']
  end

  # Why the tier cannot run, or nil.
  def self.missing
    return 'needs root, for network namespaces' unless Process.uid.zero?
    return 'needs iproute2' unless system('which ip > /dev/null')

    if image
      return 'needs docker, for LDP4R_FRR_IMAGE' unless system('which docker > /dev/null')
      return "needs the image #{image}" unless system("docker image inspect #{image} > /dev/null 2>&1")

      return nil
    end
    return 'needs FRR (zebra, ldpd)' unless %w[zebra ldpd].all? { File.executable?("#{FRR}/#{_1}") }
    return 'needs vtysh' unless system('which vtysh > /dev/null')

    %w[ldpd zebra].each do |d|
      next unless apparmor_enforced(d)

      return "AppArmor enforces a profile for #{d}, which denies its pid file under a pathspace. " \
             'Use LDP4R_FRR_IMAGE, or (on a throwaway machine) sudo apparmor_parser -R /etc/apparmor.d/' + d
    end
    nil
  end

  def self.apparmor_enforced(daemon)
    File.read('/sys/kernel/security/apparmor/profiles').match?(/^(#{daemon}|#{FRR}\/#{daemon}) \(enforce\)$/)
  rescue Errno::ENOENT, Errno::EACCES
    false
  end

  attr_reader :name, :dir, :ours_ns

  # A lab started, given to the block, and stopped whatever happens: a
  # start that fails halfway leaves namespaces and FRR to clean up too.
  def self.open(name, **opts)
    lab = new(name)
    lab.start(**opts)
    yield lab
  ensure
    lab&.stop
  end

  def initialize(name)
    @name = name
    @ours_ns = "ldp4r-#{name}-ours"
    @peer_ns = "ldp4r-#{name}-frr"
    @container = "ldp4r-#{name}-frr"
    @dir = Dir.mktmpdir("ldp4r-#{name}")
    @run = "/var/run/frr/ldp4r-#{name}"
    @etc = "/etc/frr/ldp4r-#{name}"
  end

  # Our address on the link. FRR is FRR_ADDR, its LSR ID FRR_LSR.
  # +routes+: prefixes FRR routes to us, so it has a FEC for each.
  # +beyond+: prefixes FRR routes on, away from us, through a dummy link
  # (BEYOND_IF, BEYOND_VIA), so it binds a label of its own for each.
  # +ldp_interfaces+: FRR's interfaces with LDP, when not the default;
  # [] for Extended Discovery only.
  # +frr_lsr+: FRR's LSR ID, when FRR_LSR would collide with an address
  # a test sends (the fault catalog's 10.0.0.2).
  def start(ours:, routes: [], beyond: [], ldp_interfaces: nil, frr_lsr: FRR_LSR)
    @frr_lsr = frr_lsr
    cleanup
    sh "ip netns add #{@ours_ns}"
    sh "ip -n #{@ours_ns} link set lo up"
    if Lab.image then start_container else start_native end
    sh "ip -n #{@ours_ns} addr add #{ours}/#{PREFIX} dev #{IF}"
    sh "ip -n #{@ours_ns} link set #{IF} up"
    frr_sh "ip link set lo up; ip addr add #{@frr_lsr}/32 dev lo; ip addr add #{FRR_ADDR}/#{PREFIX} dev #{IF}; ip link set #{IF} up"
    frr_sh 'sysctl -qw net.mpls.platform_labels=100000'
    routes.each { frr_sh "ip route add #{_1} via #{ours} dev #{IF}" }
    unless beyond.empty?
      frr_sh "ip link add #{BEYOND_IF} type dummy; ip link set #{BEYOND_IF} up; ip addr add #{BEYOND_ADDR} dev #{BEYOND_IF}"
      beyond.each { frr_sh "ip route add #{_1} via #{BEYOND_VIA} dev #{BEYOND_IF}" }
    end
    start_frr_daemons
    configure_ldp(ldp_interfaces || (beyond.empty? ? [IF] : [IF, BEYOND_IF]))
    self
  end

  def stop
    cleanup
    FileUtils.rm_rf(@dir)
  end

  # What ran, rule 5 of the conventions' amendment 1.
  def frr_version
    if Lab.image
      digest, = Open3.capture2('docker', 'image', 'inspect', '--format', '{{index .RepoDigests 0}}', Lab.image)
      "#{Lab.image} #{digest.strip}, #{frr('show version').lines.first.to_s.strip}"
    else
      out, = Open3.capture2e("#{FRR}/ldpd", '--version')
      out.lines.first.to_s.strip
    end
  end

  def frr(cmd)
    out, = if Lab.image then Open3.capture2e('docker', 'exec', @container, 'vtysh', '-c', cmd)
           else Open3.capture2e('vtysh', '-N', "ldp4r-#{@name}", '-c', cmd)
           end
    out.lines.reject { _1.include?('vtysh.conf') || _1.include?('processing failure') }.join
  end

  def frr_json(cmd)
    JSON.parse(frr(cmd))
  rescue JSON::ParserError
    nil
  end

  # A command in our namespace.
  def ours_cmd(*argv)
    ['ip', 'netns', 'exec', @ours_ns, *argv]
  end

  # More lines under mpls ldp, such as a neighbor's password, checked
  # in the running configuration as configure_ldp checks its own. The
  # neighbor's password shows as written.
  # Both sides' discovery and connections, for a failure's message.
  def state
    <<~TEXT
      FRR's discovery:
      #{frr('show mpls ldp discovery detail')}
      FRR's neighbors:
      #{frr('show mpls ldp neighbor detail')}
      FRR's TCP:
      #{frr_ns('ss -tan')}
      our TCP:
      #{`ip netns exec #{@ours_ns} ss -tan 2>&1`}
    TEXT
  end

  def frr_ldp(*lines, expect: lines.last)
    ok = wait_for(30) do
      frr_multi(['configure terminal', 'mpls ldp', *lines, 'end'])
      frr('show running-config').include?(expect)
    end
    raise "FRR did not take #{lines.inspect}" unless ok
  end

  # A command's output in FRR's network namespace.
  def frr_ns(cmd)
    argv = Lab.image ? ['nsenter', '-t', @pid.to_s, '-n', 'sh', '-c', cmd] : ['ip', 'netns', 'exec', @peer_ns, 'sh', '-c', cmd]
    Open3.capture2(*argv).first
  end

  def wait_for(timeout = 30)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until (got = yield)
      return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      sleep 0.2
    end
    got
  end

  private

  def start_native
    sh "ip netns add #{@peer_ns}"
    sh "ip link add #{IF} netns #{@ours_ns} type veth peer name #{IF} netns #{@peer_ns}"
  end

  def start_container
    daemons = File.join(@dir, 'daemons')
    text, = Open3.capture2('docker', 'run', '--rm', '--entrypoint', 'cat', Lab.image, '/etc/frr/daemons')
    File.write(daemons, text.sub(/^ldpd=no/, 'ldpd=yes'))
    sh "docker run -d --name #{@container} --hostname frr --network none --privileged " \
       "-v #{daemons}:/etc/frr/daemons:ro #{Lab.image} > /dev/null"
    pid = wait_for(20) do
      p = `docker inspect -f '{{.State.Pid}}' #{@container} 2>/dev/null`.to_i
      p.positive? && p
    end
    raise 'the FRR container did not start' unless pid

    @pid = pid
    sh "ip link add #{IF} netns #{@ours_ns} type veth peer name ldp4r-#{@name[0, 4]}x"
    sh "ip link set ldp4r-#{@name[0, 4]}x netns #{pid}"
    frr_sh "ip link set ldp4r-#{@name[0, 4]}x name #{IF}"
  end

  def start_frr_daemons
    if Lab.image
      wait_for(30) { frr('show version').include?('FRRouting') } or raise 'FRR did not answer in its container'
      return
    end
    FileUtils.mkdir_p([@run, @etc])
    conf = File.join(@etc, 'frr.conf')
    File.write(conf, "hostname frr\n")
    File.write(File.join(@etc, 'vtysh.conf'), '')
    sh "chown -R frr:frr #{@run} #{@etc}"
    %w[zebra ldpd].each do |d|
      log = File.join(@dir, "frr-#{d}.log")
      cmd = "ip netns exec #{@peer_ns} #{FRR}/#{d} -N ldp4r-#{@name} -d -f #{conf} -i #{@run}/#{d}.pid"
      system("#{cmd} > #{log} 2>&1") or raise "failed: #{cmd}\n#{File.read(log)}"
    end
  end

  # Through vtysh after the daemons start: routescope's docs/design/ldp.md
  # found address-family lines refused when given in frr.conf at start.
  #
  # LDP runs on the dummy link too when there is one: FRR 10.7.1 binds
  # implicit null for a route whose next hop is on a link without LDP,
  # as an egress would, and a label of its own once LDP runs there
  # (measured, step 4b).
  def configure_ldp(interfaces)
    lines = ['configure terminal', 'mpls ldp', "router-id #{@frr_lsr}", 'address-family ipv4',
             "discovery transport-address #{FRR_ADDR}", *interfaces.map { "interface #{_1}" }, 'end']
    # vtysh answers before ldpd has its configuration channel, and the
    # lines are then lost without a word (measured on FRR 10.7.1). So
    # configure until the running configuration has them.
    out = nil
    ok = wait_for(30) do
      out = frr_multi(lines)
      frr('show running-config').include?("discovery transport-address #{FRR_ADDR}")
    end
    raise "FRR did not take its LDP configuration: #{out}" unless ok
  end

  def frr_multi(lines)
    args = lines.flat_map { ['-c', _1] }
    out, = if Lab.image then Open3.capture2e('docker', 'exec', @container, 'vtysh', *args)
           else Open3.capture2e('vtysh', '-N', "ldp4r-#{@name}", *args)
           end
    out.lines.reject { _1.include?('vtysh.conf') || _1.include?('processing failure') }.join
  end

  def frr_sh(cmd)
    if Lab.image then sh "nsenter -t #{@pid} -n sh -c '#{cmd}'"
    else sh "ip netns exec #{@peer_ns} sh -c '#{cmd}'"
    end
  end

  def cleanup
    system("docker rm -f #{@container} > /dev/null 2>&1") if Lab.image
    %w[ldpd zebra].each do |d|
      pid_file = "#{@run}/#{d}.pid"
      next unless File.exist?(pid_file)

      begin
        Process.kill('TERM', File.read(pid_file).to_i)
      rescue Errno::ESRCH
        nil
      end
      File.delete(pid_file)
    end
    [@peer_ns, @ours_ns].each { |ns| system("ip netns del #{ns} 2>/dev/null") }
  end

  def sh(cmd)
    system(cmd) or raise "failed: #{cmd}"
  end
end
