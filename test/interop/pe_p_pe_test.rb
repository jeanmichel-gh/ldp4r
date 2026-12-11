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
require 'fileutils'
require 'tmpdir'
require 'open3'
require 'rbconfig'
require_relative 'gap_release'

# PE-P-PE, the L3VPN acceptance (routescope docs/design/ldp.md, Tests):
# "no change to bgp4rd" is a claim this test holds. Six network
# namespaces, every daemon run from its checkout:
#
#             p1 (ordered control)
#            /  \
#   ce1 -- pe1----pe2 -- ce2       VRF A, table 100, on each PE
#            \  /
#             p2
#
# isisd and ldp4rd on pe1, p1, p2 and pe2, the links through p1 and p2
# at metric 10, so pe1 reaches pe2's loopback by p1 and by p2 at 20.
# The direct link pe1-pe2 is at 30: unused while a P router's path is
# up, and the next door path, by PHP, when both are down. bgp4rd on
# each PE, iBGP VPNv4 between the loopbacks, its VPN labels 24000 to
# 24999; ldp4rd's block is 25000 to 32999 on all four, so a packet that
# reaches a P with the VPN label alone is dropped there, not misrouted.
# bgp4rd reads its transport label from the kernel (`ip route get` of
# the other PE), so its VPN route in pe1's VRF A carries ldp4rd's label
# and its own.
#
# Five cases, each under a ping flow from ce1 to ce2 every 10 ms, and
# after each the stack bgp4rd installed is read again:
#
# 1. Withdrawal and recovery: p1, on ordered control, loses its session
#    with pe2, so withdraws its mapping for pe2 from pe1 (RFC 5036
#    2.6.1.2); the session comes back, and the mapping with it.
# 2. The surviving member: the same withdrawal, held by dropping LDP on
#    p1's link to pe2. pe1's overlay keeps p2 and leaves p1 out
#    (`unlabelled`), bgp4rd's stack goes by p2, and a flow then loses
#    nothing. ECMP comes back with p1's label.
# 3. Both bindings lost: LDP dropped on both of pe1's links. pe1 has no
#    overlay (`next_hop_unlabelled`), and bgp4rd's VPN route to ce2 is
#    unresolved and out of VRF A (RFC 4364 section 5): the VPN label
#    alone would be dropped at p1 or p2. Both come back with the labels.
# 4. The same-metric change: p1's link to pe2 down. pe1's route to pe2
#    keeps metric 20 with p2 alone, so ldp4rd deletes its overlay and
#    adds the new one, the IGP's route carrying pe2 between them.
# 5. The gap forced: the same, with pe1's ldp4rd held between the delete
#    and the add (LDP4R_TEST_GAP_HOLD, docs/daemon.md). The hold is
#    released only once bgp4rd has taken its route to ce2 out of pe1's
#    VRF A as unresolved, within GAP_BOUND: in the gap the IGP's route to
#    pe2 goes through a P router with no label.
# 6. Next door, then rerouted: pe1's links to p1 and p2 down, so pe1
#    reaches pe2 on the direct link, and bgp4rd sends the VPN label
#    alone by the php adjacency its l3vpn: block names (RFC 4364
#    section 5). Then LDP dropped on pe1's links to p1 and p2, and the
#    links up, the direct one still up: the IGP reroutes pe2 through
#    them at 20 with no label, and
#    bgp4rd's VPN route is unresolved again, out of VRF A, since its
#    php adjacency is bound to the direct link's gateway and device.
#
# Needs root, iproute2, nft, the vrf, mpls_router and mpls_iptunnel modules,
# and the checkouts: LDP4R_ISIS_SRC (isis, with datalink-socket and bfd4r
# beside it) and LDP4R_BGP4R_SRC, by default ../isis and ../bgp4r.
# Omits itself without them unless LDP4R_REQUIRE_PE_P_PE=1.
#
#   sudo env "PATH=$PATH" ruby -I. test/interop/pe_p_pe_test.rb
class PePePe_Test < Test::Unit::TestCase
  ROOT = File.expand_path('../..', __dir__)
  ISIS = File.expand_path(ENV['LDP4R_ISIS_SRC'] || File.join(ROOT, '..', 'isis'))
  BGP4R = File.expand_path(ENV['LDP4R_BGP4R_SRC'] || File.join(ROOT, '..', 'bgp4r'))
  P = 'pepe'
  ROUTERS = %w[pe1 p1 p2 pe2].freeze
  LOOPBACK = { 'pe1' => '10.255.0.1', 'p1' => '10.255.0.2', 'p2' => '10.255.0.3', 'pe2' => '10.255.0.4' }.freeze
  # [a, a's interface, a's address, b, b's interface, b's address, metric]
  CORE = [
    ['pe1', 'p1', '10.0.11.1', 'p1', 'pe1', '10.0.11.2', 10],
    ['pe1', 'p2', '10.0.12.1', 'p2', 'pe1', '10.0.12.2', 10],
    ['p1', 'pe2', '10.0.21.1', 'pe2', 'p1', '10.0.21.2', 10],
    ['p2', 'pe2', '10.0.22.1', 'pe2', 'p2', '10.0.22.2', 10],
    ['pe1', 'pe2', '10.0.13.1', 'pe2', 'pe1', '10.0.13.2', 30]
  ].freeze
  # Each PE's php adjacency to the other, on the direct link, named in
  # its bgp4rd's l3vpn: block.
  NEXT_DOOR = { 'via' => '10.0.13.2', 'dev' => 'pe2' }.freeze
  NEXT_DOOR_BACK = { 'via' => '10.0.13.1', 'dev' => 'pe1' }.freeze
  PE2 = '10.255.0.4/32'
  CE2_NET = '192.168.2.0/24'
  VPN_LABELS = 24_000..24_999
  LDP_LABELS = 25_000..32_999
  # How long the forced gap may take to show bgp4rd's VPN route
  # unresolved: bgp4rd re-reads its transport on the route event of the
  # overlay's delete.
  GAP_BOUND = 15

  def self.missing
    return 'needs root, for network namespaces' unless Process.uid.zero?
    return 'needs iproute2' unless system('which ip > /dev/null')
    return 'needs nft' unless system('which nft > /dev/null')
    return "no isisd in #{ISIS} (LDP4R_ISIS_SRC)" unless File.file?(File.join(ISIS, 'exe', 'isisd'))
    return "no datalink-socket beside #{ISIS}" unless File.directory?(File.join(ISIS, '..', 'datalink-socket', 'lib'))
    return "no bgp4rd in #{BGP4R} (LDP4R_BGP4R_SRC)" unless File.file?(File.join(BGP4R, 'exe', 'bgp4rd'))
    return 'needs the vrf, mpls_router and mpls_iptunnel modules' unless system('modprobe -a vrf mpls_router mpls_iptunnel 2>/dev/null')

    nil
  end

  def setup
    if (why = self.class.missing)
      flunk(why) if ENV['LDP4R_REQUIRE_PE_P_PE'] == '1'
      omit(why)
    end
    @dir = Dir.mktmpdir('ldp4r-pepe')
    @pids = {}
    cleanup
    build
  end

  def teardown
    @flow && stop_flow
    # A case that failed while pe1's ldp4rd was held: let it go, or it
    # would not stop on TERM.
    GapRelease.call(File.join(hold_dir, 'release')) if @dir
    @pids&.each_value { |pid| Process.kill('TERM', pid) rescue nil }
    @pids&.each_value { |pid| Process.wait(pid) rescue nil }
    if failed? && @dir
      Dir[File.join(@dir, '*.log')].sort.each { |f| puts "--- #{File.basename(f)}", File.read(f).lines.last(30).join }
    end
    cleanup
    FileUtils.rm_rf(@dir) if @dir
  end

  def failed? = !passed?

  def ns(name) = "#{P}-#{name}"

  def sh(cmd)
    out, st = Open3.capture2e(cmd)
    raise "failed: #{cmd}\n#{out}" unless st.success?

    out
  end

  def nsh(name, cmd) = sh("ip netns exec #{ns(name)} #{cmd}")

  def cleanup
    (ROUTERS + %w[ce1 ce2]).each { |n| system("ip netns del #{ns(n)} 2>/dev/null") }
  end

  def build
    (ROUTERS + %w[ce1 ce2]).each do |n|
      sh "ip netns add #{ns(n)}"
      nsh n, 'ip link set lo up'
      nsh n, 'sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0'
    end
    ROUTERS.each do |r|
      nsh r, "ip addr add #{LOOPBACK[r]}/32 dev lo"
      nsh r, 'sysctl -qw net.mpls.platform_labels=100000'
    end
    CORE.each do |a, ai, aa, b, bi, ba, _|
      sh "ip link add #{ai} netns #{ns(a)} type veth peer name #{bi} netns #{ns(b)}"
      [[a, ai, aa], [b, bi, ba]].each do |n, i, addr|
        nsh n, "ip addr add #{addr}/30 dev #{i}"
        nsh n, "sysctl -qw net.mpls.conf.#{i}.input=1 net.ipv4.conf.#{i}.rp_filter=0"
        nsh n, "ip link set #{i} up"
      end
    end
    [%w[pe1 ce1 1], %w[pe2 ce2 2]].each do |pe, ce, k|
      sh "ip link add ce netns #{ns(pe)} type veth peer name pe netns #{ns(ce)}"
      nsh pe, 'ip link add A type vrf table 100'
      nsh pe, 'ip link set A up'
      nsh pe, 'ip link set ce master A'
      nsh pe, "ip addr add 192.168.#{k}.1/24 dev ce"
      nsh pe, 'ip link set ce up'
      nsh ce, "ip addr add 192.168.#{k}.2/24 dev pe"
      nsh ce, 'ip link set pe up'
      nsh ce, "ip route add default via 192.168.#{k}.1"
    end
    ROUTERS.each { start_isisd(_1) }
    ROUTERS.each { start_ldp4rd(_1) }
    %w[pe1 pe2].each { start_bgp4rd(_1) }
    @events = File.join(@dir, 'pe1-events.jsonl')
    # STDOUT synced: a file is block buffered, and the stream is read
    # while it runs.
    cli = File.join(ROOT, 'exe', 'ldp4r-cli')
    wait_for(60) { nsh('pe1', "#{RbConfig.ruby} -I #{ROOT} #{cli} -s @pepe-pe1 api.info") }
    spawn_in('pe1', 'pe1-events', RbConfig.ruby, '-I', ROOT, '-e', 'STDOUT.sync = true; load ARGV.shift', cli,
             '-s', '@pepe-pe1', 'events.subscribe', out: @events)
  end

  # r's core interfaces: [name, address, metric].
  def interfaces(r) = CORE.flat_map { |a, ai, aa, b, bi, ba, m| [([ai, aa, m] if a == r), ([bi, ba, m] if b == r)].compact }

  def spawn_in(name, label, *cmd, out: nil, env: {})
    log = File.join(@dir, "#{label}.log")
    @pids[label] = Process.spawn(env, 'ip', 'netns', 'exec', ns(name), *cmd, out: out || log, err: log)
  end

  def start_isisd(r)
    file = File.join(@dir, "#{r}-isisd.yml")
    File.write(file, JSON.generate(
                       'system_id' => "0000.0000.000#{ROUTERS.index(r) + 1}", 'hostname' => r, 'areas' => ['49.0001'],
                       'level' => 1, 'metric_style' => 'wide', 'minimum_lsp_interval' => 1, 'forwarding' => true,
                       'prefixes' => [{ 'prefix' => "#{LOOPBACK[r]}/32", 'metric' => 0 }],
                       'interfaces' => interfaces(r).map do |i, a, m|
                         { 'name' => i, 'ip_addresses' => [a], 'metric' => m, 'hello_interval' => 1, 'hello_multiplier' => 3 }
                       end
                     ))
    spawn_in(r, "#{r}-isisd", RbConfig.ruby, File.join(ISIS, 'exe', 'isisd'), '-c', file,
             '-s', File.join(@dir, "#{r}-isisd.sock"), '-l', '-')
  end

  def start_ldp4rd(r, env: {})
    file = File.join(@dir, "#{r}-ldp4rd.yml")
    cfg = { 'lsr_id' => LOOPBACK[r], 'interfaces' => interfaces(r).to_h { |i, a, _| [i, a] }, 'addresses' => [LOOPBACK[r]],
            'igp_protocols' => ['isis'], 'labels' => { 'first' => LDP_LABELS.first, 'last' => LDP_LABELS.last } }
    cfg['control'] = 'ordered' if r == 'p1'
    cfg['other_labels'] = [{ 'name' => 'bgp4rd', 'first' => VPN_LABELS.first, 'last' => VPN_LABELS.last }] if r.start_with?('pe')
    File.write(file, JSON.generate(cfg))
    env = env.merge('LDP4R_TEST_GAP_HOLD' => hold_dir) if r == 'pe1'
    spawn_in(r, "#{r}-ldp4rd", RbConfig.ruby, '-I', ROOT, File.join(ROOT, 'exe', 'ldp4rd'), '-f', file,
             '-s', "@pepe-#{r}", '--log', '-', env: env)
  end

  def start_bgp4rd(pe)
    other = pe == 'pe1' ? 'pe2' : 'pe1'
    file = File.join(@dir, "#{pe}-bgp4rd.yml")
    l3vpn = { 'labels' => { 'start' => VPN_LABELS.first, 'size' => VPN_LABELS.size } }
    l3vpn['tunnels'] = { LOOPBACK[other] => { 'php' => pe == 'pe1' ? NEXT_DOOR : NEXT_DOOR_BACK } }
    File.write(file, JSON.generate(
                       'router_id' => LOOPBACK[pe], 'as' => 65_000, 'local_address' => LOOPBACK[pe], 'log_level' => 'info',
                       'neighbors' => [{ 'address' => LOOPBACK[other], 'as' => 65_000, 'hold_time' => 30, 'connect' => pe == 'pe1',
                                         'capabilities' => %w[as4_byte route_refresh mbgp_ipv4_mpls_vpn_unicast] }],
                       'vrfs' => [{ 'name' => 'A', 'table' => 100, 'rd' => '65000:1', 'import' => ['65000:100'], 'export' => ['65000:100'] }],
                       'l3vpn' => l3vpn
                     ))
    spawn_in(pe, "#{pe}-bgp4rd", RbConfig.ruby, File.join(BGP4R, 'exe', 'bgp4rd'), '-f', file,
             '-s', File.join(@dir, "#{pe}-bgp4rd.sock"), '-l', '-')
  end

  def hold_dir = File.join(@dir, 'hold')

  def cli(r, *args)
    JSON.parse(nsh(r, "#{RbConfig.ruby} -I #{ROOT} #{File.join(ROOT, 'exe', 'ldp4r-cli')} -s @pepe-#{r} #{args.join(' ')}"))
  end

  def binding(r, fec) = cli(r, 'show.bindings', "fec=#{fec}")[fec] || {}

  def wait_for(secs, step = 0.1)
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    loop do
      ok = begin
        yield
      rescue RuntimeError, JSON::ParserError
        false
      end
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      return (now - t0).round(3) if ok
      return nil if now - t0 > secs

      sleep step
    end
  end

  # bgp4rd's route to ce2's subnet in pe1's VRF A: its labels, outermost
  # first, and its gateway.
  # The text form: in `ip -j`, an mpls encap's labels share the key dst
  # with the prefix.
  def vpn_route
    line = nsh('pe1', "ip route show vrf A #{CE2_NET}").lines.first
    return nil unless line

    { labels: line[/encap mpls\s+(\S+)/, 1].to_s.split('/').map(&:to_i), gateway: line[/via (?:inet )?([\d.]+)/, 1],
      dev: line[/dev (\S+)/, 1], text: line.strip }
  end

  # Transport and VPN label: one of ldp4rd's from p1 or p2, then bgp4rd's.
  def two_labels?(v) = v && v[:labels].size == 2 && LDP_LABELS.cover?(v[:labels][0]) && VPN_LABELS.cover?(v[:labels][1])

  # bgp4rd's row in pe1's show.vrf for ce2's subnet: its `error` says why
  # it is not in the VRF.
  def vrf_row
    out = JSON.parse(nsh('pe1', "#{RbConfig.ruby} -I #{BGP4R} #{File.join(BGP4R, 'exe', 'bgp4r-cli')} " \
                                "-s #{File.join(@dir, 'pe1-bgp4rd.sock')} show.vrf vrf=A"))
    rows = out.is_a?(Hash) ? (out['rows'] || out['routes'] || out.values.find { _1.is_a?(Array) }) : out
    Array(rows).find { _1['prefix'] == CE2_NET }
  end

  # Drops LDP, TCP and UDP port 646, both ways on r's interfaces: hellos
  # and the session. With peers, also to and from those addresses on
  # any interface: a session runs between loopbacks, so while the link
  # is down it may go round by another router. Undone by allow_ldp.
  def drop_ldp(r, ifaces, peers: [])
    nsh r, 'nft add table inet pepe'
    nsh r, "nft 'add chain inet pepe in { type filter hook input priority 0; }'"
    nsh r, "nft 'add chain inet pepe out { type filter hook output priority 0; }'"
    ifaces.each do |i|
      %w[dport sport].each do |d|
        nsh r, "nft add rule inet pepe in iifname #{i} meta l4proto '{ tcp, udp }' th #{d} 646 drop"
        nsh r, "nft add rule inet pepe out oifname #{i} meta l4proto '{ tcp, udp }' th #{d} 646 drop"
      end
    end
    peers.each do |a|
      %w[dport sport].each do |d|
        nsh r, "nft add rule inet pepe in ip saddr #{a} meta l4proto '{ tcp, udp }' th #{d} 646 drop"
        nsh r, "nft add rule inet pepe out ip daddr #{a} meta l4proto '{ tcp, udp }' th #{d} 646 drop"
      end
    end
  end

  # Ends the session between a and b at both ends, each its own. Cleared
  # at one end while LDP is dropped, the other end never hears it, and
  # keeps the session until its next KeepAlive draws a reset, up to a
  # third of the KeepAlive time (180 s) later. When that end is the
  # active one (RFC 5036 2.5.2, the higher address: p1 and p2 to pe1), it
  # does not reconnect until then, and the passive end waits.
  def clear_both(a, b)
    [[a, b], [b, a]].each do |r, peer|
      cli(r, 'clear.neighbor', "peer=#{LOOPBACK[peer]}:0")
    rescue RuntimeError => e
      raise unless e.message.include?('no session')
    end
  end

  def unresolved?(row) = row.to_h['installed'] == false && row['error'].to_s.start_with?('unresolved:')

  def allow_ldp(r) = nsh(r, 'nft delete table inet pepe')

  def unlabelled = binding('pe1', PE2).dig('overlay', 'unlabelled') || []

  def ecmp_back? = overlay_hops == %w[10.0.11.2 10.0.12.2] && unlabelled.empty? && two_labels?(vpn_route)

  def overlay_hops
    b = binding('pe1', PE2)
    b.dig('overlay', 'installed') ? b['overlay']['next_hops'].map { _1['via'] }.sort : []
  end

  def start_flow
    @flow_out = File.join(@dir, "flow-#{@flows = (@flows || 0) + 1}.txt")
    @flow = Process.spawn('ip', 'netns', 'exec', ns('ce1'), 'ping', '-q', '-i', '0.01', '-W', '1', '192.168.2.2',
                          out: @flow_out, err: :out)
  end

  # Stops the flow: [sent, lost].
  def stop_flow
    Process.kill('INT', @flow)
    Process.wait(@flow)
    @flow = nil
    text = File.read(@flow_out)
    sent, got = text.match(/(\d+) packets transmitted, (\d+) received/).captures.map(&:to_i)
    [sent, sent - got]
  end

  # pe1's events, each stream line's event.
  def events = File.exist?(@events) ? File.readlines(@events).filter_map { (JSON.parse(_1) rescue {})['event'] } : []

  def link_p1_pe2(state)
    nsh 'p1', "ip link set pe2 #{state}"
    nsh 'pe2', "ip link set p1 #{state}"
  end

  def link_pe1(peer, state)
    nsh 'pe1', "ip link set #{peer} #{state}"
    nsh peer, "ip link set pe1 #{state}"
  end

  # The VPN label alone, by the php adjacency.
  def next_door?(v)
    v && v[:labels].size == 1 && VPN_LABELS.cover?(v[:labels][0]) && v[:gateway] == NEXT_DOOR['via'] && v[:dev] == NEXT_DOOR['dev']
  end

  # When the first echo got back, then five more: [seconds, ping's
  # output]. pe1's route to ce2 being in place does not mean pe2's route
  # back, or a neighbour entry, is: the first echo was lost in 2 of 10
  # runs on ospflab, and the first after "up" took 9.7 s in one.
  def ce1_reaches_ce2
    first = wait_for(30, 0.2) { nsh('ce1', 'ping -c 1 -W 1 192.168.2.2') }
    [first, nsh('ce1', 'ping -c 5 -i 0.2 -W 1 192.168.2.2 || true')]
  end

  def report(name, **h)
    puts "\npe-p-pe #{name}: #{h.map { |k, v| "#{k} #{v.inspect}" }.join(', ')}"
  end

  def test_pe_p_pe
    FileUtils.mkdir_p(hold_dir)
    # Up: both paths labelled, bgp4rd's stack the transport and the VPN
    # label, and ce1 reaches ce2.
    up = wait_for(120, 0.5) { overlay_hops == %w[10.0.11.2 10.0.12.2] && two_labels?(vpn_route) }
    assert up, "pe1's overlay to pe2 by p1 and p2, and bgp4rd's VPN route with two labels: #{overlay_hops} #{vpn_route.inspect}"
    first, ping = ce1_reaches_ce2
    assert first, 'ce1 reaches ce2'
    assert_match(/5 received/, ping)
    report('up', after: up, first_echo_after: first, overlay: binding('pe1', PE2)['overlay'], vpn_route: vpn_route)

    withdrawal_and_recovery
    surviving_member
    both_bindings_lost
    same_metric_change
    gap_forced
    next_door_rerouted
  end

  # 1. p1 loses its session with pe2: on ordered control, it withdraws its
  # mapping for pe2 from pe1. The session comes back with the mapping.
  def withdrawal_and_recovery
    start_flow
    sleep 1
    mark = events.size
    cli('p1', 'clear.neighbor', 'peer=10.255.0.4:0')
    withdrawn = wait_for(30) { events.drop(mark).any? { _1['kind'] == 'label' && _1['message'].to_s.include?('withdraw') && _1['message'].to_s.include?(PE2) } }
    back = wait_for(60, 0.5) { overlay_hops == %w[10.0.11.2 10.0.12.2] && two_labels?(vpn_route) }
    sleep 1
    sent, lost = stop_flow
    msgs = events.drop(mark).select { %w[label forwarding].include?(_1['kind']) }.map { _1['message'] }
    report('withdrawal and recovery', withdrawn_after: withdrawn, recovered_after: back, sent: sent, lost: lost,
                                      vpn_route: vpn_route, events: msgs.first(12))
    assert withdrawn, "pe1 saw p1 withdraw its mapping for #{PE2}: #{msgs}"
    assert back, 'both paths labelled again, and bgp4rd\'s stack whole'
  end

  # 2. p1 kept from pe2's LDP: on ordered control it withdraws its
  # mapping for pe2 from pe1, and keeps it withdrawn. pe1 forwards by p2
  # alone, with the IGP's route still on both; then ECMP again.
  def surviving_member
    drop_ldp('p1', %w[pe2])
    cli('p1', 'clear.neighbor', 'peer=10.255.0.4:0')
    alone = wait_for(30, 0.1) do
      overlay_hops == %w[10.0.12.2] && unlabelled == %w[10.0.11.2] && two_labels?(vpn_route) && vpn_route[:gateway] == '10.0.12.2'
    end
    held = binding('pe1', PE2)['overlay']
    # ip names protocol 193 ldp where FRR's rt_protos is installed.
    igp = JSON.parse(nsh('pe1', "ip -j route show #{PE2}")).reject { %w[193 ldp].include?(_1['protocol'].to_s) }
              .flat_map { |r| r['nexthops'] ? r['nexthops'].map { _1['gateway'] } : [r['gateway']] }.sort
    start_flow
    sleep 3
    sent, lost = stop_flow
    via = vpn_route
    allow_ldp('p1')
    back = wait_for(60, 0.5) { ecmp_back? }
    report('surviving member', by_p2_after: alone, overlay: held, igp_next_hops: igp, sent: sent, lost: lost, vpn_route: via,
                               ecmp_after: back)
    assert alone, "pe1's overlay by p2 alone, p1 unlabelled, bgp4rd's stack by p2: #{held.inspect} #{via.inspect}"
    assert_equal %w[10.0.11.2 10.0.12.2], igp, 'the IGP route untouched, on both'
    assert_operator sent, :>=, 100
    assert_equal 0, lost, 'the flow by the surviving member loses nothing'
    assert back, "ECMP again once p1 has its label: #{overlay_hops} #{unlabelled}"
  end

  # 3. pe1 kept from LDP on both links: no label to pe2 at all, so no
  # overlay, and bgp4rd's VPN route unresolved, out of VRF A. Then back.
  def both_bindings_lost
    drop_ldp('pe1', %w[p1 p2], peers: LOOPBACK.values_at('p1', 'p2'))
    %w[p1 p2].each { clear_both('pe1', _1) }
    gone = wait_for(30, 0.1) { binding('pe1', PE2).dig('overlay', 'installed') != true && vpn_route.nil? }
    b = binding('pe1', PE2)
    row = vrf_row
    route_get = nsh('pe1', 'ip route get 10.255.0.4').strip
    allow_ldp('pe1')
    back = wait_for(60, 0.5) { ecmp_back? }
    report('both bindings lost', unresolved_after: gone, binding: b, vrf_row: row, route_get: route_get, ecmp_after: back)
    assert gone, "no overlay, and no VPN route in VRF A: #{b.inspect} #{vpn_route.inspect}"
    assert_equal 'next_hop_unlabelled', b.dig('overlay', 'reason') || b['reason'], "why no overlay: #{b.inspect}"
    assert row, "bgp4rd's row for #{CE2_NET} in show.vrf"
    assert unresolved?(row), "bgp4rd says why: #{row.inspect}"
    assert_match(/no transport label/, row['error'])
    assert back, 'both paths labelled again, and bgp4rd\'s stack whole'
  end

  # 4. p1's link to pe2 down: pe1's route to pe2 changes next hops at the
  # same metric, a delete then an add. Then up again.
  def same_metric_change
    start_flow
    sleep 1
    mark = events.size
    link_p1_pe2('down')
    moved = wait_for(30) { overlay_hops == %w[10.0.12.2] && two_labels?(vpn_route) }
    sleep 1
    sent, lost = stop_flow
    changed = events.drop(mark).find { _1['kind'] == 'forwarding' && _1['message'] == "overlay #{PE2} changed" }
    report('same-metric change', moved_after: moved, gap: changed&.dig('data', 'gap'), sent: sent, lost: lost, vpn_route: vpn_route)
    assert moved, "pe1's overlay by p2 alone, bgp4rd's stack whole: #{overlay_hops} #{vpn_route.inspect}"
    assert changed, 'a same-key change, a delete then an add'
    assert_equal 20, binding('pe1', PE2).dig('overlay', 'metric'), 'the same key: the IGP route at 21 in the kernel, less one'
    link_p1_pe2('up')
    assert wait_for(60, 0.5) { overlay_hops == %w[10.0.11.2 10.0.12.2] && two_labels?(vpn_route) }, 'both paths again'
  end

  # 5. The same change, held in its gap until bgp4rd's VPN route is
  # unresolved, then released.
  def gap_forced
    release = File.join(hold_dir, 'release')
    held = File.join(hold_dir, 'held')
    start_flow
    sleep 1
    File.mkfifo(release)
    link_p1_pe2('down')
    holding = wait_for(30) { File.exist?(held) }
    assert holding, 'pe1\'s ldp4rd held in the gap'
    assert_equal PE2, File.read(held).strip
    t_held = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    gone = wait_for(GAP_BOUND, 0.02) { vpn_route.nil? && unresolved?(vrf_row) }
    seen = vpn_route
    row = vrf_row
    route_get = nsh('pe1', 'ip route get 10.255.0.4').strip
    # Released whether or not bgp4rd took the route out, so a failure
    # here still lets ldp4rd add its overlay and stop.
    GapRelease.call(release)
    t_released = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    restored = wait_for(30) { two_labels?(vpn_route) && overlay_hops == %w[10.0.12.2] }
    sleep 1
    sent, lost = stop_flow
    report('gap forced', held_after: holding, unresolved_after: gone, vpn_route_in_gap: seen, vrf_row_in_gap: row, route_get_in_gap: route_get,
                         held_for: (t_released - t_held).round(3), restored_after: restored, sent: sent, lost: lost, vpn_route: vpn_route)
    assert gone, "within #{GAP_BOUND} s, bgp4rd's VPN route out of VRF A as unresolved: #{seen.inspect} #{row.inspect}"
    assert restored, 'released: the overlay by p2, and bgp4rd\'s stack whole again'
    link_p1_pe2('up')
    assert wait_for(60, 0.5) { overlay_hops == %w[10.0.11.2 10.0.12.2] && two_labels?(vpn_route) }, 'both paths again'
  end

  # 6. pe2 next door, by PHP, then rerouted through p1 and p2 with no
  # label: the php adjacency does not cover the reroute.
  def next_door_rerouted
    %w[p1 p2].each { link_pe1(_1, 'down') }
    php = wait_for(60, 0.2) { next_door?(vpn_route) }
    by_php = vpn_route
    first, ping = ce1_reaches_ce2
    # The sessions to p1 and p2 run between loopbacks, so a link down
    # does not end them: they go round by pe2. Dropped by address too,
    # and cleared at both ends.
    drop_ldp('pe1', %w[p1 p2], peers: LOOPBACK.values_at('p1', 'p2'))
    %w[p1 p2].each { clear_both('pe1', _1) }
    # The direct link stays up: the IGP prefers p1 and p2 at 20.
    %w[p1 p2].each { link_pe1(_1, 'up') }
    rerouted = wait_for(60, 0.1) { vpn_route.nil? && unresolved?(vrf_row) }
    row = vrf_row
    route_get = nsh('pe1', 'ip route get 10.255.0.4').strip
    allow_ldp('pe1')
    back = wait_for(60, 0.5) { ecmp_back? }
    report('next door, rerouted', php_after: php, vpn_route_by_php: by_php, first_echo_after: first, ping_by_php: ping[/\d+ received/],
                                  unresolved_after: rerouted, vrf_row: row, route_get: route_get, ecmp_after: back)
    assert php, "pe2 next door: bgp4rd's VPN route with its label alone, by #{NEXT_DOOR}: #{by_php.inspect}"
    assert_match(/5 received/, ping, 'ce1 reaches ce2 by PHP')
    assert rerouted, "rerouted through a P router with no label: out of VRF A as unresolved: #{vpn_route.inspect} #{row.inspect}"
    assert_match(/via 10\.0\.1[12]\.2 dev p[12] /, route_get, 'the IGP\'s route through a P router')
    assert_match(/no transport label/, row['error'])
    assert back, 'both paths labelled again, and bgp4rd\'s stack whole'
  end
end
