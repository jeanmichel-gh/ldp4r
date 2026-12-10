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
require 'tmpdir'
require 'ldp4r'
require_relative 'fault_matrix'

# Our receiver's column of the fault matrix: ldp4r-sim sends each entry
# of LDP::Fault's catalog to ldp4rd, and ldp4rd is held to what the RFC
# expects. Root: two network namespaces and the kernel's MPLS. FRR is
# not needed; its column is test/interop/fault_matrix_frr_test.rb.
#
# With LDP4R_MATRIX_DOC set, shutdown writes this column into
# docs/fault-matrix.json and renders docs/fault-matrix.md again.
class FaultMatrix_Test < Test::Unit::TestCase
  ROOT = File.expand_path('../..', __dir__)
  EXE = File.join(ROOT, 'exe')
  IF = 'ldp0'
  OUR_LSR = '10.255.0.1'
  OURS = '10.77.0.1'
  SIM_LSR = '10.255.0.9'
  # The sim's interface address, and its transport address: higher than
  # ours, so the sim is active. A connection from SIM_IF comes from an
  # address no adjacency names (no_hello).
  SIM_IF = '10.77.0.9'
  SIM_TRANSPORT = '10.77.0.19'
  FEC = '10.0.0.77/32'
  LABEL = 40_077
  SOCKET = '@ldp4rd-matrix'
  API = '127.0.0.1:8646'
  WAIT = 20

  @rows = nil
  class << self
    attr_accessor :rows, :versions
  end

  def self.shutdown
    return unless ENV['LDP4R_MATRIX_DOC'] && rows && rows.all? { _1.key?(:ldp4rd) }

    FaultMatrix.save(:ldp4rd, { 'date' => Time.now.utc.strftime('%F'), 'kernel' => `uname -r`.strip,
                                'versions' => versions, 'cells' => rows.to_h { [_1[:name].to_s, _1[:ldp4rd]] } })
  end

  def setup
    why = if Process.uid != 0 then 'needs root: network namespaces'
          elsif !File.exist?('/proc/sys/net/mpls/platform_labels')
            "needs the kernel's MPLS (modprobe mpls_router mpls_iptunnel)"
          end
    return unless why

    flunk "LDP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['LDP4R_REQUIRE_FRR']
    omit(why)
  end

  def test_ldp4rd
    start_lab
    self.class.versions = "ldp4r #{LDP::VERSION}, Ruby #{RUBY_VERSION}"
    puts "\n#{self.class.versions}"
    rows = LDP::Fault.catalog.map { |e| e.except(:build) }
    not_run = FaultMatrix::NOT_RUN[:ldp4rd]
    rows.each do |r|
      r[:ldp4rd] = if not_run.key?(r[:name]) then "not run: #{not_run[r[:name]]}"
                   else measure(r)
                   end
      puts "#{r[:name]}: #{r[:ldp4rd]}"
    end
    self.class.rows = rows
    # ldp4rd is held to the RFC.
    differ = rows.select { FaultMatrix.agrees?(_1, _1[:ldp4rd]) == false }.map { "#{_1[:name]}: #{_1[:ldp4rd]}" }
    assert_empty differ, "ldp4rd differs from the RFC:\n#{differ.join("\n")}"
  ensure
    stop_lab
  end

  private

  # ---- one entry

  def measure(e)
    return without_password(e) if e[:action] == :ignore_message

    fresh_peer
    before = state
    seen = sim('/api/received')['notifications'].size
    # Counted before the fault goes: a KeepAlive read at once must count.
    drops = min_ttl_drops
    keepalives = received_keepalives
    a = sim('/api/fault', 'case' => e[:name].to_s)
    notes = -> { sim('/api/received')['notifications'].drop(seen) }
    case e[:action]
    when :close
      wait_for(WAIT) { notes.call.any? { _1['status'] == e[:status].to_s } }
      if a['from']
        probe = wait_for(10) { sim('/api/received')['probes'].last }
        return FaultMatrix.outcome(notes: notes.call, operational: operational?, probe: probe)
      end
      wait_for(5) { !operational? }
      FaultMatrix.outcome(notes: notes.call, operational: operational?)
    when :notify
      wait_for(WAIT) { notes.call.any? { _1['status'] == e[:status].to_s } }
      # What it would change, it changes at once; a second for it.
      sleep 1
      after = state
      diff = before.keys.reject { before[_1] == after[_1] }
      puts "  #{e[:name]} changed #{diff.join(', ')}: #{before.slice(*diff)} -> #{after.slice(*diff)}" unless diff.empty?
      FaultMatrix.outcome(notes: notes.call, operational: operational?, unchanged: diff.empty?)
    when :drop
      # Within the 3 s the TTL holds; after, the retransmission at 255
      # gets through.
      sleep 2
      dropped = min_ttl_drops - drops
      read = received_keepalives - keepalives
      (dropped.positive? && read.zero? ? "dropped (TCPMinTTLDrop +#{dropped})" : "taken: #{read} KeepAlive read") +
        "; #{operational? ? 'session kept' : 'session closed'}"
    when :use_first
      transport = wait_for(5) do
        d = cli('show.discovery').find { _1['peer'] == "#{SIM_LSR}:0" }
        d['transport_address'] if d && d['transport_address'] != SIM_TRANSPORT
      end
      FaultMatrix.outcome(notes: notes.call, operational: operational?, transport: transport || SIM_TRANSPORT)
    else
      # record: what came, once an armed entry's session had its chance.
      wait_for(WAIT) { sim('/api/sent').dig('faults', e[:name].to_s).to_i.positive? } if a['armed']
      sleep 3
      FaultMatrix.outcome(notes: notes.call, operational: operational?)
    end
  end

  # A peer of its own for each entry, so no backoff carries over: the
  # session Operational, our label for FEC mapped, and ldp4rd's label
  # route and overlay for it in the kernel.
  def fresh_peer
    sim('/api/stop', {}) if sim('/api/status')['peer']
    start_sim_peer
    up = wait_for(30) do
      operational? && sim('/api/status').dig('peer', 'sessions')&.any? { _1['state'] == 'operational' }
    end
    assert up, "no session: #{cli('show.neighbors')}\n#{File.read(@ours_log)[-2000..]}"
    sim('/api/labels', 'action' => 'map', 'fec' => FEC, 'label' => LABEL)
    overlay = wait_for(WAIT) { ip_json(@ours, "route show #{FEC} proto ldp").first }
    assert overlay, "no overlay for #{FEC}: #{cli('show.bindings')}"
    # The Notifications of the session's setup are past.
    sleep 0.5
  end

  # RFC 5036 2.9.2: an ldp4rd with a password for another LSR only.
  # Last in the catalog, so the restart costs no other entry.
  def without_password(e)
    sim('/api/stop', {}) if sim('/api/status')['peer']
    restart_ours('passwords' => { '10.255.0.250' => 'other' })
    start_sim_peer
    sim('/api/fault', 'case' => e[:name].to_s)
    sleep 3
    adj = cli('show.discovery').any? { _1['peer'] == "#{SIM_LSR}:0" }
    adj ? "adjacency made; #{operational? ? 'session up' : 'no session'}" : 'ignored: no adjacency, no session'
  end

  def min_ttl_drops
    out, = Open3.capture2('ip', 'netns', 'exec', @ours, 'cat', '/proc/net/netstat')
    heads, values = out.lines.select { _1.start_with?('TcpExt:') }.map(&:split)
    values[heads.index('TCPMinTTLDrop')].to_i
  end

  def received_keepalives
    n = cli('show.neighbors').find { _1['peer_id'] == "#{SIM_LSR}:0" }
    n.dig('received', 'keepalive').to_i
  end

  def start_sim_peer
    sim('/api/peer', 'interface' => IF, 'address' => SIM_IF, 'lsr_id' => SIM_LSR, 'transport_address' => SIM_TRANSPORT,
                     'hello_interval' => 5, 'hello_hold_time' => 15)
  end

  def operational?
    cli('show.neighbors').any? { _1['peer_id'] == "#{SIM_LSR}:0" && _1['state'] == 'operational' }
  end

  # What an advisory fault must leave as it was.
  def state
    { bindings: cli('show.bindings'), labels: cli('show.labels'),
      label_routes: ip_json(@ours, '-f mpls route show'), overlays: ip_json(@ours, 'route show proto ldp'),
      peer_addresses: cli('show.neighbors').map { _1['peer_addresses'] || _1['addresses'] } }
  end

  # ---- the lab

  def start_lab
    tag = rand(10_000)
    @ours = "fmo#{tag}"
    @sim_ns = "fms#{tag}"
    @dir = Dir.mktmpdir('ldp4r-matrix')
    sh "ip netns add #{@ours}"
    sh "ip netns add #{@sim_ns}"
    sh "ip link add #{IF} netns #{@ours} type veth peer name #{IF} netns #{@sim_ns}"
    ns_sh @ours, "ip link set lo up; ip link set #{IF} up; ip addr add #{OURS}/24 dev #{IF}; " \
                 "ip addr add #{OUR_LSR}/32 dev lo; sysctl -qw net.mpls.platform_labels=48000; " \
                 "sysctl -qw net.mpls.conf.#{IF}.input=1; ip route add #{FEC} via #{SIM_IF} proto ospf metric 20"
    ns_sh @sim_ns, "ip link set lo up; ip link set #{IF} up; ip addr add #{SIM_IF}/24 dev #{IF}; " \
                   "ip addr add #{SIM_TRANSPORT}/24 dev #{IF}"
    @ours_log = File.join(@dir, 'ldp4rd.log')
    @sim_log = File.join(@dir, 'ldp4r-sim.log')
    @sim_pid = spawn('ip', 'netns', 'exec', @sim_ns, RbConfig.ruby, File.join(EXE, 'ldp4r-sim'), '--api', API,
                     '--log', @sim_log, err: @sim_log)
    start_ours
    assert wait_for(30) { (sim('/api/status') rescue nil) && (cli('show.neighbors') rescue nil) },
           "did not start:\n#{File.read(@ours_log)}\n#{File.read(@sim_log)}"
  end

  def start_ours(extra = {})
    file = File.join(@dir, 'ldp4rd.yml')
    File.write(file, JSON.generate({ 'lsr_id' => OUR_LSR, 'transport_address' => OURS, 'interfaces' => { IF => OURS },
                                     'addresses' => [OUR_LSR], 'socket' => SOCKET }.merge(extra)))
    @ours_pid = spawn('ip', 'netns', 'exec', @ours, RbConfig.ruby, File.join(EXE, 'ldp4rd'), '-f', file, '--log', @ours_log,
                      err: @ours_log)
  end

  def restart_ours(extra)
    Process.kill('TERM', @ours_pid)
    Process.wait(@ours_pid)
    start_ours(extra)
    assert wait_for(30) { (cli('show.neighbors') rescue nil) }, "ldp4rd did not start again:\n#{File.read(@ours_log)}"
  end

  def stop_lab
    [@ours_pid, @sim_pid].compact.each do |pid|
      Process.kill('TERM', pid) rescue nil
      Process.wait(pid) rescue nil
    end
    [@ours, @sim_ns].compact.each { system("ip netns del #{_1} 2>/dev/null") }
  end

  def sim(path, body = nil)
    script = <<~RUBY
      u = URI("http://#{API}\#{ARGV[0]}")
      r = ARGV[1].empty? ? Net::HTTP.get_response(u) : Net::HTTP.post(u, ARGV[1], 'X-LDP4R' => 'routescope')
      print r.body
    RUBY
    out, err, st = Open3.capture3('ip', 'netns', 'exec', @sim_ns, RbConfig.ruby, '-rnet/http', '-e', script, path,
                                  body ? JSON.generate(body) : '')
    raise "ldp4r-sim #{path}: #{err}" unless st.success?

    answer = JSON.parse(out)
    raise "ldp4r-sim #{path}: #{answer['error']}" if answer.is_a?(Hash) && answer['error']

    answer
  end

  def cli(method)
    out, err, st = Open3.capture3('ip', 'netns', 'exec', @ours, RbConfig.ruby, File.join(EXE, 'ldp4r-cli'), '-s', SOCKET,
                                  method)
    raise "ldp4r-cli #{method}: #{err}" unless st.success?

    JSON.parse(out)
  end

  def ip_json(ns, args)
    out, = Open3.capture2("ip netns exec #{ns} ip -j #{args}")
    out.strip.empty? ? [] : JSON.parse(out)
  end

  def wait_for(timeout)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until (got = yield)
      return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      sleep 0.2
    end
    got
  end

  def ns_sh(ns, cmd) = sh("ip netns exec #{ns} sh -c '#{cmd}'")

  def sh(cmd)
    system(cmd) or raise "failed: #{cmd}"
  end
end
