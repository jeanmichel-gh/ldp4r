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
require 'ldp4r'
require_relative 'lab'
require_relative 'fault_matrix'

# FRR's column of the fault matrix, and FRR against the behaviours:
# routescope docs/design/ldp.md's step 9, behavioural interop (stage 4
# of protocol-conventions.md's amendment 1). FRR's ldpd is the router
# under test; ldp4r-sim sends it each entry of LDP::Fault's catalog,
# then runs each of LDP::Behaviour's scripts against it.
#
# It records what FRR does. It does not hold FRR to the RFC: a cell that
# differs is in bold in docs/fault-matrix.md. It fails only when the
# lab cannot be set up, or when a reason FRR's column gives for not
# running an entry no longer holds.
#
# Root, and a released FRR: CI and ospflab both run
# quay.io/frrouting/frr:10.7.1 (LDP4R_FRR_IMAGE). Native FRR works too.
#
#   sudo env "PATH=$PATH" LDP4R_FRR_IMAGE=quay.io/frrouting/frr:10.7.1 ruby -I. test/interop/fault_matrix_frr_test.rb
#
# With LDP4R_MATRIX_DOC set, shutdown writes FRR's column and the
# behaviours into docs/fault-matrix.json and renders
# docs/fault-matrix.md again.
class FaultMatrixFrr_Test < Test::Unit::TestCase
  EXE = File.join(Lab::ROOT, 'exe')
  IF = Lab::IF
  # FRR's LSR ID: not Lab::FRR_LSR, 10.0.0.2, which the catalog sends as
  # a prefix and as two_transport_addresses' first transport address.
  FRR_LSR = '10.255.0.2'
  SIM_LSR = '10.255.0.9'
  # The sim's interface address, and its transport address: higher than
  # FRR's (Lab::FRR_ADDR), so the sim is active. A connection from
  # SIM_IF comes from an address no adjacency names (no_hello).
  SIM_IF = '10.88.0.9'
  SIM_TRANSPORT = '10.88.0.19'
  # Lower than FRR's, for nak_init: FRR is then the active side.
  SIM_LOW = '10.88.0.1'
  # FRR routes FEC to the sim, and WRONG_FEC away from it (Lab's dummy
  # link), for wrong_label.
  FEC = '10.0.0.77/32'
  WRONG_FEC = '10.0.0.88/32'
  LABEL = 40_077
  API = '127.0.0.1:8648'
  WAIT = 20
  # How long nak_init watches FRR's retries: long enough for a backoff
  # of 15 s doubled to 2 minutes (RFC 5036 2.5.3).
  NAK_WATCH = Integer(ENV.fetch('LDP4R_NAK_WATCH', 240))

  class << self
    attr_accessor :faults, :behaviours, :versions
  end

  def self.shutdown
    return unless ENV['LDP4R_MATRIX_DOC']

    run = { 'date' => Time.now.utc.strftime('%F'), 'kernel' => `uname -r`.strip, 'versions' => versions }
    FaultMatrix.save(:frr, run.merge('cells' => faults)) if faults
    FaultMatrix.save(:behaviours, run.merge('rows' => behaviours)) if behaviours
  end

  def setup
    why = Lab.missing
    return unless why

    flunk "LDP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['LDP4R_REQUIRE_FRR']
    omit(why)
  end

  def teardown
    stop_lab
  end

  def test_frr_column
    start_lab('fmf')
    cells = {}
    only = ENV['LDP4R_MATRIX_ONLY']&.split(',')
    LDP::Fault.catalog.each do |e|
      name = e[:name]
      next if only && !only.include?(name.to_s)

      cells[name.to_s] = if (why = not_run(name)) then "not run: #{why}"
                         else measure(e)
                         end
      puts "#{name}: #{cells[name.to_s]}"
    end
    self.class.faults = cells unless only
  end

  def test_frr_behaviours
    start_lab('fmb')
    rows = {}
    LDP::Behaviour::SCRIPTS.each_key do |name|
      rows[name.to_s] = send("behave_#{name}")
      puts "#{name}: #{rows[name.to_s]}"
    end
    self.class.behaviours = rows
  end

  private

  # ---- the reasons FRR's column gives, checked

  def not_run(name)
    why = FaultMatrix::NOT_RUN[:frr][name]
    return nil unless why

    case name
    when :advertisement_mode
      help = @lab.send(:frr_multi, ['configure terminal', 'mpls ldp', 'address-family ipv4', 'label ?'])
      flunk "FRR has a setting for the advertisement mode now:\n#{help}" if help.match?(/on.demand|downstream/i)
    when :end_of_lib_unasked
      fresh_peer
      caps = (@lab.frr_json('show mpls ldp neighbor capabilities json') || {}).dig(SIM_LSR, 'sentCapabilities') || []
      flunk "FRR no longer announces Unrecognized Notification: #{caps}" unless caps.any? { _1['tlvType'] == '0x0603' }
    end
    why
  end

  # ---- one entry

  def measure(e)
    return without_password if e[:action] == :ignore_message

    fresh_peer
    before = state
    seen = notes_now
    port = session_port
    drops = min_ttl_drops
    keepalives = received(:keepalive)
    a = begin
      sim('/api/fault', 'case' => e[:name].to_s)
    rescue RuntimeError => err
      return "not run: ldp4r-sim refused it (#{err.message[/: (.*)\z/, 1]})"
    end
    notes = -> { sim('/api/received')['notifications'].drop(seen) }
    reopened = -> { operational? && session_port != port }
    case e[:action]
    when :close
      wait_for(WAIT) { notes.call.any? { _1['status'] == e[:status].to_s } }
      if a['from']
        probe = wait_for(10) { sim('/api/received')['probes'].last }
        return FaultMatrix.outcome(notes: notes.call, operational: operational?, probe: probe || { 'closed' => false })
      end
      wait_for(5) { !operational? || reopened.call }
      FaultMatrix.outcome(notes: notes.call, operational: operational?, reopened: reopened.call)
    when :notify
      wait_for(WAIT) { notes.call.any? { _1['status'] == e[:status].to_s } }
      sleep 1
      after = state
      diff = before.keys.reject { before[_1] == after[_1] }
      puts "  #{e[:name]} changed #{diff.join(', ')}: #{before.slice(*diff)} -> #{after.slice(*diff)}" unless diff.empty?
      FaultMatrix.outcome(notes: notes.call, operational: operational?, unchanged: diff.empty?, reopened: reopened.call)
    when :drop
      sleep 2
      dropped = min_ttl_drops - drops
      read = received(:keepalive) - keepalives
      (dropped.positive? && read.zero? ? "dropped (TCPMinTTLDrop +#{dropped})" : "taken: #{read} KeepAlive read") +
        "; #{operational? ? 'session kept' : 'session closed'}"
    when :use_first
      # The adjacency's transport address, or the one FRR, now the
      # active side, opens a connection to.
      transport = wait_for(5) do
        t = adjacency&.dig('transportAddress')
        syn = @lab.frr_ns('ss -tan state syn-sent')[/\s(\d+\.\d+\.\d+\.\d+):646\b/, 1]
        (t if t && t != SIM_TRANSPORT) || syn
      end
      transport ||= "neither, its adjacency on #{SIM_TRANSPORT} and no connection opened"
      FaultMatrix.outcome(notes: notes.call, operational: operational?, transport: transport,
                          reopened: reopened.call)
    else
      wait_for(WAIT) { sim('/api/sent').dig('faults', e[:name].to_s).to_i.positive? } if a['armed']
      sleep 3
      # An armed entry is in the next session: a new one is expected.
      FaultMatrix.outcome(notes: notes.call, operational: operational?, reopened: !a['armed'] && reopened.call)
    end
  end

  # RFC 5036 2.9.2: FRR with a password for another LSR only. Last in
  # the catalog; the password is taken back after.
  def without_password
    sim('/api/stop', {}) if sim('/api/status')['peer']
    wait_for(WAIT) { !operational? }
    @lab.frr_ldp('neighbor 10.255.0.250 password other')
    wait_for(WAIT) { adjacency.nil? }
    start_peer
    sim('/api/fault', 'case' => 'hello_without_password')
    adj = wait_for(10) { adjacency }
    out = adj ? "adjacency made; #{wait_for(10) { operational? } ? 'session up' : 'no session'}" : 'ignored: no adjacency, no session'
    @lab.frr_ldp('no neighbor 10.255.0.250 password other', expect: 'mpls ldp')
    out
  end

  # ---- the behaviours, each on a fresh peer

  def behave(name, **opts)
    fresh_peer
    seen = notes_now
    sim('/api/behave', { 'name' => name.to_s, 'after' => 1 }.merge(opts.transform_keys(&:to_s)))
    t0 = now + 1
    [t0, -> { sim('/api/received')['notifications'].drop(seen) }]
  end

  def sent_by_frr(notes)
    notes.empty? ? 'no Notification' : notes.map { "#{_1['status']}#{' (fatal)' if _1['fatal']}" }.uniq.join(', ')
  end

  def behave_silent_hellos
    t0, notes = behave(:silent_hellos)
    adj_gone = wait_for(40) { adjacency.nil? && now }
    sess_gone = wait_for(40) { !operational? && now }
    "adjacency gone after #{secs(adj_gone, t0)}, session after #{secs(sess_gone, t0)}; FRR sent #{sent_by_frr(notes.call)}"
  end

  def behave_silent_session
    t0, notes = behave(:silent_session)
    gone = wait_for(60) { !operational? && now }
    adj = adjacency ? 'adjacency kept' : 'adjacency gone'
    "session closed after #{secs(gone, t0)}; #{adj}; FRR sent #{sent_by_frr(notes.call)}"
  end

  # FRR active: the sim's transport address below FRR's, and the script
  # from the start. Each Initialization FRR sends is timed.
  def behave_nak_init
    sim('/api/stop', {}) if sim('/api/status')['peer']
    wait_for(WAIT) { !operational? }
    start_peer('transport_address' => SIM_LOW, 'behaviour' => 'nak_init')
    t0 = now
    count = 0
    times = []
    while now - t0 < NAK_WATCH
      c = sim('/api/received').dig('messages', 'initialization').to_i
      times << (now - t0) if c > count
      count = c
      sleep 0.2
    end
    sim('/api/stop', {})
    gaps = times.each_cons(2).map { (_2 - _1).round(1) }
    "#{times.size} Initializations in #{NAK_WATCH} s; the gaps between them #{gaps.empty? ? 'none' : "#{gaps.join(', ')} s"}"
  end

  # The sim's own labels are for its addresses (implicit null); FRR's
  # binding rows from the sim are counted every 0.2 s.
  def behave_label_churn
    t0, notes = behave(:label_churn, period: 2)
    w0 = received(:labelWithdraw)
    m0 = received(:labelMapping)
    r0 = sent(:labelRelease)
    rows = []
    while now - t0 < 12
      rows << remote_bindings.size
      sleep 0.2
    end
    sim('/api/stop', { 'script' => true })
    changes = rows.each_cons(2).count { _1 != _2 }
    "#{received(:labelWithdraw) - w0} Withdraws and #{received(:labelMapping) - m0} Mappings read in 12 s, " \
      "#{sent(:labelRelease) - r0} Releases sent; its bindings from the sim changed #{changes} times " \
      "(#{rows.minmax.join(' to ')} rows); session #{operational? ? 'kept' : 'closed'}; FRR sent #{sent_by_frr(notes.call)}"
  end

  def behave_wrong_label
    t0, notes = behave(:wrong_label, fec: WRONG_FEC)
    row = wait_for(10) { binding_row(WRONG_FEC) }
    sleep 1
    hops = lfib_hops(WRONG_FEC)
    kept = row ? "kept, remote label #{row['remoteLabel']}, in use #{row['inUse']}" : 'not kept'
    used = hops.any? { _1['nexthop'] == SIM_IF } ? 'used: its label route goes to the sim' : 'not used: its label route goes elsewhere'
    "#{kept} after #{secs(row && now, t0)}; #{used}; FRR sent #{sent_by_frr(notes.call)}"
  end

  def behave_address_withdraw
    t0, notes = behave(:address_withdraw)
    gone = wait_for(20) { lfib_hops(FEC).none? { _1['outLabel'] == LABEL } && now }
    row = binding_row(FEC)
    "its label route for #{FEC} with our label gone after #{secs(gone, t0)}; " \
      "binding #{row ? "kept, in use #{row['inUse']}" : 'gone'}; session #{operational? ? 'kept' : 'closed'}; " \
      "FRR sent #{sent_by_frr(notes.call)}"
  end

  # The script from the start: FRR's label route waits on nothing.
  def behave_no_end_of_lib
    sim('/api/stop', {}) if sim('/api/status')['peer']
    wait_for(WAIT) { !operational? }
    seen = notes_now
    start_peer('behaviour' => 'no_end_of_lib')
    t0 = now
    up = wait_for(30) { operational? && now }
    sim('/api/labels', 'action' => 'map', 'fec' => FEC, 'label' => LABEL)
    used = wait_for(WAIT) { lfib_hops(FEC).any? { _1['outLabel'] == LABEL } && now }
    eol = sent_end_of_lib? ? 'FRR sent End-of-LIB' : 'FRR sent no End-of-LIB'
    "Operational after #{secs(up, t0)}; our label in its label route after #{secs(used, t0)}; #{eol}; " \
      "FRR sent #{sent_by_frr(sim('/api/received')['notifications'].drop(seen).reject { _1['status'] == 'end_of_lib' })}"
  end

  def sent_end_of_lib?
    sim('/api/received')['notifications'].any? { _1['status'] == 'end_of_lib' }
  end

  # ---- FRR, read

  def neighbor
    (@lab.frr_json('show mpls ldp neighbor json') || {}).fetch('neighbors', []).find { _1['neighborId'] == SIM_LSR }
  end

  def operational?
    neighbor&.dig('state') == 'OPERATIONAL'
  end

  def adjacency
    d = @lab.frr_json('show mpls ldp discovery detail json') || {}
    d.fetch('interfaces', {}).values.flat_map { _1['adjacencies'] || [] }.find { _1['lsrId'] == SIM_LSR }
  end

  def detail
    (@lab.frr_json('show mpls ldp neighbor detail json') || {})[SIM_LSR] || {}
  end

  # The sim's TCP port: a new one is a new session.
  def session_port = detail['tcpRemotePort']

  def received(type) = count(detail['receivedMessages'], type)
  def sent(type) = count(detail['sentMessages'], type)

  def count(list, type)
    (list || []).map(&:to_a).flatten(1).to_h.fetch(type.to_s, 0)
  end

  def bindings
    (@lab.frr_json('show mpls ldp binding json') || {}).fetch('bindings', [])
  end

  def binding_row(prefix)
    bindings.find { _1['prefix'] == prefix && _1['neighborId'] == SIM_LSR && _1['remoteLabel'] != '-' }
  end

  def remote_bindings
    bindings.select { _1['neighborId'] == SIM_LSR && _1['remoteLabel'] != '-' }
  end

  # The next hops of FRR's label route for +prefix+: its local label's
  # entry in show mpls table.
  def lfib_hops(prefix)
    local = bindings.find { _1['prefix'] == prefix && _1['localLabel'] =~ /\A\d+\z/ }&.dig('localLabel')
    return [] unless local

    (@lab.frr_json('show mpls table json') || {}).dig(local, 'nexthops') || []
  end

  def min_ttl_drops
    heads, values = @lab.frr_ns('cat /proc/net/netstat').lines.select { _1.start_with?('TcpExt:') }.map(&:split)
    values[heads.index('TCPMinTTLDrop')].to_i
  end

  # What an advisory fault must leave as it was.
  def state
    { bindings: bindings, lfib: @lab.frr_json('show mpls table json'),
      label_routes: frr_ip('-f mpls route show'), routes: frr_ip('route show') }
  end

  def frr_ip(args)
    out = @lab.frr_ns("ip -j #{args}").strip
    out.empty? ? [] : JSON.parse(out)
  end

  # ---- the sim

  def notes_now = sim('/api/received')['notifications'].size

  def start_peer(extra = {})
    sim('/api/peer', { 'interface' => IF, 'address' => SIM_IF, 'lsr_id' => SIM_LSR, 'transport_address' => SIM_TRANSPORT,
                       'addresses' => [SIM_LSR], 'hello_interval' => 5, 'hello_hold_time' => 15,
                       'keepalive_time' => 15 }.merge(extra))
  end

  # A peer of its own for each entry: the session Operational, our label
  # for FEC mapped, and FRR's label route for it on our label.
  def fresh_peer
    if sim('/api/status')['peer']
      sim('/api/stop', {})
      wait_for(WAIT) { !operational? }
    end
    start_peer
    up = wait_for(60) do
      operational? && sim('/api/status').dig('peer', 'sessions')&.any? { _1['state'] == 'operational' }
    end
    assert up, "no session with FRR:\n#{@lab.state}\n#{File.read(@sim_log)[-2000..]}"
    sim('/api/labels', 'action' => 'map', 'fec' => FEC, 'label' => LABEL)
    used = wait_for(WAIT) { lfib_hops(FEC).any? { _1['outLabel'] == LABEL } }
    assert used, "FRR has no label route on #{LABEL} for #{FEC}: #{bindings}"
    sleep 0.5
  end

  def sim(path, body = nil)
    script = <<~RUBY
      u = URI("http://#{API}\#{ARGV[0]}")
      r = ARGV[1].empty? ? Net::HTTP.get_response(u) : Net::HTTP.post(u, ARGV[1], 'X-LDP4R' => 'routescope')
      print r.body
    RUBY
    out, err, st = Open3.capture3(*@lab.ours_cmd(RbConfig.ruby, '-rnet/http', '-e', script, path,
                                                 body ? JSON.generate(body) : ''))
    raise "ldp4r-sim #{path}: #{err}" unless st.success?

    answer = JSON.parse(out)
    raise "ldp4r-sim #{path}: #{answer['error']}" if answer.is_a?(Hash) && answer['error']

    answer
  end

  # ---- the lab

  def start_lab(name)
    @lab = Lab.new(name).start(ours: SIM_IF, routes: [FEC, "#{SIM_LSR}/32"], beyond: [WRONG_FEC], frr_lsr: FRR_LSR)
    ns = @lab.ours_ns
    [[SIM_TRANSPORT, IF], [SIM_LOW, IF]].each { |a, i| sh "ip -n #{ns} addr add #{a}/#{Lab::PREFIX} dev #{i}" }
    sh "ip -n #{ns} addr add #{SIM_LSR}/32 dev lo"
    @sim_log = File.join(@lab.dir, 'ldp4r-sim.log')
    @sim_pid = spawn(*@lab.ours_cmd(RbConfig.ruby, File.join(EXE, 'ldp4r-sim'), '--api', API, '--log', @sim_log),
                     err: @sim_log, out: File::NULL)
    assert wait_for(30) { (sim('/api/status') rescue nil) }, "ldp4r-sim did not start:\n#{File.read(@sim_log)}"
    self.class.versions = "#{@lab.frr_version.chomp(".")}; ldp4r #{LDP::VERSION}, Ruby #{RUBY_VERSION}"
    puts "\n#{self.class.versions}"
  end

  def stop_lab
    if @sim_pid
      Process.kill('TERM', @sim_pid) rescue nil
      Process.wait(@sim_pid) rescue nil
    end
    @lab&.stop
  end

  def now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def secs(t, t0)
    t ? "#{(t - t0).round(1)} s" : 'never, in the time watched'
  end

  def wait_for(timeout, &block) = @lab ? @lab.wait_for(timeout, &block) : nil

  def sh(cmd)
    system(cmd) or raise "failed: #{cmd}"
  end
end
