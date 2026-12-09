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

# ldp4rd's writes against the kernel itself, in a network namespace of
# their own (routescope docs/design/ldp.md, "The kernel"). Each case
# checks that OSPF's route, the IGP's, ends as it began. It holds the
# measures the design rests on, so a kernel that changes is noticed:
# the label table ignores the protocol on a delete, and the lock is the
# namespace's.
#
#   sudo env "PATH=$PATH" ruby -I. test/interop/kernel_test.rb
#
# Each case runs a Ruby child inside the namespace, since a netlink
# socket belongs to the namespace it was opened in.
class Kernel_Interop_Test < Test::Unit::TestCase
  ROOT = File.expand_path('../..', __dir__)
  NS = "ldp4r-kernel-#{Process.pid}".freeze
  P = '10.0.0.4/32'

  def setup
    why = missing
    if why
      flunk "LDP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['LDP4R_REQUIRE_FRR']
      omit(why)
    end
    sh "ip netns add #{NS}"
    ns_sh 'sysctl -qw net.mpls.platform_labels=32000; ip link set lo up; ' \
          'ip link add d0 type dummy; ip link set d0 up; ip addr add 10.9.0.1/24 dev d0; ' \
          'ip link add d1 type dummy; ip link set d1 up; ip addr add 10.8.0.1/24 dev d1; ' \
          "ip route add #{P} via 10.9.0.2 proto ospf metric 20"
    @ospf = route(20)
  end

  def teardown
    return unless @ospf

    assert_equal @ospf, route(20), "OSPF's route was touched"
  ensure
    system("ip netns del #{NS} 2>/dev/null")
  end

  def missing
    return 'needs root' unless Process.uid.zero?
    return 'needs iproute2' unless system('which ip > /dev/null')
    return "needs the kernel's MPLS (modprobe mpls_router mpls_iptunnel)" unless File.exist?('/proc/sys/net/mpls/platform_labels')

    nil
  end

  A = { via: '10.9.0.2', dev: 'd0', weight: 1, label: 24_001 }.freeze
  B = { via: '10.8.0.2', dev: 'd1', weight: 1, label: 24_007 }.freeze

  # The same metric, the next hops changed: OSPF's route stays, and ours
  # has the new next hop.
  def test_a_same_key_change
    out = kernel(<<~RUBY)
      k.apply({}, row(19, A))
      note = k.apply({}, row(19, B)).first
      { gap: note.data[:gap], installed: k.installed_overlays }
    RUBY
    assert_kind_of Float, out['gap']
    assert_equal 'ldp', route(19)['protocol']
    assert_equal '10.8.0.2', route(19)['gateway']
    assert_equal({ 'encap_type' => 'mpls', 'dst' => '24007' }, route(19)['encap'])
  end

  def test_a_new_key
    kernel("k.apply({}, row(19, A)); k.apply({}, row(14, A))")
    assert_nil route(19)
    assert_equal 'ldp', route(14)['protocol']
  end

  # Another protocol holds the key before we write.
  def test_a_key_taken_before_we_write
    ns_sh "ip route add #{P} via 10.9.0.2 proto isis metric 19"
    isis = route(19)
    out = kernel('k.apply({}, row(19, A)); k.overlays(row(19, A))')
    assert_equal({ 'installed' => false, 'reason' => 'key_taken', 'protocol' => 187 }, out[P])
    assert_equal isis, route(19)
  end

  # The forced race: isis takes the key between our delete and our add.
  def test_the_key_taken_between_delete_and_add
    out = kernel(<<~RUBY)
      k.apply({}, row(19, A))
      nl.before(:add_route) { system("ip route add #{P} via 10.9.0.2 proto isis metric 19") }
      k.apply({}, row(19, B))
      k.overlays(row(19, B))
    RUBY
    assert_equal 'key_taken', out.dig(P, 'reason')
    assert_equal 'isis', route(19)['protocol']
  end

  # And between our read and our delete: the delete, qualified by
  # protocol 193, answers "No such process" and leaves isis's route.
  def test_the_key_taken_before_our_delete
    out = kernel(<<~RUBY)
      k.apply({}, row(19, A))
      nl.before(:delete_route) do
        system("ip route del #{P} proto ldp metric 19")
        system("ip route add #{P} via 10.9.0.2 proto isis metric 19")
      end
      k.apply({}, row(19, B))
      { log: nl.log, row: k.overlays(row(19, B)) }
    RUBY
    assert_equal [['delete_route', 'ESRCH'], ['add_route', 'EEXIST']], out['log'].last(2)
    assert_equal 'isis', route(19)['protocol']
  end

  # The overlay deleted by hand before a same-key update: "No such
  # process", and the add puts the new overlay back.
  def test_the_overlay_gone_before_an_update
    out = kernel(<<~RUBY)
      k.apply({}, row(19, A))
      system("ip route del #{P} proto ldp metric 19")
      k.apply({}, row(19, B))
      nl.log
    RUBY
    assert_equal [['delete_route', 'ESRCH'], ['add_route', nil]], out.last(2)
    assert_equal '10.8.0.2', route(19)['gateway']
  end

  # The measure the label block rests on: the kernel deletes a label
  # route whatever its protocol. If this fails, the kernel changed.
  def test_the_label_table_ignores_the_protocol
    ns_sh 'ip -f mpls route add 24000 via inet 10.9.0.2 dev d0 proto isis'
    kernel('nl.delete_label(24_000)')
    assert_empty ns_json('ip -j -f mpls route show')
    # And a delete of a label not there answers 0, as measured.
    assert_nil kernel('nl.delete_label(24_000)')
  end

  def test_label_routes_swap_and_pop
    kernel(<<~RUBY)
      k.apply({ 24_000 => { next_hops: [{ via: '10.9.0.2', dev: 'd0', label: 16 }] },
                24_005 => { next_hops: [{ via: '10.9.0.2', dev: 'd0', label: :pop }] } }, {})
    RUBY
    rows = ns_json('ip -j -f mpls route show').to_h { [_1['dst'], _1] }
    assert_equal %w[24000 24005], rows.keys.sort
    assert_equal 'ldp', rows['24000']['protocol']
    assert_equal({ 'family' => 'inet', 'host' => '10.9.0.2' }, rows['24005']['via'])
    assert_equal '16', rows['24000']['to']
    refute rows['24005'].key?('to'), 'a pop has no outgoing label'
  end

  # Measured: a replace the kernel refuses leaves the old route in the
  # label's slot (af_mpls.c builds the new route before it swaps it in).
  # Out label 3 is refused: "Implicit NULL Label (3) can not be used in
  # encapsulation". The writer keeps the old as installed, and deletes
  # it when the FEC goes.
  def test_a_refused_label_change_keeps_the_old_route
    v = kernel(<<~RUBY)
      swap = { via: '10.9.0.2', dev: 'd0', label: 16 }
      k.apply({ 24_000 => { next_hops: [swap] } }, {})
      notes = k.apply({ 24_000 => { next_hops: [swap.merge(label: 3)] } }, {})
      kept = k.installed_labels.keys
      k.apply({}, {})
      { notes: notes.map(&:message), kept: kept }
    RUBY
    assert_match(/label route 24000 refused/, v['notes'].first)
    assert_equal [24_000], v['kept']
    assert_empty ns_json('ip -j -f mpls route show'), 'the old route went with the FEC'
  end

  def test_a_refused_replace_leaves_the_old_route_in_the_kernel
    ns_sh 'ip -f mpls route add 24000 as 16 via inet 10.9.0.2 dev d0 proto 193'
    answer = kernel("nl.set_label(24_000, [{ via: '10.9.0.2', dev: 'd0', label: 3 }]).to_s")
    refute_empty answer
    rows = ns_json('ip -j -f mpls route show')
    assert_equal [['24000', '16']], rows.map { [_1['dst'], _1['to']] }
  end

  # After a crash: protocol 193's overlay and label route go at start;
  # isis's label outside the block stays.
  def test_leftovers
    ns_sh "ip route add #{P} via 10.9.0.2 proto ldp metric 19; " \
          'ip -f mpls route add 24009 via inet 10.9.0.2 dev d0 proto ldp; ' \
          'ip -f mpls route add 16001 via inet 10.9.0.2 dev d0 proto isis'
    kernel('k.start.map(&:message)')
    assert_nil route(19)
    assert_equal %w[16001], ns_json('ip -j -f mpls route show').map { _1['dst'] }
  end

  # The namespace's lock: a second holder in the namespace is refused;
  # another namespace binds its own; a SIGKILLed holder leaves no stale
  # lock.
  def test_the_lock_is_the_namespaces
    holder = spawn('ip', 'netns', 'exec', NS, RbConfig.ruby, '-rsocket', '-e',
                   's = UNIXServer.new("\0ldp4r-proto-193"); $stdout.puts(:held); $stdout.flush; sleep',
                   out: (r, w = IO.pipe)[1])
    w.close
    assert_equal "held\n", r.gets
    assert_equal 'EADDRINUSE', bind_lock(NS)
    other = "#{NS}-b"
    sh "ip netns add #{other}"
    assert_equal 'ok', bind_lock(other)
    Process.kill('KILL', holder)
    Process.wait(holder)
    assert_equal 'ok', bind_lock(NS)
  ensure
    system("ip netns del #{other} 2>/dev/null") if other
  end

  private

  def bind_lock(ns)
    out, = Open3.capture2('ip', 'netns', 'exec', ns, RbConfig.ruby, '-rsocket', '-e',
                          'begin; UNIXServer.new("\0ldp4r-proto-193"); puts :ok; rescue Errno::EADDRINUSE; puts :EADDRINUSE; end')
    out.strip
  end

  # Runs body in the namespace with nl, a Netlink that logs and can run
  # a block before a write, and k, a Kernel on it. Answers its value.
  def kernel(body)
    script = <<~RUBY
      $LOAD_PATH.unshift(#{ROOT.inspect})
      require 'json'
      require 'ldp/daemon/netlink'
      require 'ldp/daemon/kernel'
      class Hooked < LDP::Daemon::Netlink
        attr_reader :log
        def initialize(*) = (super; @log = []; @before = {})
        def before(op, &b) = @before[op] = b
        %i[add_route delete_route].each do |op|
          define_method(op) do |**k|
            @before.delete(op)&.call
            super(**k).tap { @log << [op, _1] }
          end
        end
      end
      A = #{A.inspect}
      B = #{B.inspect}
      def row(metric, *hops) = { #{P.inspect} => { installed: true, metric: metric, next_hops: hops } }
      nl = Hooked.new
      k = LDP::Daemon::Kernel.new(netlink: nl, block: 24_000..31_999)
      v = begin
        #{body}
      end
      puts JSON.generate(v)
    RUBY
    out, err, st = Open3.capture3('ip', 'netns', 'exec', NS, RbConfig.ruby, '-e', script)
    assert st.success?, err
    JSON.parse(out)
  end

  def route(metric)
    ns_json("ip -j -d route show #{P}").find { _1['metric'].to_i == metric || (metric.zero? && !_1.key?('metric')) }
      &.slice('dst', 'gateway', 'dev', 'protocol', 'metric', 'encap', 'nexthops')
  end

  def ns_json(cmd)
    out, = Open3.capture2("ip netns exec #{NS} #{cmd}")
    out.strip.empty? ? [] : JSON.parse(out)
  end

  def ns_sh(cmd) = sh("ip netns exec #{NS} sh -c '#{cmd}'")

  def sh(cmd)
    system(cmd) or raise "failed: #{cmd}"
  end
end
