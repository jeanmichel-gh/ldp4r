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
require 'tmpdir'
require 'timeout'
require 'ldp4r'
require 'ldp/daemon/kernel'
require_relative '../../support/fake_netlink'

# Each row of routescope docs/design/ldp.md's overlay table, against a
# kernel that answers as the measured one did. In every test the IGP's
# own route, OSPF's at metric 20, must end as it began.
class Kernel_Test < Test::Unit::TestCase
  include LDP::Daemon

  P = '10.0.0.4/32'
  A = { via: '10.1.0.2', dev: 'e0', weight: 1, label: 24_001 }
  B = { via: '10.2.0.3', dev: 'e1', weight: 1, label: 24_007 }
  OSPF = 188

  def setup
    @nl = FakeNetlink.new
    @nl.put(P, 20, OSPF)
    @igp = @nl.ip.dup
    @t = 0.0
    @k = Kernel.new(netlink: @nl, block: 24_000..31_999, clock: -> { @t })
  end

  def teardown
    assert_equal @igp[[P, 20]], @nl.ip[[P, 20]], "the IGP's route was touched"
  end

  def row(metric, *hops) = { P => { installed: true, metric: metric, next_hops: hops } }
  def ours = @nl.ip.select { _2[:protocol] == Kernel::PROTO }.transform_values { _1[:next_hops] }
  def ops = @nl.log.map(&:first)

  def test_installed
    notes = @k.apply({}, row(19, A))
    assert_equal({ [P, 19] => [A] }, ours)
    assert_equal ["overlay #{P} added"], notes.map(&:message)
    assert_equal 19, @nl.best(P)[:metric]
  end

  def test_not_installed_rows_write_nothing
    %i[not_eligible metric_zero next_hop_unlabelled implicit_null].each do |reason|
      assert_empty @k.apply({}, { P => { installed: false, reason: reason } })
    end
    assert_empty @nl.log
  end

  # The IGP route's next hops change, its metric the same: a delete
  # qualified by protocol 193, then an exclusive add.
  def test_same_key_is_a_delete_then_an_add
    @k.apply({}, row(19, A))
    @nl.log.clear
    seen = nil
    @nl.before(:add_route) do
      seen = @nl.best(P)
      @t += 0.002
    end
    notes = @k.apply({}, row(19, A, B))
    assert_equal %i[delete_route add_route], ops
    assert_equal OSPF, seen[:protocol], "the IGP's route carries the prefix in the gap"
    assert_equal({ [P, 19] => [A, B] }, ours)
    assert_in_delta 0.002, notes.first.data[:gap]
    assert_equal({ metric: 19, next_hops: [A] }, notes.first.data[:old])
  end

  # The test hook runs in the gap: after the delete, before the add,
  # with the IGP's route carrying the prefix. Without it, nothing
  # changes (test_same_key_is_a_delete_then_an_add).
  def test_the_gap_hook_runs_between_the_delete_and_the_add
    calls = []
    @k = Kernel.new(netlink: @nl, block: 24_000..31_999, clock: -> { @t },
                    gap_hook: lambda { |prefix|
                      calls << [prefix, ops.dup, @nl.best(P)[:protocol]]
                      @t += 0.5
                    })
    @k.apply({}, row(19, A))
    assert_empty calls, 'no hook on a first add'
    @nl.log.clear
    notes = @k.apply({}, row(19, A, B))
    assert_equal [[P, %i[delete_route], OSPF]], calls
    assert_equal %i[delete_route add_route], ops
    assert_in_delta 0.5, notes.first.data[:gap]
    @nl.log.clear
    @k.apply({}, row(18, A))
    assert_equal 1, calls.size, 'no hook on a new key'
  end

  # GapHold, the hook ldp4rd takes from LDP4R_TEST_GAP_HOLD: armed by
  # the FIFO release, it writes held with the prefix, waits for a writer
  # on the FIFO, then removes held.
  def test_gap_hold
    assert_nil Kernel::GapHold.from_env({})
    assert_nil Kernel::GapHold.from_env({ 'LDP4R_TEST_GAP_HOLD' => '' })
    Dir.mktmpdir do |dir|
      hold = Kernel::GapHold.from_env({ 'LDP4R_TEST_GAP_HOLD' => dir })
      Timeout.timeout(5) { hold.call(P) }
      assert_false File.exist?(File.join(dir, 'held')), 'no FIFO: not armed, nothing held'
      File.mkfifo(File.join(dir, 'release'))
      t = Thread.new { hold.call(P) }
      Timeout.timeout(5) { Thread.pass until File.exist?(File.join(dir, 'held')) }
      assert_equal "#{P}\n", File.read(File.join(dir, 'held'))
      assert t.alive?, 'held until released'
      File.write(File.join(dir, 'release'), "go\n")
      assert t.join(5), 'released'
      assert_false File.exist?(File.join(dir, 'held'))
    end
  end

  # The metric changes: an exclusive add at the new key, then the old
  # deleted. No gap: ours is there all through.
  def test_new_key_is_an_add_then_a_delete
    @k.apply({}, row(19, A))
    @nl.log.clear
    seen = nil
    @nl.before(:delete_route) { seen = @nl.best(P) }
    notes = @k.apply({}, row(14, A))
    assert_equal %i[add_route delete_route], ops
    assert_equal Kernel::PROTO, seen[:protocol]
    assert_equal({ [P, 14] => [A] }, ours)
    assert_nil notes.first.data[:gap]
  end

  def test_the_igp_route_goes
    @k.apply({}, row(19, A))
    notes = @k.apply({}, {})
    assert_empty ours
    assert_equal ["overlay #{P} removed"], notes.map(&:message)
  end

  # Another protocol holds the overlay's key before we write.
  def test_key_taken
    @nl.put(P, 19, 187)
    notes = @k.apply({}, row(19, A))
    assert_empty ours
    assert_equal({ installed: false, reason: :key_taken, protocol: 187 }, @k.overlays(row(19, A))[P])
    assert_equal :warn, notes.first.level
    assert_equal 187, @nl.ip[[P, 19]][:protocol]
  end

  # And at a new key: the old overlay goes all the same.
  def test_key_taken_at_a_new_key_deletes_the_old
    @k.apply({}, row(19, A))
    @nl.put(P, 14, 187)
    @k.apply({}, row(14, A))
    assert_empty ours
    assert_equal 187, @nl.ip[[P, 14]][:protocol]
    assert_empty @k.installed_overlays, 'the old is gone from the kernel, so from what we say it has'
  end

  # The forced race: another protocol takes the key between our delete
  # and our add.
  def test_the_key_taken_between_delete_and_add
    @k.apply({}, row(19, A))
    @nl.before(:add_route) { @nl.put(P, 19, 187) }
    @k.apply({}, row(19, A, B))
    assert_equal 187, @nl.ip[[P, 19]][:protocol]
    assert_equal :key_taken, @k.overlays(row(19, A, B))[P][:reason]
  end

  # And between our read of the table and our delete: the delete,
  # qualified by protocol 193, leaves it.
  def test_the_key_taken_before_the_delete
    @k.apply({}, row(19, A))
    @nl.before(:delete_route) { @nl.ip[[P, 19]] = { protocol: 187, next_hops: [] } }
    @k.apply({}, row(19, A, B))
    assert_equal 187, @nl.ip[[P, 19]][:protocol]
    assert_equal({ installed: false, reason: :key_taken, protocol: 187 }, @k.overlays(row(19, A, B))[P])
  end

  # The overlay deleted by hand before a same-key update: the delete
  # answers ESRCH and the add puts the new one back.
  def test_the_overlay_gone_before_an_update
    @k.apply({}, row(19, A))
    @nl.ip.delete([P, 19])
    @nl.log.clear
    @k.apply({}, row(19, B))
    assert_equal [[:delete_route, P, 19, :ESRCH], [:add_route, P, 19, nil]], @nl.log
    assert_equal({ [P, 19] => [B] }, ours)
  end

  # Not retried in a loop: kept, and tried again on the route's next
  # change or on retry.
  def test_the_kernel_refuses
    @nl.refuse(:add_route, :ENETUNREACH)
    @k.apply({}, row(19, A))
    assert_equal({ installed: false, reason: :kernel, answer: :ENETUNREACH }, @k.overlays(row(19, A))[P])
    @nl.log.clear
    assert_empty @k.apply({}, row(19, A))
    assert_empty @nl.log, 'not retried while the route is the same'
    @k.apply({}, row(19, B))
    assert_equal({ [P, 19] => [B] }, ours)
  end

  def test_retry
    @nl.refuse(:add_route, :ENETUNREACH)
    @k.apply({}, row(19, A))
    @k.retry
    @k.apply({}, row(19, A))
    assert_equal({ [P, 19] => [A] }, ours)
  end

  def test_a_refusal_is_forgotten_when_the_route_goes
    @nl.put(P, 19, 187)
    @k.apply({}, row(19, A))
    @k.apply({}, {})
    assert_empty @k.refused
  end

  # The port has no replace: an overlay is only ever added exclusively or
  # deleted by protocol.
  def test_never_a_replace
    @k.apply({}, row(19, A))
    @k.apply({}, row(19, B))
    @k.apply({}, row(18, B))
    @k.apply({}, {})
    assert_empty ops - %i[add_route delete_route]
  end

  def test_label_routes
    pop = { via: '10.1.0.2', dev: 'e0', label: :pop }
    swap = { via: '10.1.0.2', dev: 'e0', label: 16 }
    @k.apply({ 24_000 => { fec: P, next_hops: [pop] } }, {})
    assert_equal [pop], @nl.mpls[24_000][:next_hops]
    notes = @k.apply({ 24_000 => { fec: P, next_hops: [swap] } }, {})
    assert_equal [swap], @nl.mpls[24_000][:next_hops]
    assert_equal [:set_label, :set_label], ops, 'changed in one step: the block is ours'
    assert_equal({ label: 24_000, old: [pop], next_hops: [swap] }, notes.first.data)
    @k.apply({}, {})
    assert_empty @nl.mpls
  end

  # A refused replace leaves the old route in the label's slot: Linux
  # builds the new route before it swaps it in (af_mpls.c), measured in
  # test/interop/kernel_test.rb. The writer keeps it as installed, and
  # deletes it when the FEC goes.
  def test_a_refused_label_change_keeps_the_old_route
    swap = { via: '10.1.0.2', dev: 'e0', label: 16 }
    other = { via: '10.1.0.2', dev: 'e0', label: 3 }
    @k.apply({ 24_000 => { fec: P, next_hops: [swap] } }, {})
    @nl.refuse(:set_label, :EINVAL)
    notes = @k.apply({ 24_000 => { fec: P, next_hops: [other] } }, {})
    assert_match(/label route 24000 refused/, notes.first.message)
    assert_equal [swap], @nl.mpls[24_000][:next_hops], 'the kernel kept the old'
    assert_equal({ 24_000 => [swap] }, @k.installed_labels, 'and so does the writer')
    assert_equal [], @k.apply({ 24_000 => { fec: P, next_hops: [other] } }, {}), 'not tried again in a loop'
    @k.apply({}, {})
    assert_empty @nl.mpls, 'the old route goes with the FEC'
    assert_empty @k.installed_labels
    assert_empty @k.refused
  end

  # A refused change, then the old next hops back: nothing to write,
  # since the kernel still has them.
  def test_a_refused_label_change_then_the_old_hops_again
    swap = { via: '10.1.0.2', dev: 'e0', label: 16 }
    @k.apply({ 24_000 => { fec: P, next_hops: [swap] } }, {})
    @nl.refuse(:set_label, :EINVAL)
    @k.apply({ 24_000 => { fec: P, next_hops: [swap.merge(label: 3)] } }, {})
    @nl.log.clear
    assert_equal [], @k.apply({ 24_000 => { fec: P, next_hops: [swap] } }, {})
    assert_empty @k.refused
  end

  # A delete the kernel refuses leaves the route there. The writer keeps
  # it as installed, says so, does not try again in a loop, and deletes
  # it on retry (clear.neighbor). An absent route counts as deleted.
  def test_a_refused_label_delete_keeps_the_route
    pop = { via: '10.1.0.2', dev: 'e0', label: :pop }
    @k.apply({ 24_000 => { fec: P, next_hops: [pop] } }, {})
    @nl.refuse(:delete_label, :ENOBUFS)
    notes = @k.apply({}, {})
    assert_equal [:warn], notes.map(&:level)
    assert_match(/label route 24000 not deleted: ENOBUFS/, notes.first.message)
    assert_equal({ 24_000 => [pop] }, @k.installed_labels, 'as the kernel has it')
    assert_equal :ENOBUFS, @k.refused.dig(24_000, :answer)
    @nl.log.clear
    assert_equal [], @k.apply({}, {}), 'not tried again in a loop'
    assert_empty @nl.log
    @k.retry
    @k.apply({}, {})
    assert_empty @nl.mpls
    assert_empty @k.installed_labels
    # Gone already: deleted, as far as the writer goes.
    @k.apply({ 24_001 => { fec: P, next_hops: [pop] } }, {})
    @nl.mpls.clear
    @k.apply({}, {})
    assert_empty @k.installed_labels
    assert_empty @k.refused
  end

  def test_a_refused_overlay_delete_keeps_the_overlay
    @k.apply({}, row(19, A))
    @nl.refuse(:delete_route, :EPERM)
    notes = @k.apply({}, {})
    assert_equal [:warn], notes.map(&:level)
    assert_match(/overlay #{Regexp.escape(P)} not removed: EPERM/, notes.first.message)
    assert_equal({ [P, 19] => [A] }, ours)
    assert_equal({ P => { metric: 19, next_hops: [A] } }, @k.installed_overlays)
    @nl.log.clear
    assert_equal [], @k.apply({}, {}), 'not tried again in a loop'
    assert_empty @nl.log
    @k.retry
    @k.apply({}, {})
    assert_empty ours
    assert_empty @k.installed_overlays
    # ESRCH: no route of ours at the key, so nothing of ours to keep.
    @k.apply({}, row(19, A))
    @nl.ip.delete([P, 19])
    @k.apply({}, {})
    assert_empty @k.installed_overlays
    assert_empty @k.refused
  end

  # A new key's change: the add goes, the old key's delete is refused.
  # The old route stays, kept to delete on retry.
  def test_a_refused_delete_of_the_old_key_is_kept
    @k.apply({}, row(19, A))
    @nl.refuse(:delete_route, :EPERM)
    notes = @k.apply({}, row(18, B))
    assert_equal({ [P, 18] => [B], [P, 19] => [A] }, ours)
    assert_include notes.map(&:message), "overlay #{P} metric 19 not removed: EPERM"
    assert_equal({ [P, 19] => :EPERM }, @k.stale)
    @nl.log.clear
    @k.apply({}, row(18, B))
    assert_empty @nl.log, 'not tried again in a loop'
    @k.retry
    @k.apply({}, row(18, B))
    assert_equal({ [P, 18] => [B] }, ours)
    assert_empty @k.stale
  end

  # A same-key change whose delete is refused: ours is still there, with
  # the old next hops. The writer keeps it, and adds nothing.
  def test_a_refused_delete_in_a_same_key_change_keeps_the_old
    @k.apply({}, row(19, A))
    @nl.refuse(:delete_route, :EPERM)
    notes = @k.apply({}, row(19, B))
    assert_equal ["overlay #{P} not changed: EPERM"], notes.map(&:message)
    assert_equal({ [P, 19] => [A] }, ours)
    assert_equal({ P => { metric: 19, next_hops: [A] } }, @k.installed_overlays)
    assert_equal [:delete_route], ops.last(1), 'no add on top of ours'
    @nl.log.clear
    assert_equal [], @k.apply({}, row(19, B)), 'not tried again in a loop'
    @k.retry
    @k.apply({}, row(19, B))
    assert_equal({ [P, 19] => [B] }, ours)
  end

  # A to B with A's delete refused, then back to A: the route kept at A
  # is ours, and is what the IGP wants again. It is written again, B goes,
  # and a retry changes nothing. Before, A's add met it as another
  # protocol's key, B went, and the retry deleted A: no overlay at all.
  def test_back_to_a_key_kept_after_a_refused_delete
    @k.apply({}, row(19, A))
    @nl.refuse(:delete_route, :EPERM)
    @k.apply({}, row(18, B))
    notes = @k.apply({}, row(19, A))
    assert_equal({ [P, 19] => [A] }, ours)
    assert_equal({ P => { metric: 19, next_hops: [A] } }, @k.installed_overlays)
    assert_empty @k.stale
    assert_empty @k.refused
    assert_not_include notes.map(&:message).join("\n"), 'protocol 193'
    @k.retry
    @k.apply({}, row(19, A))
    assert_equal({ [P, 19] => [A] }, ours, 'the retry keeps it')
    assert_equal({ P => { metric: 19, next_hops: [A] } }, @k.installed_overlays)
    assert_equal 19, @nl.best(P)[:metric]
  end

  # The same, back to A's key with other next hops: the kept route is
  # ours, so it is changed in place, a delete then an add.
  def test_back_to_a_kept_key_with_other_next_hops
    @k.apply({}, row(19, A))
    @nl.refuse(:delete_route, :EPERM)
    @k.apply({}, row(18, B))
    @k.apply({}, row(19, B))
    assert_equal({ [P, 19] => [B] }, ours)
    assert_equal({ P => { metric: 19, next_hops: [B] } }, @k.installed_overlays)
    assert_empty @k.stale
    @k.retry
    @k.apply({}, row(19, B))
    assert_equal({ [P, 19] => [B] }, ours)
  end

# A to B with A's delete refused, then the kernel loses the route kept
# at A (an interface down takes its routes), then back to A. The
# writer must not trust what it kept: before, it took A back from its
# own record, called it installed, and deleted B, so the prefix had no
# overlay at all, and a retry changed nothing (PR #2's review of
# 3541c83).
def test_back_to_a_kept_key_the_kernel_lost
  @k.apply({}, row(19, A))
  @nl.refuse(:delete_route, :EPERM)
  @k.apply({}, row(18, B))
  @nl.ip.delete([P, 19])
  @k.apply({}, row(19, A))
  assert_equal({ [P, 19] => [A] }, ours, 'A written again')
  assert_equal({ P => { metric: 19, next_hops: [A] } }, @k.installed_overlays)
  assert_equal 19, @nl.best(P)[:metric]
  assert_empty @k.stale
  assert_empty @k.refused
  @k.retry
  @k.apply({}, row(19, A))
  assert_equal({ [P, 19] => [A] }, ours)
end

# The same, but the IGP's route at A's key is another protocol's by the
# time A is wanted again: A is shown as key_taken, never as installed.
def test_back_to_a_kept_key_another_protocol_took
  @k.apply({}, row(19, A))
  @nl.refuse(:delete_route, :EPERM)
  @k.apply({}, row(18, B))
  @nl.ip.delete([P, 19])
  @nl.put(P, 19, 187)
  @k.apply({}, row(19, A))
  assert_equal({}, ours)
  assert_equal({}, @k.installed_overlays)
  assert_equal({ P => { reason: :key_taken, protocol: 187 } }, @k.refused)
end

  # A kept key, the overlay gone meanwhile, then wanted again at A.
  def test_a_kept_key_wanted_again_after_the_overlay_went
    @k.apply({}, row(19, A))
    @nl.refuse(:delete_route, :EPERM)
    @k.apply({}, row(18, B))
    @k.apply({}, {})
    assert_equal({ [P, 19] => [A] }, ours, 'B went; A is still kept')
    @k.apply({}, row(19, A))
    assert_equal({ [P, 19] => [A] }, ours)
    assert_equal({ P => { metric: 19, next_hops: [A] } }, @k.installed_overlays)
    assert_empty @k.stale
    assert_empty @k.refused
  end

  # The block is the label table's only guard.
  def test_no_label_write_leaves_the_block
    assert_raise_message(/label 16 is outside the block 24000-31999/) do
      @k.apply({ 16 => { fec: P, next_hops: [] } }, {})
    end
    assert_empty @nl.log
  end

  def test_leftovers_are_cleared_at_start
    @nl.put(P, 19, Kernel::PROTO)
    @nl.put_label(24_005, Kernel::PROTO)
    @nl.put_label(16_001, 187)
    notes = @k.start
    assert_equal [[P, 20]], @nl.ip.keys
    assert_equal [16_001], @nl.mpls.keys, "isisd's label, outside the block, stays"
    assert_equal 2, notes.size
  end

  def test_another_writers_label_in_the_block_is_refused_at_start
    @nl.put_label(24_005, 186)
    @nl.put(P, 19, Kernel::PROTO)
    assert_raise_message(/label route 24005 \(protocol 186\) in the block 24000-31999 is another writer's/) { @k.start }
    assert_empty @nl.log, 'refused before touching a route'
  end
end
