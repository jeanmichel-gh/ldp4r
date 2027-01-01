#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of LDP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

# A kernel's routes in memory, answering as the kernel did when measured
# on ospflab (routescope docs/design/ldp.md, "The kernel"):
#
# - an IP route's key is its prefix and metric, in the main table; an
#   exclusive add at a taken key answers EEXIST;
# - a delete qualified by a protocol answers ESRCH when no route of
#   that protocol is at the key, and leaves another protocol's route;
# - a label route's delete ignores the protocol.
#
# A test puts another daemon's routes in with put, refuses the next write
# with refuse, or runs a block before one with before, to force a race.
class FakeNetlink
  PROTO = 193

  attr_reader :ip, :mpls, :log

  def initialize
    @ip = {}    # [prefix, metric] => { protocol:, next_hops: }
    @mpls = {}  # label => { protocol:, next_hops: }
    @log = []
    @refuse = {}
    @before = {}
  end

  def put(prefix, metric, protocol, next_hops = [{ via: '10.9.0.9', dev: 'x' }])
    @ip[[prefix, metric]] = { protocol: protocol, next_hops: next_hops }
  end

  def put_label(label, protocol, next_hops = [{ via: '10.9.0.9', dev: 'x', label: :pop }])
    @mpls[label] = { protocol: protocol, next_hops: next_hops }
  end

  def refuse(op, errno) = @refuse[op] = errno
  def before(op, &block) = @before[op] = block

  def add_route(prefix:, metric:, next_hops:)
    op(:add_route, prefix, metric) do
      next :EEXIST if @ip.key?([prefix, metric])

      @ip[[prefix, metric]] = { protocol: PROTO, next_hops: next_hops }
      nil
    end
  end

  def delete_route(prefix:, metric:)
    op(:delete_route, prefix, metric) do
      next :ESRCH unless @ip.dig([prefix, metric], :protocol) == PROTO

      @ip.delete([prefix, metric])
      nil
    end
  end

  def route_protocol(prefix:, metric:) = @ip.dig([prefix, metric], :protocol)

  def set_label(label, next_hops)
    op(:set_label, label) do
      @mpls[label] = { protocol: PROTO, next_hops: next_hops }
      nil
    end
  end

  def delete_label(label)
    op(:delete_label, label) do
      next :ENOENT unless @mpls.key?(label)

      @mpls.delete(label)
      nil
    end
  end

  def routes = @ip.map { |(prefix, metric), r| { prefix: prefix, metric: metric, protocol: r[:protocol] } }
  def label_routes = @mpls.map { |label, r| { label: label, protocol: r[:protocol] } }

  # The route a packet to prefix takes: the lowest metric.
  def best(prefix) = @ip.select { _1[0] == prefix }.min_by { _1[0][1] }&.then { { metric: _1[0][1] }.merge(_1[1]) }

  private

  def op(name, *args)
    @before.delete(name)&.call
    answer = @refuse.delete(name) || yield
    @log << [name, *args, answer]
    answer
  end
end
