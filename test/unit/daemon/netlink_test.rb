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
require 'ldp/daemon/netlink'

# The messages, without the kernel. test/interop/kernel_test.rb sends them
# to a kernel in a namespace.
class Netlink_Test < Test::Unit::TestCase
  N = LDP::Daemon::Netlink

  def nl = N.new(socket: :none, interfaces: { 'd0' => 2, 'd1' => 3 })

  def head(msg)
    len, type, flags = msg.unpack('LSS')
    assert_equal msg.bytesize, len
    [type, flags]
  end

  def body(msg) = msg.byteslice(16..)

  def test_an_overlay_is_exclusive_never_a_replace
    m = nl.route_message('10.0.0.4/32', 19, [{ via: '10.9.0.2', dev: 'd0', weight: 1, label: 24_001 }])
    type, flags = head(m)
    assert_equal N::RTM_NEWROUTE, type
    assert_equal N::NLM_F_EXCL, flags & N::NLM_F_EXCL
    assert_equal 0, flags & N::NLM_F_REPLACE
    r = N.parse_route(body(m))
    assert_equal({ prefix: '10.0.0.4/32', metric: 19, protocol: 193, table: 254, next_hops: [{ via: '10.9.0.2', ifindex: 2, weight: 1 }] },
                 r.slice(:prefix, :metric, :protocol, :table, :next_hops))
    encap = N.attributes(body(m).byteslice(12..))[N::RTA_ENCAP]
    assert_equal 24_001, N.attributes(encap)[N::MPLS_IPTUNNEL_DST].unpack1('N') >> 12
  end

  # Implicit null is no label: that next hop has no encapsulation.
  def test_multipath_with_weights_and_implicit_null
    m = nl.route_message('10.0.0.6/32', 9, [{ via: '10.9.0.2', dev: 'd0', weight: 1, label: 24_003 },
                                           { via: '10.8.0.2', dev: 'd1', weight: 2, label: nil }])
    assert_equal [{ via: '10.9.0.2', ifindex: 2, weight: 1 }, { via: '10.8.0.2', ifindex: 3, weight: 2 }], N.parse_route(body(m))[:next_hops]
    mp = N.attributes(body(m).byteslice(12..))[N::RTA_MULTIPATH]
    second = mp.byteslice((mp.unpack1('S') + 3) & ~3..)
    refute N.attributes(second.byteslice(8..)).key?(N::RTA_ENCAP)
  end

  def test_a_label_route_swap_and_pop
    swap = nl.label_message(24_000, [{ via: '10.9.0.2', dev: 'd0', label: 16 }])
    _, flags = head(swap)
    assert_equal N::NLM_F_REPLACE, flags & N::NLM_F_REPLACE
    a = N.attributes(body(swap).byteslice(12..))
    assert_equal({ family: :mpls, label: 24_000, protocol: 193 }, N.parse_route(body(swap)))
    assert_equal 16, a[N::RTA_NEWDST].unpack1('N') >> 12
    assert_equal [Socket::AF_INET, '10.9.0.2'], [a[N::RTA_VIA].unpack1('S'), IPAddr.new_ntoh(a[N::RTA_VIA].byteslice(2, 4)).to_s]
    pop = N.attributes(body(nl.label_message(24_005, [{ via: '10.9.0.2', dev: 'd0', label: :pop }])).byteslice(12..))
    refute pop.key?(N::RTA_NEWDST)
  end

  def test_an_unknown_interface
    assert_raise_message(/no interface e9/) { nl.route_message('10.0.0.4/32', 19, [{ via: '10.9.0.2', dev: 'e9', label: 16 }]) }
  end
end
