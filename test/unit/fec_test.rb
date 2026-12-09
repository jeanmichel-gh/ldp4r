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
require 'ldp/fec'

class FEC_Test < Test::Unit::TestCase
  include LDP

  def test_a_prefix_element_as_frr_sends_it
    # FRR 10.7.1, test/fixtures/frr-frr.pcap: 10.0.0.1/32 and 10.77.0.0/24.
    e = FEC.element(['0200012' + '00a000001'].pack('H*'))
    assert_instance_of FEC::Prefix, e
    assert_equal({ prefix: '10.0.0.1/32' }, e.to_hash)
    e = FEC.element(['02000118' + '0a4d00'].pack('H*'))
    assert_equal({ prefix: '10.77.0.0/24' }, e.to_hash)
    assert_equal '020001180a4d00', FEC.element(prefix: '10.77.0.0/24').to_shex
    assert_equal 'Prefix FEC (0x02): IPv4 prefix 10.77.0.0/24', e.to_s
  end

  def test_host_bits_past_the_length_are_kept
    e = FEC.element(['02000114' + '0a4dff'].pack('H*')) # /20, the last octet all ones
    assert_equal({ prefix: '10.77.255.0/20' }, e.to_hash)
    assert_equal '020001140a4dff', FEC.element(e.to_hash).to_shex
  end

  def test_a_prefix_its_family_cannot_hold_is_kept_as_octets
    e = FEC::Prefix.new(family: 1, prefix_length: 40, octets: "\x0a\0\0\0\x01".b)
    assert_nil e.prefix
    assert_equal({ type: :prefix, family: 1, prefix_length: 40, octets: "\x0a\0\0\0\x01".b }, e.to_hash)
    assert_equal e, FEC.element(e.encode)
    assert_equal e, FEC.element(e.to_hash)
  end

  def test_ipv6_and_default_prefixes
    assert_equal '0200024020010db80000000' + '0', FEC.element(prefix: '2001:db8::/64').to_shex[0, 24]
    assert_equal({ prefix: '0.0.0.0/0' }, FEC.element(FEC.element(prefix: '0.0.0.0/0').encode).to_hash)
  end

  # In a FEC TLV, a Typed Wildcard ends where its Length says (RFC 5918
  # 3), and the next element is read after it. Alone, it keeps every
  # octet given, and a Length that disagrees.
  def test_a_typed_wildcard_ends_at_its_length_in_a_fec_tlv
    octets = ['0502020001', '020001200a000001'].join
    elements = LDP::FEC.parse_all([octets].pack('H*'))
    assert_equal [LDP::FEC::TypedWildcard, LDP::FEC::Prefix], elements.map(&:class)
    assert_equal '10.0.0.1/32', elements.last.prefix
    alone = LDP::FEC.element(['0502010001'].pack('H*'))
    assert_instance_of LDP::FEC::TypedWildcard, alone
    assert_equal '0502010001', alone.to_shex
  end

  def test_the_wildcard_is_one_octet
    assert_equal '01', FEC.element(wildcard: true).to_shex
    assert_equal({ wildcard: true }, FEC.element("\x01".b).to_hash)
  end

  def test_the_typed_wildcard_of_rfc5918
    # RFC 5918 6: Typed Wcard, Type = Prefix, Len = 2, Address Family.
    e = FEC.element(typed_wildcard: :prefix, family: 1)
    assert_equal '0502020001', e.to_shex
    assert_equal({ typed_wildcard: :prefix, family: 1 }, FEC.element(e.encode).to_hash)
    odd = FEC.element(typed_wildcard: 9, info: "\x01".b, info_length: 4)
    assert_equal '05090401', odd.to_shex
    assert_equal odd.to_hash, FEC::TypedWildcard.new(odd.to_hash).to_hash
  end

  def test_an_element_cut_short_or_unknown_is_kept_with_every_octet_after_it
    cut = FEC.element(['020001200a00'].pack('H*'))
    assert_instance_of FEC::Unknown, cut
    assert_equal 2, cut.type
    assert_equal({ type: 2, value: ['0001200a00'].pack('H*') }, cut.to_hash)
    assert_equal cut, FEC.element(cut.to_hash)
    unknown = FEC.element(['80aabb'].pack('H*'))
    assert_equal({ type: 0x80, value: "\xaa\xbb".b }, unknown.to_hash)
  end

  def test_parse_all_reads_every_element
    octets = FEC.element(prefix: '10.0.0.1/32').encode + FEC.element(wildcard: true).encode + "\x09\x01".b
    all = FEC.parse_all(octets)
    assert_equal [FEC::Prefix, FEC::Wildcard, FEC::Unknown], all.map(&:class)
    assert_equal octets, all.map(&:encode).join
  end
end
