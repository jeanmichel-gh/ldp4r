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
require_relative 'to_hash_catalog'

class ToHashCatalog_Test < Test::Unit::TestCase
  def test_each_entry_round_trips_through_its_hash_and_its_octets
    ToHashCatalog::ENTRIES.each do |klass, hash|
      object = ToHashCatalog.build(klass, hash)
      assert_instance_of klass, object, hash.inspect
      assert_equal hash, object.to_hash, klass.name
      assert_equal hash, ToHashCatalog.build(klass, object.encode).to_hash, "#{klass.name} from the wire"
    end
  end

  # The octets, not only the hash: from the hash, from the wire, a copy
  # of each, all encode alike. A length that disagrees with its octets
  # is kept every way in.
  def test_each_entry_gives_the_same_octets_every_way_in
    ToHashCatalog::ENTRIES.each do |klass, hash|
      object = ToHashCatalog.build(klass, hash)
      wire = object.to_shex
      from_wire = ToHashCatalog.build(klass, object.encode)
      { 'from the wire' => from_wire, 'a copy' => ToHashCatalog.build(klass, object),
        'a copy from the wire' => ToHashCatalog.build(klass, from_wire),
        'from its hash' => ToHashCatalog.build(klass, object.to_hash) }.each do |way, other|
        assert_equal wire, other.to_shex, "#{klass.name} #{way}: #{hash.inspect}"
      end
    end
  end

  # Put in its container, an object keeps its octets: an element in a
  # FEC TLV, a TLV in a message, a message in a PDU.
  def test_each_entry_keeps_its_octets_inside_a_container
    ToHashCatalog::ENTRIES.each do |klass, hash|
      object = ToHashCatalog.build(klass, hash)
      outer, at = ToHashCatalog.contain(object)
      next unless outer

      assert_equal object.to_shex, outer.encode.byteslice(at, object.encode.bytesize).unpack1('H*'), "#{klass.name}: #{hash.inspect}"
      assert_equal outer.to_shex, outer.class.new(outer.encode).to_shex, "#{klass.name} contained, from the wire"
    end
  end

  # Exact octets for objects with lengths that lie, nested, by hand from
  # RFC 5036 3.1, 3.3, 3.5 and RFC 5918 3.
  def test_malformed_nested_objects_encode_exactly
    short_label = LDP::TLV.new(type: :generic_label, label: 16, length: 2)
    assert_equal '0200000200000010', short_label.to_shex
    mapping = LDP::Message.new(type: :label_mapping, message_id: 6,
                               tlvs: [LDP::TLV.new(type: :fec, fec: [{ prefix: '10.0.0.1/32' }]), short_label])
    assert_equal '0400001800000006' '01000008020001200a000001' '0200000200000010', mapping.to_shex
    assert_equal mapping.to_shex, LDP::Message.new(mapping).to_shex

    wide = LDP::FEC.element(typed_wildcard: :prefix, family: 1, info_length: 5)
    assert_equal '0502050001', wide.to_shex
    assert_equal '01000005' '0502050001', LDP::TLV.new(type: :fec, fec: [wide]).to_shex

    keepalive = LDP::Message.new(type: :keepalive, message_id: 1, length: 4, trailer: "\xab\xcd".b)
    assert_equal '0201000400000001abcd', keepalive.to_shex
    pdu = LDP::PDU.new(ldp_id: '10.0.0.1:0', messages: [keepalive])
    assert_equal '000100100a0000010000' '0201000400000001abcd', pdu.to_shex
    assert_equal pdu.to_shex, LDP::PDU.new(pdu.encode).to_shex
  end

  def test_every_codec_class_has_an_entry
    classes = ToHashCatalog.codec_classes
    assert_equal 38, classes.size, 'discovery found the classes'
    assert_equal classes.map(&:name).sort, ToHashCatalog::ENTRIES.map { _1[0].name }.uniq.sort
  end
end
