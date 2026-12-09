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

require 'ldp4r'

# One to_hash per codec class, at least, as bgp4r's and bfd4r's
# test/unit/to_hash_catalog.rb: each builds its object and comes back the
# same, from the hash and from the wire. to_hash_catalog_test.rb checks
# that every codec class has an entry.
module ToHashCatalog
  include LDP

  ENTRIES = [
    [LDP::PDU, { ldp_id: '10.0.0.1:0', messages: [{ type: :keepalive, message_id: 4 }] }],
    [LDP::PDU, { ldp_id: '10.0.0.1:0', messages: [], version: 2, length: 3, trailer: "\x01".b }],
    [LDP::FEC::Wildcard, { wildcard: true }],
    [LDP::FEC::Prefix, { prefix: '10.0.0.2/32' }],
    [LDP::FEC::Prefix, { type: :prefix, family: 7, prefix_length: 8, octets: "\x0a".b }],
    # A /33: built and kept for replay; Validation finds it on receive.
    [LDP::FEC::Prefix, { type: :prefix, family: 1, prefix_length: 33, octets: "\x0a\x00\x00\x01\x80".b }],
    [LDP::FEC::TypedWildcard, { typed_wildcard: :prefix, family: 1 }],
    [LDP::FEC::TypedWildcard, { typed_wildcard: :prefix, family: 1, info_length: 5 }],
    [LDP::FEC::TypedWildcard, { typed_wildcard: :prefix, family: 1, info_length: 1 }],
    [LDP::FEC::Unknown, { type: 0x80, value: "\x01".b }],
    [LDP::TLV::FEC, { type: :fec, fec: [{ prefix: '10.0.0.2/32' }] }],
    [LDP::TLV::GenericLabel, { type: :generic_label, label: 16 }],
    [LDP::TLV::GenericLabel, { type: :generic_label, label: 16, length: 2 }],
    [LDP::TLV::GenericLabel, { type: :generic_label, raw: "\x01".b, u: true, f: true, length: 9 }],
    [LDP::TLV::LabelRequestMessageId, { type: :label_request_message_id, message_id: 2 }],
    [LDP::TLV::AddressList, { type: :address_list, addresses: ['10.77.0.11', '10.0.0.1'] }],
    [LDP::TLV::HopCount, { type: :hop_count, hop_count: 1 }],
    [LDP::TLV::PathVector, { type: :path_vector, lsr_ids: ['10.0.0.1'] }],
    [LDP::TLV::Status, { type: :status, code: :shutdown, message_id: 3, message_type: 0x200 }],
    [LDP::TLV::ExtendedStatus, { type: :extended_status, code: 1 }],
    [LDP::TLV::ReturnedPdu, { type: :returned_pdu, octets: "\x00\x01".b }],
    [LDP::TLV::ReturnedMessage, { type: :returned_message, octets: "\x02\x01".b }],
    [LDP::TLV::ReturnedTlvs, { type: :returned_tlvs, octets: "\x85\x06\x00\x01\x80".b }],
    [LDP::TLV::CommonHello, { type: :common_hello, gtsm: true }],
    [LDP::TLV::TransportAddress, { type: :transport_address, address: '10.77.0.11' }],
    [LDP::TLV::ConfigurationSequence, { type: :configuration_sequence, sequence: 7 }],
    [LDP::TLV::TransportAddressV6, { type: :transport_address_v6, address: 'fd00::1' }],
    [LDP::TLV::CommonSession, { type: :common_session, receiver_ldp_id: '10.0.0.1:0' }],
    [LDP::TLV::DynamicAnnouncement, { type: :dynamic_announcement }],
    [LDP::TLV::TypedWildcardCapability, { type: :typed_wildcard_capability }],
    [LDP::TLV::UnrecognizedNotification, { type: :unrecognized_notification, state: false }],
    [LDP::TLV::Unknown, { type: 0x3e00, value: "\x01".b, u: true }],
    [LDP::Message::Notification, { type: :notification, message_id: 9, status: { code: :shutdown } }],
    [LDP::Message::Hello, { type: :hello, message_id: 1, common_hello: { gtsm: true }, transport_address: '10.77.0.11',
                            configuration_sequence: 7 }],
    [LDP::Message::Initialization, { type: :initialization, message_id: 3, common_session: { receiver_ldp_id: '10.0.0.1:0' },
                                     optional: [{ type: :dynamic_announcement }] }],
    [LDP::Message::KeepAlive, { type: :keepalive, message_id: 4 }],
    [LDP::Message::Address, { type: :address, message_id: 5, address_list: ['10.77.0.12'] }],
    [LDP::Message::AddressWithdraw, { type: :address_withdraw, message_id: 5, address_list: ['10.77.0.12'] }],
    [LDP::Message::LabelMapping, { type: :label_mapping, message_id: 6, fec: [{ prefix: '10.0.0.1/32' }], label: 16 }],
    [LDP::Message::LabelRequest, { type: :label_request, message_id: 7, fec: [{ prefix: '10.0.0.1/32' }] }],
    [LDP::Message::LabelWithdraw, { type: :label_withdraw, message_id: 8, fec: [{ wildcard: true }], label: 16 }],
    [LDP::Message::LabelRelease, { type: :label_release, message_id: 9, fec: [{ prefix: '10.0.0.1/32' }], label: 16 }],
    [LDP::Message::LabelAbortRequest, { type: :label_abort_request, message_id: 10, fec: [{ prefix: '10.0.0.1/32' }],
                                        label_request_message_id: 7 }],
    [LDP::Message::Capability, { type: :capability, message_id: 11, optional: [{ type: :typed_wildcard_capability, state: false }] }],
    [LDP::Message::Unknown, { type: 0x3e00, value: "\x00\x00\x00\x01".b, u: true }],
    [LDP::Message::KeepAlive, { type: :keepalive, message_id: 4, u: true, length: 9, trailer: "\x01".b }],
    [LDP::Message::KeepAlive, { type: :keepalive, message_id: 1, length: 4, trailer: "\xab\xcd".b }],
    [LDP::Message::Unknown, { type: 0x3e00, value: "\x00\x00\x00\x01\x02".b, length: 4 }]
  ].freeze

  # The object a catalog hash builds, through the way in for its kind.
  def self.build(klass, input)
    if klass <= LDP::FEC::Element then LDP::FEC.element(input)
    elsif klass <= LDP::TLV then LDP::TLV.new(input)
    elsif klass <= LDP::Message then LDP::Message.new(input)
    else klass.new(input)
    end
  end

  # The object inside its container, and where its octets start there:
  # an element in a FEC TLV, a TLV in a Label Mapping after its FEC TLV,
  # a message in a PDU. Nil for a PDU.
  def self.contain(object)
    case object
    when LDP::FEC::Element then [LDP::TLV.new(type: :fec, fec: [object]), 4]
    when LDP::TLV
      fec = LDP::TLV.new(type: :fec, fec: [{ prefix: '10.0.0.1/32' }])
      [LDP::Message.new(type: :label_mapping, message_id: 6, tlvs: [fec, object]), 8 + fec.encode.bytesize]
    when LDP::Message then [LDP::PDU.new(ldp_id: '10.0.0.1:0', messages: [object]), 10]
    end
  end

  # Every class that encodes a part of a PDU.
  def self.codec_classes
    ObjectSpace.each_object(Class).select do |c|
      c == LDP::PDU || (c < LDP::FEC::Element) ||
        (c < LDP::TLV && (c.code || c == LDP::TLV::Unknown)) ||
        (c < LDP::Message && (c.code || c == LDP::Message::Unknown))
    end
  end
end
