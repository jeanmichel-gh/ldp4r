# Building objects

ldp4r builds every part of an LDP PDU, valid or not, and reads every
PDU back, keeping what it cannot read. This guide is run by
`test/unit/docs/building_objects_test.rb`: each line with `# =>` is
checked.

## Four ways in

Every class is built from field values, a hash, its wire bytes or
another instance. The same `encode` is the measure.

```ruby
require 'ldp4r'
m = LDP::Message::LabelMapping.new(message_id: 7, fec: [{ prefix: '10.0.0.2/32' }], label: 16)
m.to_shex  # => '040000180000000701000008020001200a0000020200000400000010'
LDP::Message.new(m.to_hash) == m  # => true
LDP::Message.new(m.encode) == m  # => true
LDP::Message.new(m) == m  # => true
```

A String is always wire bytes. `to_hash` gives a hash that builds the
same object, and `to_s` tcpdump's line.

```ruby
m.to_hash  # => { type: :label_mapping, message_id: 7, fec: [{ prefix: '10.0.0.2/32' }], label: 16 }
m.to_s  # => 'Label Mapping Message (0x0400), length: 24, Message ID: 0x00000007'
```

## A PDU

A PDU is the LDP header and its messages (RFC 5036 3.1). Its PDU
Length is worked out.

```ruby
pdu = LDP::PDU.new(ldp_id: '10.0.0.1:0', messages: [{ type: :keepalive, message_id: 4 }])
pdu.to_shex  # => '0001000e0a00000100000201000400000004'
pdu.to_s  # => 'LDP, Label-Space-ID: 10.0.0.1:0, pdu-length: 14'
```

## Messages and their TLVs

Every parameter of a message is a TLV. A message names its TLVs: a
named TLV takes its scalar, or a hash with its fields. TLVs after the
named ones go in `optional:`.

```ruby
hello = LDP::Message::Hello.new(message_id: 1, common_hello: { hold_time: 15, gtsm: true }, transport_address: '10.0.0.1')
hello.common_hello.gtsm?  # => true
init = LDP::Message::Initialization.new(message_id: 3, common_session: { receiver_ldp_id: '10.0.0.2:0' }, optional: [{ type: :dynamic_announcement }])
init.common_session.keepalive_time  # => 180
LDP::Message.new(init.encode).to_hash[:optional]  # => [{ type: :dynamic_announcement }]
eol = LDP::Message::Notification.new(status: { code: :end_of_lib }, fec: [{ typed_wildcard: :prefix, family: 1 }])
eol.status.fatal?  # => false
```

## Wrong on purpose

Building is never validated. Any version, length, bit or value goes
out as asked; only a value too wide for its field is refused. A length
the codec works out must fit its field too, or the wire would carry it
wrapped; give `length:` to send another.

```ruby
bad = LDP::PDU.new(version: 2, ldp_id: '10.0.0.1:0', messages: [{ type: :keepalive, message_id: 4, u: true, length: 9 }])
bad.to_shex  # => '0002000e0a0000010000820100090000000' + '4'
LDP::TLV::GenericLabel.new(label: 16, length: 9, u: true).to_shex  # => '820000090000' + '0010'
LDP::TLV::GenericLabel.new(raw: "\x01".b).to_shex  # => '0200000101'
LDP::Message::LabelMapping.new(tlvs: [{ type: :generic_label, label: 3 }]).tlvs.size  # => 1
```

A length that lies stays as built when the object is read back from
its octets, copied, or put inside another. Read alone, an object keeps
every octet it is given. Inside a container, each part gets only the
octets its own length gives it.

```ruby
short = LDP::TLV.new(type: :generic_label, label: 16, length: 2)
short.to_shex  # => '0200000200000010'
LDP::TLV.new(short.encode).to_shex  # => '0200000200000010'
LDP::TLV.new(short).to_shex  # => '0200000200000010'
LDP::Message.new(type: :label_mapping, message_id: 6, tlvs: [short]).tlvs.first.to_shex  # => '0200000200000010'
LDP::FEC::TypedWildcard.new(LDP::FEC.element(typed_wildcard: :prefix, family: 1, info_length: 5)).to_shex  # => '0502050001'
(LDP::TLV.new(type: :returned_pdu, octets: "x".b * 70_000).encode rescue 'refused')  # => 'refused'
```

## What cannot be read is kept

An unknown message or TLV keeps its type, its U and F bits and its
octets. A value its class cannot read is kept raw. Every octet comes
back.

```ruby
odd = ['3e00000600000009aabb'].pack('H*')
LDP::Message.new(odd).to_hash  # => { type: 0x3e00, value: ['00000009aabb'].pack('H*') }
LDP::Message.new(odd).encode == odd  # => true
LDP::TLV.new(['bf0000020102'].pack('H*')).to_hash  # => { type: 0x3f00, value: "\x01\x02".b, u: true }
LDP::TLV.new(['0200000101'].pack('H*')).malformed?  # => true
```

## Framing a TCP stream

`LDP::Framer` takes octets as they come and answers whole PDUs. A PDU
Length past the maximum is a finding, not an exception.

```ruby
framer = LDP::Framer.new
wire = pdu.encode
(framer << wire.byteslice(0, 5)).size  # => 0
(framer << wire.byteslice(5..)).first == pdu  # => true
(LDP::Framer.new << [1, 5000].pack('nn')).first.name  # => :bad_pdu_length
```

## Validation

`LDP::Validation` reads what was received and names what is wrong,
with the action the RFC asks for.

```ruby
f = LDP::Validation.check(bad).first
f.name  # => :bad_version
f.action  # => :close
f.status  # => :bad_protocol_version
LDP::Validation.decide(pdu)  # => :accept
```

## The codec classes

- `LDP::PDU`
- `LDP::Message::Notification`
- `LDP::Message::Hello`
- `LDP::Message::Initialization`
- `LDP::Message::KeepAlive`
- `LDP::Message::Capability`
- `LDP::Message::Address`
- `LDP::Message::AddressWithdraw`
- `LDP::Message::LabelMapping`
- `LDP::Message::LabelRequest`
- `LDP::Message::LabelWithdraw`
- `LDP::Message::LabelRelease`
- `LDP::Message::LabelAbortRequest`
- `LDP::Message::Unknown`
- `LDP::TLV::FEC`
- `LDP::TLV::AddressList`
- `LDP::TLV::HopCount`
- `LDP::TLV::PathVector`
- `LDP::TLV::GenericLabel`
- `LDP::TLV::Status`
- `LDP::TLV::ExtendedStatus`
- `LDP::TLV::ReturnedPdu`
- `LDP::TLV::ReturnedMessage`
- `LDP::TLV::ReturnedTlvs`
- `LDP::TLV::CommonHello`
- `LDP::TLV::TransportAddress`
- `LDP::TLV::ConfigurationSequence`
- `LDP::TLV::TransportAddressV6`
- `LDP::TLV::CommonSession`
- `LDP::TLV::DynamicAnnouncement`
- `LDP::TLV::TypedWildcardCapability`
- `LDP::TLV::UnrecognizedNotification`
- `LDP::TLV::LabelRequestMessageId`
- `LDP::TLV::Unknown`
- `LDP::FEC::Wildcard`
- `LDP::FEC::Prefix`
- `LDP::FEC::TypedWildcard`
- `LDP::FEC::Unknown`
