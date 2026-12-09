# The fault matrix

What each receiver does with each crafted PDU of `LDP::Fault`'s catalog,
against what the RFC expects. As bfd4r's `docs/fault-matrix.md`.

**Generated** by `test/interop/fault_matrix_test.rb` on 2026-12-09, Linux 7.0.0-43-generic,
ldp4r 0.1.0, Ruby 3.3.8. Do not edit it by hand; run again, as root:

```sh
sudo LDP4R_MATRIX_DOC=docs/fault-matrix.md ruby -I. test/interop/fault_matrix_test.rb
```

ldp4r-sim and ldp4rd run in two network namespaces joined by a veth pair.
ldp4r-sim has the higher transport address, so it is the active side.
Before each entry it starts a fresh peer, brings the session to
Operational and maps a label for a prefix whose next hop it is, so
ldp4rd has a binding, a label route and an overlay in its kernel. Then:

- An entry on the session goes on the session, as `POST /api/fault`.
- An entry for a state before Operational replaces the peer's own
  Initialization, or the KeepAlive after it, in the next session.
- `no_hello` goes on a connection of its own, from an address no
  adjacency names. Its cell says whether ldp4rd closed that
  connection, and kept the session with the adjacent peer.
- An entry over UDP goes as a Hello.
- `gtsm_ttl` goes on a session with GTSM, both Hellos with G, sent with
  TTL 254 for 3 s. Its cell counts `TCPMinTTLDrop` in ldp4rd's
  namespace, and the KeepAlives ldp4rd read, over 2 s.
- `hello_without_password` goes to an ldp4rd started again with a
  password for another LSR only. Its cell says whether ldp4rd made an
  adjacency with ldp4r-sim (`show.discovery`).

A cell says which Notifications ldp4rd sent, read by ldp4r-sim, and
whether ldp4rd kept the session (`ldp4r-cli show.neighbors`). For an
advisory entry it also says whether ldp4rd's state is unchanged:
`show.bindings`, `show.labels`, and the kernel's label routes and
overlays (`ip -j -f mpls route`, `ip -j route show proto ldp`), before
and after. For `two_transport_addresses`, the transport address
`show.discovery` gives the adjacency.

A cell in bold differs from what the RFC expects. "record" means the
RFC does not say what a receiver does: the matrix records it.

| Case | What | RFC expects | ldp4rd | FRR ldpd |
| --- | --- | --- | --- | --- |
| `bad_version` | PDU version 2 | close, bad_protocol_version (5036 3.5.1.2.1) | bad_protocol_version (fatal); session closed | deferred: step 9 |
| `bad_pdu_length` | PDU Length 4097, over the 4096 maximum (3.1) | close, bad_pdu_length (5036 3.5.1.2.1) | bad_pdu_length (fatal); session closed | deferred: step 9 |
| `bad_ldp_identifier` | the LDP Identifier of another LSR | close, bad_ldp_identifier (5036 3.5.1.2.1) | bad_ldp_identifier (fatal); session closed | deferred: step 9 |
| `bad_message_length` | a KeepAlive with Message Length 8, over the 4 octets sent | close, bad_message_length (5036 3.5.1.2.1) | bad_message_length (fatal); session closed | deferred: step 9 |
| `bad_tlv_length` | a Generic Label TLV with Length 5, over the 4 octets sent | close, bad_tlv_length (5036 3.5.1.2.2) | bad_tlv_length (fatal); session closed | deferred: step 9 |
| `malformed_tlv` | a Prefix FEC of length 33 for IPv4 | close, malformed_tlv_value (5036 3.4.1, 3.5.1.2.2) | malformed_tlv_value (fatal); session closed | deferred: step 9 |
| `unknown_tlv` | an unknown TLV 0x3f00 with U clear in a Label Mapping | notify, unknown_tlv (5036 3.3, 3.5.1.2.2) | unknown_tlv; session kept; state unchanged | deferred: step 9 |
| `unknown_message` | an unknown message 0x3f00 with U clear | notify, unknown_message_type (5036 3.5.1.2.1) | unknown_message_type; session kept; state unchanged | deferred: step 9 |
| `missing_parameter` | a Label Mapping with no Generic Label TLV | notify, missing_message_parameters (5036 3.5.1.2.1) | missing_message_parameters; session kept; state unchanged | deferred: step 9 |
| `no_hello` | an Initialization from an LSR with no Hello adjacency | close, session_rejected_no_hello (5036 2.5.3) | session_rejected_no_hello (fatal); its connection closed; the adjacent session kept | deferred: step 9 |
| `bad_keepalive_time` | an Initialization with KeepAlive Time 0 | close, session_rejected_bad_keepalive_time (5036 3.5.3) | session_rejected_bad_keepalive_time (fatal); session closed | deferred: step 9 |
| `on_demand_proposed` | an Initialization proposing Downstream on Demand | record (5036 3.5.3) | end_of_lib; session kept | deferred: step 9 |
| `advertisement_mode` | an Initialization proposing Downstream Unsolicited, to a receiver that takes only on Demand | close, session_rejected_advertisement_mode (5036 3.5.3) | not run: ldp4rd accepts the mode the 3.5.3 rule picks, always | deferred: step 9 |
| `max_pdu_length` | an Initialization proposing Max PDU Length 300, to a receiver that needs 4096 | close, session_rejected_max_pdu_length (5036 3.5.3) | not run: ldp4rd accepts every Max PDU Length | deferred: step 9 |
| `out_of_state` | a Label Mapping before the session is Operational | close, shutdown (5036 2.5.3, 2.5.4) | shutdown (fatal); session closed | deferred: step 9 |
| `pvlim_without_loop_detection` | an Initialization with PVLim 3 and D clear | record (5036 3.5.3) | end_of_lib; session kept | deferred: step 9 |
| `wildcard_not_alone` | a Label Mapping with a Wildcard FEC element beside a Prefix | record (5036 3.4.1) | no Notification; session kept | deferred: step 9 |
| `several_fec_elements` | a Label Withdraw with two Prefix FEC elements | record (5036 3.4.1) | no Notification; session kept | deferred: step 9 |
| `unknown_fec` | a FEC element of type 0x80 | notify, unknown_fec (5036 3.4.1.1) | unknown_fec; session kept; state unchanged | deferred: step 9 |
| `unsupported_family` | an Address message for IPv6, to an IPv4 receiver | notify, unsupported_address_family (5036 3.4.1.1, 3.5.5.1) | unsupported_address_family; session kept; state unchanged | deferred: step 9 |
| `two_transport_addresses` | a Hello with two IPv4 Transport Address TLVs | use the first (7552 6.1) | no Notification; session kept; uses 10.0.0.2 | deferred: step 9 |
| `end_of_lib_unasked` | End-of-LIB to a receiver that did not announce Unrecognized Notification | record (5919 4) | not run: ldp4rd always announces Unrecognized Notification | deferred: step 9 |
| `gtsm_ttl` | a KeepAlive with TTL 254 on a session where both Hellos set G | drop (6720 2.3) | dropped (TCPMinTTLDrop +5); session kept | deferred: step 9 |
| `hello_without_password` | a Hello from an LSR with no MD5 password, to a receiver using MD5 | ignore the message (5036 2.9.2) | ignored: no adjacency, no session | deferred: step 9 |

FRR's column is deferred to the design's step 9: FRR's behaviour comes
after the required gate (routescope `docs/design/protocol-conventions.md`,
amendment 1). "not run" names why ldp4rd cannot be set up to meet an
entry yet.

Every receiver run does what the RFC expects in every case it was given.
