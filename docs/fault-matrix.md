# The fault matrix

What each receiver does with each crafted PDU of `LDP::Fault`'s catalog,
against what the RFC expects, and what FRR's ldpd does with each of
`LDP::Behaviour`'s scripts. As bfd4r's `docs/fault-matrix.md`.

**Generated** from `docs/fault-matrix.json`, which each column's test
writes. Do not edit either by hand; run a column again, as root:

```sh
sudo LDP4R_MATRIX_DOC=1 ruby -I. test/interop/fault_matrix_test.rb
sudo LDP4R_MATRIX_DOC=1 LDP4R_FRR_IMAGE=quay.io/frrouting/frr:10.7.1 ruby -I. test/interop/fault_matrix_frr_test.rb
```

- ldp4rd: `fault_matrix_test.rb`, 2026-12-10, Linux 7.0.0-43-generic, ldp4r 0.1.0, Ruby 3.3.8.
- FRR ldpd: `fault_matrix_frr_test.rb`, 2026-12-10, Linux 7.0.0-43-generic, quay.io/frrouting/frr:10.7.1 quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2, FRRouting 10.7.1_git (frr) on Linux(7.0.0-43-generic); ldp4r 0.1.0, Ruby 3.3.8.

ldp4r-sim and the receiver run in two network namespaces joined by a
veth pair. ldp4r-sim has the higher transport address, so it is the
active side. Before each entry it starts a fresh peer, brings the
session to Operational and maps a label for a prefix whose next hop it
is, so the receiver has a binding and a label route in its kernel.
Then:

- An entry on the session goes on the session, as `POST /api/fault`.
- An entry for a state before Operational replaces the peer's own
  Initialization, or the KeepAlive after it, in the next session.
- `no_hello` goes on a connection of its own, from an address no
  adjacency names. Its cell says whether the receiver closed that
  connection, and kept the session with the adjacent peer.
- An entry over UDP goes as a Hello.
- `gtsm_ttl` goes on a session with GTSM, both Hellos with G, sent with
  TTL 254 for 3 s. Its cell counts `TCPMinTTLDrop` in the receiver's
  namespace, and the KeepAlives the receiver read, over 2 s.
- `hello_without_password` goes to a receiver with a TCP MD5 password
  for another LSR only. Its cell says whether the receiver made an
  adjacency with ldp4r-sim.

A cell says which Notifications the receiver sent, read by ldp4r-sim,
and whether it kept the session. For an advisory entry it also says
whether the receiver's state is unchanged, before and after. ldp4rd
is read with `ldp4r-cli` (`show.neighbors`, `show.bindings`,
`show.labels`, `show.discovery`); FRR with vtysh (`show mpls ldp
neighbor`, `binding`, `discovery` and `show mpls table`, as JSON);
both with the kernel's label routes and routes (`ip -j`).

A cell in bold differs from what the RFC expects. "record" means the
RFC does not say what a receiver does: the matrix records it. "not
run" names why a receiver cannot be set up to meet an entry.

| Case | What | RFC expects | ldp4rd | FRR ldpd |
| --- | --- | --- | --- | --- |
| `bad_version` | PDU version 2 | close, bad_protocol_version (5036 3.5.1.2.1) | bad_protocol_version (fatal); session closed | bad_protocol_version (fatal); session closed |
| `bad_pdu_length` | PDU Length 4097, over the 4096 maximum (3.1) | close, bad_pdu_length (5036 3.5.1.2.1) | bad_pdu_length (fatal); session closed | **keepalive_timer_expired (fatal); session closed, a new one up after** |
| `bad_ldp_identifier` | the LDP Identifier of another LSR | close, bad_ldp_identifier (5036 3.5.1.2.1) | bad_ldp_identifier (fatal); session closed | bad_ldp_identifier (fatal); session closed |
| `bad_message_length` | a KeepAlive with Message Length 8, over the 4 octets sent | close, bad_message_length (5036 3.5.1.2.1) | bad_message_length (fatal); session closed | bad_message_length (fatal); session closed |
| `bad_tlv_length` | a Generic Label TLV with Length 5, over the 4 octets sent | close, bad_tlv_length (5036 3.5.1.2.2) | bad_tlv_length (fatal); session closed | bad_tlv_length (fatal); session closed |
| `malformed_tlv` | a Prefix FEC of length 33 for IPv4 | close, malformed_tlv_value (5036 3.4.1, 3.5.1.2.2) | malformed_tlv_value (fatal); session closed | **no Notification; session kept** |
| `unknown_tlv` | an unknown TLV 0x3f00 with U clear in a Label Mapping | notify, unknown_tlv (5036 3.3, 3.5.1.2.2) | unknown_tlv; session kept; state unchanged | **unknown_tlv; session kept; state changed** |
| `unknown_message` | an unknown message 0x3f00 with U clear | notify, unknown_message_type (5036 3.5.1.2.1) | unknown_message_type; session kept; state unchanged | unknown_message_type; session kept; state unchanged |
| `missing_parameter` | a Label Mapping with no Generic Label TLV | notify, missing_message_parameters (5036 3.5.1.2.1) | missing_message_parameters; session kept; state unchanged | **no Notification; session kept; state changed** |
| `no_hello` | an Initialization from an LSR with no Hello adjacency | close, session_rejected_no_hello (5036 2.5.3) | session_rejected_no_hello (fatal); its connection closed; the adjacent session kept | session_rejected_no_hello (fatal); its connection closed; the adjacent session kept |
| `bad_keepalive_time` | an Initialization with KeepAlive Time 0 | close, session_rejected_bad_keepalive_time (5036 3.5.3) | session_rejected_bad_keepalive_time (fatal); session closed | session_rejected_bad_keepalive_time (fatal); session closed |
| `on_demand_proposed` | an Initialization proposing Downstream on Demand | record (5036 3.5.3) | end_of_lib; session kept | no Notification; session kept |
| `advertisement_mode` | an Initialization proposing Downstream Unsolicited, to a receiver that takes only on Demand | close, session_rejected_advertisement_mode (5036 3.5.3) | not run: ldp4rd accepts the mode the 3.5.3 rule picks, always | not run: FRR 10.7.1 has no setting for Downstream on Demand under mpls ldp |
| `max_pdu_length` | an Initialization proposing Max PDU Length 300, to a receiver that needs 4096 | close, session_rejected_max_pdu_length (5036 3.5.3) | not run: ldp4rd accepts every Max PDU Length | **no Notification; session closed** |
| `out_of_state` | a Label Mapping before the session is Operational | close, shutdown (5036 2.5.3, 2.5.4) | shutdown (fatal); session closed | shutdown (fatal); session closed |
| `pvlim_without_loop_detection` | an Initialization with PVLim 3 and D clear | record (5036 3.5.3) | end_of_lib; session kept | no Notification; session kept |
| `wildcard_not_alone` | a Label Mapping with a Wildcard FEC element beside a Prefix | record (5036 3.4.1) | no Notification; session kept | malformed_tlv_value (fatal); session closed |
| `several_fec_elements` | a Label Withdraw with two Prefix FEC elements | record (5036 3.4.1) | no Notification; session kept | malformed_tlv_value (fatal); session closed |
| `unknown_fec` | a FEC element of type 0x80 | notify, unknown_fec (5036 3.4.1.1) | unknown_fec; session kept; state unchanged | **bad_tlv_length (fatal); session closed, a new one up after; state changed** |
| `unsupported_family` | an Address message for IPv6, to an IPv4 receiver | notify, unsupported_address_family (5036 3.4.1.1, 3.5.5.1) | unsupported_address_family; session kept; state unchanged | **no Notification; session kept; state unchanged** |
| `two_transport_addresses` | a Hello with two IPv4 Transport Address TLVs | use the first (7552 6.1) | no Notification; session kept; uses 10.0.0.2 | **shutdown (fatal); session closed, a new one up after; uses neither, its adjacency on 10.88.0.19 and no connection opened** |
| `end_of_lib_unasked` | End-of-LIB to a receiver that did not announce Unrecognized Notification | record (5919 4) | not run: ldp4rd always announces Unrecognized Notification | not run: FRR announces Unrecognized Notification (0x0603) in its Initialization |
| `gtsm_ttl` | a KeepAlive with TTL 254 on a session where both Hellos set G | drop (6720 2.3) | dropped (TCPMinTTLDrop +6); session kept | **taken: 1 KeepAlive read; session kept** |
| `hello_without_password` | a Hello from an LSR with no MD5 password, to a receiver using MD5 | ignore the message (5036 2.9.2) | ignored: no adjacency, no session | **adjacency made; session up** |

Differs from the RFC: FRR ldpd on `bad_pdu_length`, FRR ldpd on `malformed_tlv`, FRR ldpd on `unknown_tlv`, FRR ldpd on `missing_parameter`, FRR ldpd on `max_pdu_length`, FRR ldpd on `unknown_fec`, FRR ldpd on `unsupported_family`, FRR ldpd on `two_transport_addresses`, FRR ldpd on `gtsm_ttl`, FRR ldpd on `hello_without_password`.

## Where FRR differs from ldp4rd

Each entry both receivers ran whose cells are not the same.

- `bad_pdu_length`: ldp4rd bad_pdu_length (fatal); session closed. FRR keepalive_timer_expired (fatal); session closed, a new one up after.
- `malformed_tlv`: ldp4rd malformed_tlv_value (fatal); session closed. FRR no Notification; session kept.
- `unknown_tlv`: ldp4rd unknown_tlv; session kept; state unchanged. FRR unknown_tlv; session kept; state changed.
- `missing_parameter`: ldp4rd missing_message_parameters; session kept; state unchanged. FRR no Notification; session kept; state changed.
- `on_demand_proposed`: ldp4rd end_of_lib; session kept. FRR no Notification; session kept.
- `pvlim_without_loop_detection`: ldp4rd end_of_lib; session kept. FRR no Notification; session kept.
- `wildcard_not_alone`: ldp4rd no Notification; session kept. FRR malformed_tlv_value (fatal); session closed.
- `several_fec_elements`: ldp4rd no Notification; session kept. FRR malformed_tlv_value (fatal); session closed.
- `unknown_fec`: ldp4rd unknown_fec; session kept; state unchanged. FRR bad_tlv_length (fatal); session closed, a new one up after; state changed.
- `unsupported_family`: ldp4rd unsupported_address_family; session kept; state unchanged. FRR no Notification; session kept; state unchanged.
- `two_transport_addresses`: ldp4rd no Notification; session kept; uses 10.0.0.2. FRR shutdown (fatal); session closed, a new one up after; uses neither, its adjacency on 10.88.0.19 and no connection opened.
- `gtsm_ttl`: ldp4rd dropped (TCPMinTTLDrop +6); session kept. FRR taken: 1 KeepAlive read; session kept.
- `hello_without_password`: ldp4rd ignored: no adjacency, no session. FRR adjacency made; session up.

## FRR's ldpd against the behaviours

`fault_matrix_frr_test.rb`, 2026-12-10, Linux 7.0.0-43-generic, quay.io/frrouting/frr:10.7.1 quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2, FRRouting 10.7.1_git (frr) on Linux(7.0.0-43-generic); ldp4r 0.1.0, Ruby 3.3.8.

ldp4r-sim runs each of `LDP::Behaviour`'s scripts on a fresh peer, with
a Hello hold time of 15 s and a KeepAlive time of 15 s, against FRR as
the router under test. "We expect" is what the script expects of
ldp4rd (test/functional/behaviours_test.rb); the cell is what FRR did.
Times are from the script's first act, polled every 0.2 s.

| Script | It | We expect | FRR ldpd |
| --- | --- | --- | --- |
| `silent_hellos` | stops its Hellos, keeps the session | the adjacency goes after the hold time, then the session, with a Notification (5036 2.5.5) | adjacency gone after 13.5 s, session after 13.6 s; FRR sent hold_timer_expired (fatal) |
| `silent_session` | stops sending on the TCP connection | the KeepAlive timer expires and the session is closed (5036 2.5.6) | session closed after 13.3 s; adjacency kept; FRR sent keepalive_timer_expired (fatal) |
| `nak_init` | rejects each Initialization | our retries wait 15 s, then longer, to at least 2 minutes (5036 2.5.3) | 6 Initializations in 240 s; the gaps between them 5.0, 15.0, 30.1, 59.9, 120.0 s |
| `label_churn` | withdraws and maps its labels again every few seconds | our label route follows; the counts show each change (5036 A.1.2, A.1.5) | 8 Withdraws and 6 Mappings read in 12 s, 8 Releases sent; its bindings from the sim changed 6 times (1 to 3 rows); session kept; FRR sent no Notification |
| `wrong_label` | maps a label for a FEC whose next hop it is not | kept under liberal retention, not used (5036 2.6.2.2) | kept, remote label 31999, in use 0 after 1.3 s; not used: its label route goes elsewhere; FRR sent no Notification |
| `address_withdraw` | withdraws the address that makes it a route's next hop | the labelled route goes back to the IGP's (5036 3.5.5.1, 3.5.6) | its label route for 10.0.0.77/32 with our label gone after 0.2 s; binding kept, in use 0; session kept; FRR sent no Notification |
| `no_end_of_lib` | announces Unrecognized Notification, never sends End-of-LIB | recorded; what IGP sync waits on is the fault matrix's question (5919 4.1) | Operational after 2.4 s; our label in its label route after 2.6 s; FRR sent no End-of-LIB; FRR sent no Notification |
