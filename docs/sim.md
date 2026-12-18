# ldp4r-sim

An injector and fault source for LDP, over HTTP, as bfd4r-sim is for
BFD. It acts as one LSR on one interface: a well behaved one, or one on
a `LDP::Behaviour` script. And it sends what a well behaved LSR never
would: any Hello, any PDU, and each entry of `LDP::Fault`'s catalog.

The design is routescope's `docs/design/ldp.md`, "The injector".

## Running it

```sh
ldp4r-sim                       # the API on 127.0.0.1:8080
ldp4r-sim --api 9090 -d         # another port, logging at debug
ldp4r-sim -f sim.yml            # a file with api: HOST:PORT
```

LDP's sockets open only when a peer starts (`POST /api/peer`), on the
peer's addresses. So ldp4r-sim can run in the same network namespace as
ldp4rd, on other addresses. Its UDP socket is bound to its interface,
which needs root.

The file takes only `api`. ldp4rd's keys are refused by name: the peer
comes from the API, not a file.

## The API

HTTP/1.1 on 127.0.0.1:8080 by default. GET for reads, POST for actions.
Every POST carries `X-LDP4R: routescope`, or gets 403. A body is a JSON
object. An error answers `{"error": "..."}`: 400 for a request the
caller can fix, 409 for a state that refuses it now (a peer already
running, no session yet).

| Path | Method | What it does |
| --- | --- | --- |
| `/api/info` | GET | the version, the API number, every path as `GET /api/status` or `POST /api/fault`, the event kinds and the last event's number: ldp4rd's `api.info`, in its shape |
| `/api/status` | GET | the version, the uptime, the peer: its adjacencies, sessions, script and armed fault |
| `/api/sent` | GET | Hellos and messages sent, by name; `send` calls; faults, by case |
| `/api/received` | GET | Hellos and PDUs read; messages by name; each Notification's status and whether it was fatal; the last 100 PDUs; probes |
| `/api/catalog` | GET | the actions and their keys, the faults and the behaviours |
| `/api/events?since=N` | GET | the events after sequence number N |
| `/api/peer` | POST | starts the peer |
| `/api/behave` | POST | puts the running peer on a script |
| `/api/send` | POST | one Hello, or one PDU on the session |
| `/api/fault` | POST | one catalog entry; answers what the RFC expects |
| `/api/labels` | POST | a Label Mapping, Withdraw or Release on the session |
| `/api/stop` | POST | stops the peer, or only its script |

An unknown key in a body is refused by name.

### `POST /api/peer`

```json
{"interface": "eth1", "address": "10.0.12.2", "lsr_id": "10.255.0.2",
 "transport_address": "10.0.12.2", "addresses": ["10.255.0.2"],
 "hello_interval": 5, "hello_hold_time": 15, "keepalive_time": 180,
 "labels": [40000, 40999], "hello_to": "224.0.0.2",
 "behaviour": "label_churn", "after": 1, "period": 2, "fec": "10.0.0.77/32"}
```

`interface` and `address` are required. `lsr_id` defaults to `address`,
`transport_address` to `lsr_id`. `passwords` (LSR ID to TCP MD5 key)
and `gtsm` (true by default) are the Lsr's, as in ldp4rd's file. `hello_to` is where Hellos go:
224.0.0.2, or a unicast address. With `behaviour`, the peer runs that
script from the start; `after`, `period` and `fec` are the script's.

### `POST /api/behave`

`{"name": "wrong_label", "after": 1}` puts the running peer on a script.
Its session goes on as it is; the script counts `after` from now. A
script already running answers 409: stop it first with
`{"script": true}` to `/api/stop`.

### `POST /api/send`

One of:

- `messages`: a list of messages as `to_hash` gives them. Hellos alone
  go over UDP, the rest on the session. A message without `message_id`
  on the session takes the session's next.
- `pdu`: a whole PDU as `to_hash` gives it. Its `ldp_id` defaults to
  the peer's.
- `octets`: hex, sent as they are.

Names are symbols in the codec and strings here: `"type":
"label_mapping"`. Fields of octets (`raw`, `value`, `octets`, `trailer`,
`info`) are hex. Any field can be given, a length that lies too:

```json
{"messages": [{"type": "keepalive", "message_id": 7, "length": 9}]}
```

`transport` is `udp` or `tcp`, when the default is not wanted. Over
UDP, `to` is the destination (the peer's `hello_to` by default) and
`ttl` the TTL (1 by default). On the session, `ttl` is what its
segments go with for `hold` seconds (3 by default), retransmissions
too; then its own TTL again, 255 with GTSM.

The answer has the octets sent, as `hex`.

### `POST /api/fault`

`{"case": "unknown_tlv"}`. The answer says what the RFC expects:

```json
{"case": "unknown_tlv", "finding": "unknown_tlv", "action": "notify",
 "status": "unknown_tlv", "rfc": "RFC 5036 3.3, 3.5.1.2.2", "sent": 1}
```

How each entry goes:

- On the session, at once, when it is Operational.
- An entry for a state before Operational (`state` in the catalog) is
  armed: it replaces the peer's own Initialization (`initialized`), or
  the KeepAlive after it (`openrec`), in the next session. An
  Operational session is cleared first, so the next opens at once.
  The answer has `armed: true`. One entry is armed at a time.
- `no_hello` goes on a connection of its own, from the interface's
  address, which no adjacency names. What comes back is in
  `/api/received`'s `probes`.
- An entry over UDP goes as a Hello, to `to` or the peer's `hello_to`.
- `gtsm_ttl` needs GTSM on the session, both Hellos with G, or answers
  409. Its KeepAlive goes with TTL 254 for 3 s.

### `POST /api/labels`

`{"action": "map", "fec": "10.0.0.77/32", "label": 40077}`. `action` is
`map`, `withdraw` or `release`; `fec` a prefix or `wildcard`. The peer's
Lsr does not know of these: it sends what it sends besides.

### `POST /api/stop`

With no body, the peer's sessions close with a Shutdown and its sockets
close. With `{"script": true}`, only the script stops, and the peer goes
on well behaved.

## Tests

- `test/unit/sim/`: the injector against an `LDP::Lsr` in memory
  (`test/support/sim_net.rb`), every catalog entry met as the catalog
  says; the HTTP layer, the file and the options.
- `test/functional/sim_test.rb`: the program's API to the wire,
  unprivileged, on the loopback. The receiving LSR's octets are compared
  with what was asked.
- `test/interop/fault_matrix_test.rb`: the fault matrix against ldp4rd,
  as root, written to `docs/fault-matrix.json` and `.md`.
- `test/interop/fault_matrix_frr_test.rb`: FRR's column, and each
  behaviour against FRR's ldpd, as root, written to the same.
