# ldp4r capture

`ldp4r capture` runs tcpdump next to a router and prints each LDP frame
as one JSON line, for routescope's packet pane. The design is
routescope's `docs/design/ldp.md`, "Capture: frames, not messages".

```sh
ldp4r capture -i eth0            # tcpdump on eth0
ldp4r capture -r session.pcap    # a saved capture
tcpdump -w - -i eth0 port 646 | ldp4r capture -r -
```

| Option | What it does |
| --- | --- |
| `-i IFACE` | where tcpdump captures, `eth0` by default; `any` works too |
| `-r FILE` | a pcap file, `-` for stdin, in place of tcpdump |
| `-f EXPR` | tcpdump's filter; by default LDP's port, untagged or under one or two VLAN tags |
| `-c N` | stop after N frames |

routescope runs it in a container of its own that shares the router's
network namespace: `docker run --network container:NODE IMAGE capture
-i IFACE`. A first word `capture` is the subcommand, so that form works
unchanged.

## The lines

The first line comes once tcpdump has the interface open:

```json
{"capture": {"interface": "eth0", "file": null, "link": "ethernet",
             "filter": "...", "unit": "frame", "run": "9f1c2e4d5a6b7c80"}}
```

`run` is 64 random bits, made when the program starts. Then one line
per frame, a UDP Hello or a TCP segment:

```json
{"packet": {"seq": 12, "frame": "ldp:9f1c2e4d5a6b7c80:12",
            "time": "2026-12-09T10:00:00.000000Z", "length": 120,
            "hex": "...", "link": "ethernet", "summary": "...",
            "fields": [...], "errors": [...]}}
```

`frame` names the frame for good: `ldp:RUN:SEQ`. `hex` is the frame's
own octets, so a saved pcap holds the segments as they were sent. A
field is `{name, offset, length, value, show, mask, children}`, with
offsets into `hex`.

A failure is `{"error": "..."}`, and the exit status is 1.

## PDUs across segments

TCP does not keep LDP's PDU boundaries: one segment can hold the end of
one PDU and the start of the next, and one PDU can take three segments.
The helper keeps one buffer per direction of each connection, in
sequence order.

- **The segment whose arrival completes a PDU carries its decode.** It
  adds `pdu_hex`, the whole PDU, and its fields with `pdu: true`: their
  offsets are into `pdu_hex`, not `hex`.
  - `spans` lists the frames that hold part of the PDU, in order.
  - `pieces` says where: for each part,
    `{frame, offset, pdu_offset, length}`, with `offset` into that
    frame's `hex` and `pdu_offset` into `pdu_hex`. A field cut by a
    segment boundary is found in both frames through `pieces`.
- **A segment that completes nothing** says `"continuation": true`. It
  was printed before the completing segment existed, so it cannot name
  it. The completing segment's `spans` link back to it.
- **A segment that holds the end of one PDU and the start of the next**
  carries the first's decode, and `next_pdu`:
  `{"octets": 6, "of": 34}`, the octets of the next PDU so far and its
  length when the header is in.
- **A segment that completes two or more PDUs** carries them all in
  `pdus`, each with its own `pdu_hex`, `fields`, `spans` and `pieces`.
  The first is also at the top of the line.
- **A retransmission** says `"retransmission": true` and is not decoded
  twice. Only octets not seen before go into the buffer.
- **A segment ahead of the stream** says `"out_of_order": true`. It is
  held, and its octets are decoded when the ones before arrive. The PDU
  rides on the segment that let it through, and `spans` keeps sequence
  order.
- **A gap**: after 16 segments held, the missing octets are taken as
  lost. The line says `"gap": true` and `"unsynced": true`. A capture
  that starts inside a session is unsynced from its first segment.
  - While unsynced, nothing is decoded. The stream syncs again at a
    segment whose payload starts with a header: version 1 and a length
    the session allows.
  - The length allowed is 4096, or the smaller Max PDU Length the two
    Initializations proposed (RFC 5036 3.5.3).

A Hello fits in one datagram. Its fields are decoded in the frame's
offsets, and it has no `pdu_hex`.

## Errors

`errors` holds what `LDP::Validation` finds in a received PDU, by name
and section, and what the layers below found: a wrong IPv4 checksum, a
frame cut short. A frame never stops the capture.
