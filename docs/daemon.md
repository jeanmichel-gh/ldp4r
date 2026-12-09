# ldp4rd and ldp4r-cli

ldp4rd is a label switching router. It finds its neighbours with
Hellos, opens an LDP session to each, binds a label to each of the
IGP's prefixes, and writes the label routes and labelled IP routes to
the kernel. It reads the IGP's routes from the kernel, so it works
beside any IGP and asks none of them anything. The design is
routescope's `docs/design/ldp.md`.

## Before it starts

ldp4rd runs as root, or with `CAP_NET_ADMIN`, in the network namespace
of the router it labels. The namespace needs:

- the kernel's MPLS: `modprobe mpls_router mpls_iptunnel`;
- `net.mpls.platform_labels` above the end of ldp4rd's label block,
  at least 32000 for the default block. A new namespace starts at 0.
  ldp4rd refuses to start below it;
- `net.mpls.conf.IF.input=1` on each LDP interface. Without it, the
  kernel drops labelled packets that arrive there. ldp4rd only warns.

ldp4rd must be the only writer of protocol 193 (`ldp`) in the
namespace. It holds the abstract socket `@ldp4r-proto-193` while it
runs. A second ldp4rd, in the same namespace or in another container
that shares it, exits with status 1 before it touches a route.

## Its file

YAML. A key ldp4rd does not know is refused by name.

```yaml
lsr_id: 10.255.0.1
transport_address: 10.88.0.3     # lsr_id when not given
interfaces:
  eth1: 10.88.0.3
addresses: [10.255.0.1]          # the loopback: a /32 FEC we are the egress for
hello_interval: 5
hello_hold_time: 15
keepalive_time: 180
control: independent             # or ordered
fecs: host                       # /32 prefixes only, or all
igp_protocols: [isis, ospf]      # the routes that may get an overlay
labels: { first: 24000, last: 31999 }
other_labels:                    # every other writer's range in the namespace
  - { name: isisd srgb, first: 16000, last: 23999 }
passwords:                       # LSR ID: its TCP MD5 key, 1 to 80 octets
  10.0.0.2: sekrit
gtsm: true                       # the default
```

The label block must not overlap any range in `other_labels`. The
kernel does not guard its label table by protocol, so the block is the
only thing that keeps ldp4rd's label routes apart from another
daemon's. Targeted sessions come later in step 6; until then the file
refuses `targeted` and `accept_targeted`.

## MD5 and GTSM

**TCP MD5** (RFC 5036 2.9.2): each LSR ID in `passwords` gets its key
on the session's sockets, the listener's and the one ldp4rd dials,
before the first SYN. The kernel signs every segment and drops one
without the right digest, with no answer. With any password, ldp4rd
ignores Hellos from an LSR it has no password for, so every neighbor
needs one. FRR's side is `neighbor LSR-ID password KEY` under
`mpls ldp`.

**GTSM** (RFC 6720): ldp4rd sets the G flag in its Link Hellos unless
`gtsm: false`. When a neighbor's Link Hellos set it too, the session
goes with TTL 255, and the kernel drops what arrives below 255
(`IP_MINTTL`, counted as `TCPMinTTLDrop` in `/proc/net/netstat`). A
change of G holds from the next connection. The listener answers a
SYN at 255 once any neighbor has GTSM.

`show.neighbors` gives each session's `authentication` (`md5` or null)
and `gtsm`. `show.configuration` gives the passwords as written:
routescope's Config pane masks them, as it does bgp4rd's.

```sh
ldp4rd -f /etc/ldp4r/ldp4rd.yml
```

On INT or TERM, ldp4rd sends each peer a Shutdown and takes its routes
out of the kernel. After a crash, the next ldp4rd deletes what protocol
193 left: overlays, and label routes inside its block.

## What it writes

- **A label route** for each of its labels bound to a FEC with a
  next hop. It swaps to the next hop's label, or pops when the next hop
  sent implicit null. Inside the block a change is one replace.
- **An overlay** for each eligible IGP route: the same prefix at the
  IGP route's metric minus one, with each next hop's label pushed. The
  IGP's own route is never touched. An overlay is never replaced: a
  change at the same metric is a delete qualified by protocol 193, then
  an exclusive add. The IGP's route carries the prefix between them.

`show.bindings` says why a FEC has no overlay: `not_eligible`,
`metric_zero`, `next_hop_unlabelled`, `implicit_null`, `key_taken`
(naming the protocol at that key) or `kernel` (with the kernel's
answer).

## Its API, and ldp4r-cli

One JSON object per line on the Unix socket `@ldp4rd`, as bfdd4r's and
bgp4rd's. ldp4r-cli sends one method and prints the result:

```sh
ldp4r-cli api.info
ldp4r-cli show.neighbors
ldp4r-cli show.neighbors peer=10.0.0.2:0
ldp4r-cli show.discovery
ldp4r-cli show.bindings fec=10.0.0.77/32
ldp4r-cli show.interfaces
ldp4r-cli show.labels
ldp4r-cli show.configuration
ldp4r-cli clear.neighbor peer=10.0.0.2:0
ldp4r-cli events.subscribe kinds=session,forwarding
```

`clear.neighbor` with no peer closes every session. It also lets
ldp4rd try again any write the kernel refused. `events.subscribe` is a
stream, one line per event, in bgp4rd's shape. The kinds are
`adjacency`, `session`, `label`, `finding`, `forwarding`, `config` and
`overflow`.

`config.*`, a candidate and a commit as bgp4rd's, is not built yet.
