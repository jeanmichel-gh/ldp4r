# CLAUDE.md

A guide for AI agents working on ldp4r. Read it before changing
anything.

## What this is

ldp4r is a pure Ruby library to build, parse and check LDP (RFC 5036,
with RFC 5561, 5918, 5919 and 6720), for routing labs and protocol
tests, as bgp4r scripts BGP peers and bfd4r BFD. Its runtime needs only
Ruby and its default gems. IPv4 first: transport and FECs.

Programs will be built on the library:

| Program | What it is |
| --- | --- |
| `ldp4rd` | a label switching router: discovery, sessions, label bindings for the IGP's prefixes, label routes in the kernel |
| `ldp4r-cli` | `ldp4rd`'s client, over its socket |
| `ldp4r-sim` | an injector and fault source, over HTTP: crafted messages and misbehaving peers |
| `ldp4r capture` | LDP dissected for routescope's packet pane, one frame at a time |

It is one of the owner's routing repositories, with bgp4r, ospfv2, isis,
bfd4r, vtep4r and datalink-socket. routescope, the web console for
their labs, will read `ldp4rd`. Neither program knows routescope exists.

The design is routescope's `docs/design/ldp.md`, approved 2026-12-08.
It is built to routescope's `docs/design/protocol-conventions.md`, the
one way to build a protocol across the repositories, with its
amendments 1 and 2. When this file does not say, do what those say,
then what bfd4r does, then bgp4r and vtep4r.

## Layout

What is built so far is marked in "Where the work is going". The
layout as the design has it:

```
ldp4r.rb            the entry point: requires the whole library
ldp/version.rb      LDP::VERSION
ldp/codec.rb        LDP::Codec: the field helpers the codec classes share
ldp/pdu.rb          LDP::PDU: the header of RFC 5036 3.1, then messages
ldp/message.rb      LDP::Message: the registry of messages (3.5, 3.7),
                    and Message::Unknown
ldp/message/        the messages, one file per group of 3.5:
                    notification, discovery, session, address, label,
                    capability
ldp/tlv.rb          LDP::TLV: the registry of TLVs (3.3, 3.8), and
                    TLV::Unknown
ldp/tlv/            the TLVs, one file per group: fec, label,
                    address_list, loop_detection, status, hello,
                    session, capability
ldp/fec.rb          LDP::FEC: the FEC elements (3.4.1, RFC 5918)
ldp/framer.rb       LDP::Framer: whole PDUs out of a TCP stream
ldp/validation.rb   LDP::Validation: the receive rules, by finding
ldp/session.rb      LDP::Session: one peer, the state machine of 2.5.4
ldp/lsr.rb          LDP::Lsr: adjacencies, sessions, the label base
ldp/fault.rb        LDP::Fault: the catalog of crafted PDUs, one per
                    Validation finding, and crafting helpers
ldp/behaviour.rb    LDP::Behaviour: a peer that misbehaves over time,
                    an Lsr inside, on one of seven scripts
ldp/runtime/        the clock (step 2) and the scheduler, as bfd4r's
ldp/daemon/         ldp4rd and ldp4r-cli: config.rb, the file;
                    events.rb, the stream, as bfd4r's; kernel.rb,
                    what to write to the kernel; netlink.rb, how;
                    core.rb, an Lsr with those, no socket or thread;
                    io.rb, the sockets; protect.rb, TCP MD5 and
                    GTSM on them, as bgp4rd's; runner.rb, the one
                    thread; api.rb, client.rb and cli.rb, as bfd4r's;
                    server.rb, the program
ldp/logging.rb      log lines, as bfd4r's
ldp/capture.rb      ldp4r capture: tcpdump, one JSON line per frame
ldp/capture/        pcap.rb, the reader; frame.rb, a frame's layers;
                    stream.rb, PDUs out of TCP segments with spans and
                    pieces; dissect.rb, a PDU's fields; field.rb
ldp/sim/            ldp4r-sim: injector.rb, the peer and what it
                    sends, the Runner's core; http.rb, the API, as
                    bfd4r-sim's; config.rb, the file; server.rb, the
                    program
exe/                the programs: ldp4rd, ldp4r-cli, ldp4r, ldp4r-sim
Dockerfile          the images routescope builds: ldp4r (ldp4rd, ldp4r-cli,
                    ldp4r-sim), its capture target ldp4r-capture, and
                    a test target that runs the unit tier
test/unit/          the unit tier: one test file per source file
test/unit/docs/     tests that hold docs/ to the code
test/functional/    the functional tier, in one process on a manual
                    clock: our Lsr against each behaviour and each
                    fault, and four Lsrs in a square
test/interop/       the interop tier: against FRR's ldpd, root.
                    lab.rb sets up the namespaces or the container,
                    peer.rb is a scripted peer on the codec alone,
                    wire_test.rb its test; lsr_driver.rb runs an
                    LDP::Lsr on sockets, lsr_test.rb its test;
                    kernel_test.rb, ldp4rd's writes against the
                    kernel; daemon_test.rb, ldp4rd against FRR;
                    capture_test.rb, ldp4r capture on a live session;
                    fault_matrix_test.rb, ldp4r-sim against ldp4rd,
                    and fault_matrix_frr_test.rb, against FRR's ldpd
                    with the behaviours, each writing its column into
                    docs/fault-matrix.json, rendered by
                    fault_matrix.rb; auth_test.rb, MD5 and GTSM with
                    FRR, read off the wire; targeted_test.rb, targeted
                    sessions with FRR, each side targeting;
                    pe_p_pe_test.rb, the L3VPN acceptance: bgp4rd's
                    VPN stack over ldp4rd, isisd on every router
test/support/       helpers for the tests: pcap.rb; net.rb, Lsrs
                    joined in memory on a manual clock; handshake.rb;
                    fake_netlink.rb, a kernel's routes in memory that
                    answers as the measured kernel did; core_net.rb,
                    a daemon core in net.rb; frames.rb, Ethernet
                    frames and pcap files for the capture tests;
                    sim_net.rb, ldp4r-sim's injector beside an Lsr
test/fixtures/      captures of FRR's ldpd
docs/               building-objects.md, daemon.md, capture.md,
                    sim.md; fault-matrix.md, generated from
                    fault-matrix.json
```

## Conventions

- **Building and encoding are never validated, and that is a feature.**
  This library is for negative testing. It must put on the wire any
  version, length, type, flag, label or FEC, so a real LDP can be
  watched handling them. Never add a check to a constructor, to
  `encode` or to `to_hash` that refuses something merely invalid.
  - Validation lives in one place, `ldp/validation.rb`, and runs only
    on what was received. Each finding has its name, its section and
    the action the RFC asks for, by its status code.
  - A constructor may refuse only what it cannot represent at all, such
    as a label above 2^20 - 1 or a length above 65535, since the
    alternative is silently sending another value.
- **Keep what you cannot read, and write it back.** An unknown message
  or TLV is kept with its octets and its U and F bits. A length that
  lies is kept as it came. `encode` gives back what arrived, byte for
  byte.
  - An object read alone, or copied, keeps every octet it is given,
    past its own length too. A container hands each part only the
    octets its length gives it: `PDU#parse`, `TLV.parse_all`,
    `FEC.parse_all`.
  - A length the codec works out must fit its field, or it raises.
    So must one a fault helper works out (`Fault.duplicate`).
    An explicit `length:` is sent as given. The catalog test compares
    octets every way in and inside each container.
- **Every class is built four ways:** from field values, a hash, its
  wire bytes or another instance. `encode` returns wire bytes,
  `to_hash` a hash that round trips through `new`, `to_s` tcpdump's
  form where it has one. `docs/building-objects.md` is the guide, and
  a test runs it.
  - **A String is always wire bytes.** A field that is a String goes in
    a hash.
  - **A constructor does not consume its String.** It reads with
    `byteslice`, never `slice!`.
- **Every codec class has an entry in `test/unit/to_hash_catalog.rb`.**
  A test finds the classes in the code and fails on one without.
- **Tests check round trips** against real captures where there is one.
  One test file per source file, with the same name and `_test.rb`.
- **Every Validation rule has a test named for it.** A test fails on a
  rule without one.
- **Runtime gems: none.** `json`, `socket` and `yaml` ship with Ruby.
  A gem needs a reason in the pull request.
- **One thread owns the protocol state.** Socket readers and the API
  only hand work to it.
- Do not redefine methods of standard library classes.
- Do not mutate string literals. CI runs with
  `--enable-frozen-string-literal`. An octet buffer is `String.new`,
  which is binary, never `+''`.
- Two space indent.
- A new Ruby file starts with the GPL header of `ldp/pdu.rb`, with
  "This file is part of LDP4R". The license for now is GPL 3 or later,
  until the owner reviews the licenses of all the repositories
  together.

## Time and execution

As isis and bfd4r (routescope `docs/design/protocol-conventions.md`,
part 8):

- **Protocol code never reads the system clock and never sleeps.**
  `LDP::Session` and `LDP::Lsr` are told the time with each call and
  answer with bytes to send and events; they keep no thread, socket or
  clock.
- Time is seconds as a Float, on a monotonic clock.
- Randomness is injected, so a test with a seed runs the same every
  time.
- A time guard test scans `ldp/` for `Time.now`,
  `Process.clock_gettime` and `sleep`. Only `ldp/runtime/clock.rb` may
  read the system clock.

## Labels and the kernel

From the design, and the reason for most of ldp4rd's care:

- ldp4rd's labels come from a block of its own, 24000 to 31999 by
  default. The block is the only guard on the kernel's label table,
  since the kernel ignores the protocol on a label route's delete. Every
  writer in a network namespace has a disjoint range; ldp4rd refuses to
  start on an overlap, or with `net.mpls.platform_labels` below its
  block.
- Protocol 193 (`ldp`) has one owner per network namespace: ldp4rd
  holds the abstract Unix socket `\0ldp4r-proto-193` while it runs, and
  never runs beside FRR's `ldpd` or another ldp4rd.
- The IGP's route is never touched. ldp4rd never sends a `replace` for
  an IPv4 overlay: a delete qualified by protocol 193, then an
  exclusive add. This rule has no exception.
- **The one exception is a label route inside ldp4rd's exclusive
  block**, changed with `NLM_F_REPLACE` in one step. The block must be
  ldp4rd's alone in the network namespace, because nothing else guards
  it. Linux (net/mpls/af_mpls.c, owner's review of step 4a) selects a
  label route by its incoming label within the namespace, and the
  route's protocol does not guard a replace or a delete:
  - `mpls_route_add` builds the new route, then `mpls_route_update`
    swaps it into the label's slot with one `rcu_assign_pointer`. So a
    replace leaves no empty slot, and a delete then an add would.
  - `NLM_F_REPLACE` only asks that a route be there; `rt_protocol` is
    never compared. `mpls_route_del` empties the slot whatever its
    protocol, and answers 0 even when it was empty (measured too, in
    test/interop/kernel_test.rb).
  - A replace the kernel refuses leaves the old route in the slot
    (measured: out label 3, "Implicit NULL Label (3) can not be used
    in encapsulation"). The writer keeps the old route as installed,
    does not try the refused one again until the route changes, and
    deletes the old one when its FEC goes.

  So the exception holds only while the block is exclusive: ldp4rd
  refuses to start on a block that overlaps another writer's range, or
  with another protocol's label route inside it. A label write outside
  the block raises, whatever asked for it.

## Other daemons are for interop

FRR's `ldpd` is what ldp4r is tested against, in the wire tests, the
fault matrix and routescope's labs. It does not replace it. Released
FRR only, never FRR built from master: the runner's Ubuntu package in
CI, and `quay.io/frrouting/frr:10.7.1` on ospflab.

Measured from FRR 10.7.1's `ldpd` (test/fixtures/frr-frr.pcap):

- Its Hellos set the G flag (0x2000, RFC 6720) and carry a
  Configuration Sequence Number. Hellos go with TTL 1, the session
  with TTL 255.
- Its Initialization asks a keepalive of 180 and a max PDU length of
  0, and carries the capabilities 0x0506, 0x050B and 0x0603 with U set.
- It sends no End-of-LIB notification, though both sides announce
  0x0603.
- Against an `LDP::Lsr` (step 2): it binds our loopback with a label
  of its own that pops to us, keeps our label for its own loopback
  (`inUse` 0), and maps its own loopback and the link with implicit
  null.
- It binds implicit null for a route whose next hop is on a link
  without LDP, as an egress would, and a label of its own once LDP runs
  on that link (step 4b). `test/interop/lab.rb` runs LDP on its dummy
  link for that.
- Against `ldp4rd` (step 4b): the session comes up with `ldp4rd`
  active; FRR uses our implicit null for our loopback, and our overlay
  pushes FRR's label at the IGP's metric minus one.
- With MD5 and GTSM (step 6, test/interop/auth_test.rb): the session
  comes up with `neighbor A password`, every segment both ways signed
  and at TTL 255. With another key FRR's kernel drops our SYNs. FRR
  sets G. As the passive side it took our session's segments at TTL 64
  when a break check sent them so: it does not drop below 255 there.
  As the active side it does: a SYN-ACK at TTL 64 is dropped, and its
  connection stays in SYN-SENT (PR #2's review, lsr_test.rb's passive
  case, whose driver did not apply GTSM). Recorded, not chased.
- With Targeted Hellos (step 6, test/interop/targeted_test.rb), LDP on
  no interface: `discovery targeted-hello accept` makes FRR answer
  ours, R set; `neighbor A targeted` makes it target us. Both bring the
  session up, and labels go both ways. Without an adjacency of its own,
  FRR answers our Initialization with a Notification.
- `vtysh` answers before `ldpd` has taken its configuration, and the
  lines are lost. `test/interop/lab.rb` sends them again until
  `show running-config` has them.

## Interop in stages, and receive policies

routescope's `docs/design/protocol-conventions.md`, amendments 1 and 2
(approved 2026-12-08, routescope #519), hold in every protocol
repository:

- **Wire interop while a feature is built.** One small required test
  in `test/interop`: each side originates the feature's information
  where it supports it, and each reads the other's. LSDB entries for
  OSPF and IS-IS; routes and attributes for BGP; the session and its
  negotiated detection time for BFD; frames both ways against the
  kernel's VTEP for VXLAN. The feature's spec says which case applies:
  a peer implements it in a release (this test); no peer does (a
  wire-format test against the RFC's encoding instead, peer interop
  recorded as unverified); or nothing changes on the wire (no new wire
  test).
- **Correctness from our own tests**: the catalog, the test tiers, our
  own router in namespaces. FRR is not the reference.
- **The required gate.** Every interop test already in CI stays. A
  feature that claims mixed-vendor forwarding or failover has one
  required test of that claim.
- **FRR's behaviour last.** FRR as the router under test, and the
  fault matrix's peer columns, run only when the feature's spec selects
  them, as its last step. The matrix marks each peer column run,
  deferred or skipped; our own receiver's column is required. What
  this finds in FRR is recorded, not chased.
- **What ran is recorded**: each CI job prints the digest of each FRR
  image it pulls and the version of native FRR. Images stay named by
  tag; one is pinned by digest only if a printed digest shows its tag
  moved.
- **Receive policies** keep decoding, a finding's disposition and
  permission to change state apart. `:rfc` and `:lenient` change
  protocol state the same way; `:lenient` only logs and captures more.
  `:strict` escalates a finding only where its rule allows a choice
  (RFC 7606 section 3 fixes the action for some BGP attributes).

For LDP:

- The wire test is discovery, the session and a label exchange against
  FRR's `ldpd` in network namespaces.
- The mixed-vendor claim is forwarding: one required test sends a
  packet across a chain with `ldp4rd` and FRR on the path.
- FRR's behaviour is the design's step 9, after the gate. FRR's column
  of the fault matrix runs in `.github/workflows/frr-behaviour.yml`, on
  Mondays, on demand and on a pull request that touches the catalog,
  the behaviours, the sim or the lab.

## Running tests

```sh
bundle exec ruby test/run_unit.rb
bundle exec ruby --enable-frozen-string-literal test/run_unit.rb
bundle exec ruby test/run_functional.rb
sudo env "PATH=$PATH" ruby -I. test/interop/wire_test.rb   # root, FRR's ldpd
sudo env "PATH=$PATH" ruby -I. test/interop/lsr_test.rb    # root, FRR's ldpd
sudo env "PATH=$PATH" ruby -I. test/interop/kernel_test.rb # root, the kernel's MPLS
sudo env "PATH=$PATH" ruby -I. test/interop/daemon_test.rb # root, FRR's ldpd, ldp4rd
sudo env "PATH=$PATH" ruby -I. test/interop/capture_test.rb # root, tcpdump, FRR's ldpd, ldp4rd
sudo env "PATH=$PATH" ruby -I. test/interop/fault_matrix_test.rb # root, the kernel's MPLS, ldp4rd, ldp4r-sim
sudo env "PATH=$PATH" LDP4R_FRR_IMAGE=quay.io/frrouting/frr:10.7.1 ruby -I. test/interop/fault_matrix_frr_test.rb # root, FRR's ldpd, ldp4r-sim; about 10 minutes
sudo env "PATH=$PATH" ruby -I. test/interop/auth_test.rb   # root, tcpdump, FRR's ldpd, ldp4rd
sudo env "PATH=$PATH" ruby -I. test/interop/targeted_test.rb # root, FRR's ldpd, ldp4rd
sudo env "PATH=$PATH" ruby -I. test/interop/pe_p_pe_test.rb  # root, isisd, bgp4rd, ldp4rd
```

`pe_p_pe_test.rb` runs isisd and bgp4rd from their checkouts:
`LDP4R_ISIS_SRC` (isis, with datalink-socket and bfd4r beside it) and
`LDP4R_BGP4R_SRC`, by default `../isis` and `../bgp4r`. It needs the
vrf, mpls_router and mpls_iptunnel modules. It holds ldp4rd in a
same-key overlay change's gap with a test hook,
`LDP4R_TEST_GAP_HOLD` (docs/daemon.md), never set outside a test. It
drops LDP with `nft` to hold a withdrawal: on p1's link to pe2 for the
surviving member, and on both of pe1's links to the P routers, and to
and from their addresses, for a VPN route unresolved. Those sessions are
cleared at both ends: cleared at pe1 alone while LDP is dropped, a P
router, the active end, keeps its session until a KeepAlive draws a
reset, up to 60 s later, and does not reconnect before. A direct link pe1-pe2 at metric 30, and a `php`
adjacency for it in each bgp4rd, give the next-door case: the VPN label
alone while the P routers' links are down, then unresolved once the IGP
reroutes through them with no label. `test/interop/gap_release.rb` lets
go of a held ldp4rd on every path, a failed case's too.

`test/functional/sim_test.rb` runs ldp4r-sim's API to the wire without
root: on the loopback, on a high port, Hellos unicast, no socket bound
to a device (`Daemon::Io`'s `device:` and `hello_to:`).

The interop tier runs against FRR's `ldpd`, natively in network
namespaces, or in a container from an image when `LDP4R_FRR_IMAGE`
names one. A case omits without FRR unless `LDP4R_REQUIRE_FRR` is set;
CI sets it. On ospflab the native `ldpd` is confined by an AppArmor
profile; changing it needs the owner's word, so use the image there.

- **Every Fault entry makes exactly one Validation finding**, the one
  it is named for, and every finding has an entry. A test checks both.
- **Every Behaviour script has a functional test named for it.**
- An advisory fault (`:notify`) answers with its Notification and
  changes nothing else: the test compares bindings, labels, label
  routes, overlays and peer addresses before and after. The fault
  matrix against `ldp4rd` checks the same, on its kernel routes too.
- **The fault matrix** (`docs/fault-matrix.md`) is generated from
  `docs/fault-matrix.json`: run a column's test as root with
  `LDP4R_MATRIX_DOC` set, never edit either by hand. Our receiver's
  column is required, and its test fails where `ldp4rd` differs from
  the RFC. FRR's column and the behaviours against FRR
  (`fault_matrix_frr_test.rb`, a released FRR) record what FRR does and
  hold it to nothing; the test fails only when the lab cannot be set
  up, or a reason in `FaultMatrix::NOT_RUN[:frr]` no longer holds.
  `LDP4R_MATRIX_ONLY=a,b` runs some of FRR's entries, and writes
  nothing. `test/unit/docs/fault_matrix_test.rb` holds the document to
  the catalog and to the JSON.
- The functional tier sends each Fault to our Lsr. An entry our
  receiver cannot be set up to meet yet is named in
  `test/functional/faults_test.rb`'s `NOT_REACHED`, with the reason.

## Rules for agents

The same rules hold in every protocol repository, word for word. What
this repository adds follows them.

- Work on a branch named `claude/<short-topic>`. Never push to master,
  nor to a long `develop-` branch.
- Do not stack a pull request on another one's branch.
- One topic per pull request. Small diffs.
- Run the full unit suite before opening a pull request. All tests
  must pass.
- New behaviour needs a test. A fix needs a test that failed before it.
  **Check that the proof proved something:** break the code on
  purpose and see the test fail. Commit before you break it.
- Nothing is merged without the owner's explicit word.
- Larger work starts with a design in `docs/design/<topic>.md`, here
  or in routescope's, approved by the owner before any code.
- Update a branch by rebasing on the branch its pull request goes
  into, and pushing with `--force-with-lease`. Do not merge that
  branch into it.
- Cite the RFC section in a comment when you write wire format logic.
  Open the RFC and check the section against its text. Never cite from
  memory. The RFCs are in routescope's `specs/rfc/`, with their errata
  in `specs/errata/`.
- Measure rather than recall: counts, timings, what a router sends,
  what tcpdump prints. If a command can print it, do not write it from
  memory.
- Work out what the code was built to do before concluding it is
  wrong. Say "I do not know why this is like this" until you know.
- Do not delete or weaken a test to make a change pass.
- If you find a bug you are not fixing, list it in the pull request.
- Edit this file with the `Edit` tool, one passage at a time. A script
  that rewrote several passages at once corrupted bgp4r's (bgp4r
  #188); a scripted edit must check its result, not only its match.
- A plan that spans sessions goes in this file, under "Where the work
  is going", as phases with their status.
- Keep this file true in the pull request that makes it false.
- Nothing about routescope's cloud plans goes in this repository: not
  its documents, this file, branches, commits or pull requests. It is
  public.
- Write in plain, short sentences: code comments, documents, pull
  requests.

## Sharing ospflab with other sessions

Many sessions work on ospflab at once, each on its own topic. These
rules keep one from undoing another's work: rebuilding an image under a
lab, stopping a gate halfway, editing a lab's files. The reasons are in
routescope's `docs/design/shared-vm.md` (approved 2026-11-22).

1. **An image tagged `:latest` is master.** `~/routescope/tools/vm-update.sh`
   builds it from master, `vtep4r` included. To run a branch or
   a commit, build it under its own tag, `NAME:SHORTSHA`, with
   `~/routescope/tools/vm-build REPO REF --for PURPOSE`, and remove it with
   `--rm` when its runs are done (routescope `docs/vm-build.md`). Never
   build `NAME:latest` from a branch.
2. **The checkouts in `~` stay on main or master.** vm-update pulls them.
   Branch work happens in worktrees, never in `~/REPO`. Leave no change
   or untracked file there: every image built from that checkout is then
   marked edited, and a bundle's manifest says `+edited` (routescope #564).
3. **Do not edit `~/labs`.** To run a lab on another image or with other
   files, `routescope-labs fork LAB NAME` copies it to `~/labs/local/NAME`
   under a lab name of its own, so its containers do not collide with the
   original's. A compose lab's fork shares the one compose project, so it
   starts only when no other compose lab runs. Edit the copy, and
   `routescope-labs retire NAME` when done.
4. **Take the VM's lock around what disturbs others**,
   `~/routescope/tools/vm-lock` (routescope `docs/vm-lock.md`):
   - `exclusive` to restart Docker or routescope, or to stop or redeploy
     a lab you did not start. vm-update takes it itself.
   - `shared` for a gate or a scenario run.

   Run it as the VM's user, with `sudo` inside the command. It waits up
   to 15 minutes; when it gives up (exit 75), ask the user before trying
   again.
5. **A gate's containers have the names of routescope's copy of its
   lab**, `clab-LAB-NODE`. Until the gates run under a name of their own,
   stop routescope's copy through routescope before a gate, and start it
   again after, both under the lock.
6. **A lab run outside routescope** (one only on a branch, deployed by
   hand) is named in `~/vm-changes.md`, with the folder it came from.
7. **Each entry in `~/vm-changes.md` names the session** that made it.

On ospflab, the AppArmor profiles of FRR's `ospfd`, `bfdd` and `ldpd`
are loaded. Any AppArmor change, for `ldpd` too, needs the owner's
word.

## Where the work is going

The steps are in routescope's `docs/design/ldp.md`, "Work". Each is a
pull request with its tests.

| Step | Status |
| --- | --- |
| 1. The codec: PDU, messages, TLVs, FEC elements, TCP framing, `Validation`, the `to_hash` catalog, `docs/building-objects.md` | Merged, #1 |
| 2. `Session` and `Lsr` on a manual clock | Merged, #2 |
| 3. `Fault` and `Behaviour`, the functional tier | Merged, #2 |
| 4. `ldp4rd` and `ldp4r-cli`, the kernel's routes, `ldp4r capture`, the wire test with FRR | Merged, #2 |
| 5. `ldp4r-sim` and the fault matrix against `ldp4rd` | Merged, #2 |
| 6. MD5 and GTSM, then targeted sessions | Merged, #2 |
| 7. routescope: the integration, then its views | The image for it, `Dockerfile`; the integration in routescope, on its `claude/ldp-integration` |
| 8. ldp-lab and ldp-frr; the PE–P–PE test | The labs in routescope, on its `claude/ldp-labs`; the PE–P–PE test and its gap hook on `claude/ldp-pe-p-pe` |
| 9. FRR's column of the fault matrix, and the behaviours against it | On `claude/ldp-frr-matrix` |

Later, each with its own design: the L3VPN over LDP lab; SR and LDP,
coexistence then interworking (RFC 8661); LDP-IGP synchronization
(RFC 5443); IPv6 (RFC 7552); graceful restart (RFC 3478); mLDP.
