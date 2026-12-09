# ldp4r

LDP in Ruby (RFC 5036): a library to build, parse and check LDP
messages, valid or not, for routing labs and protocol tests. On it come
the label switching router `ldp4rd`, its client `ldp4r-cli`, the
injector `ldp4r-sim` and `ldp4r capture`, which dissects LDP for
routescope's packet pane.

IPv4 first. The design is routescope's `docs/design/ldp.md`, approved
2026-12-08. It is built to routescope's
`docs/design/protocol-conventions.md`.
