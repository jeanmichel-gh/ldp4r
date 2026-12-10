# ldp4r

LDP in Ruby (RFC 5036): a library to build, parse and check LDP
messages, valid or not, for routing labs and protocol tests. On it come
the label switching router `ldp4rd`, its client `ldp4r-cli`, the
injector `ldp4r-sim` and `ldp4r capture`, which dissects LDP for
routescope's packet pane.

IPv4 first. The design is routescope's `docs/design/ldp.md`, approved
2026-12-08. It is built to routescope's
`docs/design/protocol-conventions.md`.

## The image

`Dockerfile` builds the images routescope's labs run: `ldp4r`, with
`ldp4rd`, `ldp4r-cli` and `ldp4r-sim`, and its `capture` target,
`ldp4r-capture`. Its `test` target runs the unit tier.

```sh
docker build -t ldp4r .
docker build --target capture -t ldp4r-capture .
docker build --target test .
```

ldp4rd runs in the network namespace of the router it labels, with
`CAP_NET_ADMIN` for its label routes:

```sh
docker run --rm --network container:NODE --cap-add NET_ADMIN --cap-add NET_RAW \
  -v $PWD/ldp4rd.yml:/etc/ldp4r/ldp4rd.yml ldp4r
```
