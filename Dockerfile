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

# ldp4r in a container: ldp4rd, ldp4r-cli and ldp4r-sim, and Ruby for
# the one-line API clients routescope runs here.
#
#   docker build -t ldp4r:latest .
#   docker run --rm --network container:NODE --cap-add NET_ADMIN --cap-add NET_RAW \
#     -v $PWD/ldp4rd.yml:/etc/ldp4r/ldp4rd.yml ldp4r
#   docker run --rm --entrypoint ldp4r-sim -v $PWD/sim.yml:/etc/ldp4r/sim.yml ldp4r -f /etc/ldp4r/sim.yml
#
# ldp4rd runs in the network namespace of the router it labels
# (routescope docs/design/ldp.md, "The labs"). It writes label routes
# and overlays through netlink, so it needs CAP_NET_ADMIN, granted at
# run time; MD5 and GTSM need it too.
#
# The capture helper, ldp4r-capture, is the capture target:
#
#   docker build --target capture -t ldp4r-capture:latest .
#   docker run --rm --network container:NODE --cap-add NET_RAW ldp4r-capture capture -i eth1

ARG RUBY_VERSION=4.0
FROM ruby:${RUBY_VERSION}-slim AS base

LABEL org.opencontainers.image.title="ldp4r" \
      org.opencontainers.image.description="LDP in Ruby: a label switching router and an injector, for routing labs and protocol tests" \
      org.opencontainers.image.source="https://github.com/jeanmichel-gh/ldp4r" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

WORKDIR /app
COPY ldp4r.rb ldp4r.gemspec LICENSE.txt COPYING README.md ./
COPY ldp/ ldp/
COPY exe/ exe/
COPY docs/ docs/
ENV PATH=/app/exe:$PATH \
    RUBYLIB=/app \
    RUBYOPT=--disable-did_you_mean

# ---- tests: docker build --target test .
# The unit tier, as CI runs it, so an image that builds is one whose
# library passes.
FROM base AS test
RUN gem install --no-document test-unit
COPY test/ test/
RUN ruby test/run_unit.rb && ruby --enable-frozen-string-literal test/run_unit.rb

# ---- capture
# routescope's packet pane runs it as IMAGE capture -i IFACE, in the
# router's network namespace (docs/capture.md). Before runtime, so a
# build with no --target still ends at ldp4rd.
FROM base AS capture
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends tcpdump \
 && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["ldp4r"]
CMD ["capture", "-i", "eth0"]

# ---- runtime
# iproute2 to look at the label routes (ip -M route) and tcpdump at the
# wire; ping for a lab's scenarios.
FROM base AS runtime
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends iproute2 tcpdump iputils-ping \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /etc/ldp4r
ENTRYPOINT ["ldp4rd"]
CMD ["-f", "/etc/ldp4r/ldp4rd.yml"]
