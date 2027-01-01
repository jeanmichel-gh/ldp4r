#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of LDP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'ldp4r'
require 'ldp/runtime/clock'
require 'ldp/daemon/core'

# TestNet calls an Lsr with the time; Core reads its clock. This sets
# the clock, then calls the core.
class CoreAsLsr
  def initialize(core, clock)
    @core = core
    @clock = clock
  end

  def transport_address = @core.lsr.transport_address
  def interfaces = @core.lsr.interfaces
  def next_due = @core.next_due
  def start(t) = at(t) { @core.start }
  def tick(t) = at(t) { @core.tick }
  def receive_hello(i, s, o, t, ttl: nil) = at(t) { @core.receive_hello(i, s, o, ttl: ttl) }
  def connected(a, t) = at(t) { @core.connected(a) }
  def accepted(a, t) = at(t) { @core.accepted(a) }
  def receive(a, o, t) = at(t) { @core.receive(a, o) }
  def closed(a, t) = at(t) { @core.closed(a) }

  private

  def at(t)
    @clock.set(t) if t > @clock.now
    yield
  end
end
