#--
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
#++

require 'ldp4r'
require 'ldp/runtime/clock'
require 'ldp/sim/injector'

# ldp4r-sim's injector beside an LDP::Lsr, the target, in memory on a
# manual clock: what the injector's Io would carry, carried by hand.
# The injector is the active side: its transport address is higher.
class SimNet
  SIM_ID = '10.0.0.9'
  SIM_IF = '10.1.0.9'
  TARGET_ID = '10.0.0.1'
  TARGET_IF = '10.1.0.1'

  # Stands for the Io the injector makes: keeps what it was told.
  class FakeIo
    attr_reader :acts, :options
    attr_accessor :started, :closed

    def initialize(**options) = (@options = options; @acts = [])
    def start = (@started = true; self)
    def close = @closed = true
    def act(actions) = @acts.concat(actions)
    def adopt(*) = nil
    def current?(*) = true
    def drop(*) = nil
  end

  attr_reader :clock, :sim, :target, :ios, :to_target, :ttls, :secures

  def initialize(target_options: {})
    @clock = LDP::Runtime::ManualClock.new
    @ios = []
    @sim = LDP::Sim::Injector.new(clock: @clock, make_io: ->(**o) { FakeIo.new(**o).tap { @ios << _1 } })
    @target = LDP::Lsr.new(lsr_id: TARGET_ID, interfaces: { 'e0' => TARGET_IF }, **target_options)
    # Every PDU the target read, decoded, and the Hellos.
    @to_target = []
    @hellos_to_target = []
    @queue = []
    # [time, TTL] the injector set on its session, and its Secures.
    @ttls = []
    @secures = []
  end

  def io = @ios.last
  def now = @clock.now

  def start_peer(body = {})
    target_out(@target.start(now))
    answer = @sim.act('peer', { 'interface' => 'e0', 'address' => SIM_IF, 'lsr_id' => SIM_ID }.merge(body))
    drain
    answer
  end

  def act(action, body = {})
    answer = @sim.act(action, body)
    drain
    answer
  end

  # Runs both to time t, timer by timer.
  def run_until(t)
    loop do
      due = [@sim.next_due, @target.next_due].compact.min
      break if due.nil? || due > t

      @clock.set([due, now].max)
      sim_out(@sim.tick) if @sim.next_due && @sim.next_due <= now
      target_out(@target.tick(now)) if @target.next_due && @target.next_due <= now
      drain
    end
    @clock.set(t)
    drain
  end

  def operational?
    @target.sessions.values.any?(&:operational?)
  end

  # What the target sent the injector, its Notifications' statuses.
  def notifications = @sim.received[:notifications].map { _1[:status] }

  def hellos_to_target = @hellos_to_target

  private

  def sim_out(actions)
    @queue.concat(actions.map { [:sim, _1] })
  end

  def target_out(actions)
    @queue.concat(actions.map { [:target, _1] })
  end

  def drain
    sim_out(io.acts.shift(io.acts.size)) if io
    until @queue.empty?
      from, a = @queue.shift
      from == :sim ? from_sim(a) : from_target(a)
      sim_out(io.acts.shift(io.acts.size)) if io
    end
  end

  def from_sim(a)
    case a
    when LDP::Lsr::SendHello then hello(a.pdu.encode, 1)
    when LDP::Daemon::Io::RawHello then hello(a.octets, a.ttl)
    when LDP::Lsr::Connect
      target_out(@target.accepted(SIM_ID, now))
      sim_out(@sim.connected(a.address))
    when LDP::Lsr::Send then deliver(a.pdu.encode)
    when LDP::Daemon::Io::Raw then deliver(a.octets)
    when LDP::Lsr::Close
      @framer = nil
      target_out(@target.closed(SIM_ID, now))
    when LDP::Daemon::Io::Probe then probe(a)
    when LDP::Daemon::Io::SetTtl then @ttls << [now, a.ttl]
    when LDP::Lsr::Secure then @secures << a
    end
  end

  # A connection of its own from a.source: what the target answers on
  # it goes back to the injector's probe_read.
  def probe(a)
    answers = @target.accepted(a.source, now) + @target.receive(a.source, a.octets, now)
    back = answers.select { _1.is_a?(LDP::Lsr::Send) && _1.address == a.source }.map { _1.pdu.encode }.join
    target_out(answers.reject { _1.is_a?(LDP::Lsr::Send) && _1.address == a.source })
    target_out(@target.closed(a.source, now))
    @sim.probe_read(a.address, back, closed: true)
  end

  def hello(octets, ttl)
    @hellos_to_target << [octets, ttl]
    target_out(@target.receive_hello('e0', SIM_IF, octets, now, ttl: ttl))
  end

  def deliver(octets)
    @framer ||= LDP::Framer.new
    (@framer << octets).each { @to_target << _1 if _1.is_a?(LDP::PDU) }
    target_out(@target.receive(SIM_ID, octets, now))
  end

  def from_target(a)
    case a
    when LDP::Lsr::SendHello then sim_out(@sim.receive_hello('e0', TARGET_IF, a.pdu.encode, ttl: 1))
    when LDP::Lsr::Send then sim_out(@sim.receive(TARGET_ID, a.pdu.encode))
    when LDP::Lsr::Close
      @framer = nil
      sim_out(@sim.closed(TARGET_ID))
    end
  end
end
