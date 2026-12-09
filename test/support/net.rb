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

# Lsrs joined in memory, for tests on a manual clock. Each link joins
# interfaces of two Lsrs: a Hello out of one is heard on the others of
# the same link. A connection is a pair of addresses; what one side
# sends, the other receives at once. Nothing is lost or reordered
# unless a test holds it back.
class TestNet
  attr_reader :now, :log, :lsrs

  def initialize
    @now = 0.0
    @lsrs = {}
    # [lsr name, interface] => link name
    @links = {}
    # lsr name => { peer address => [peer lsr name, our address] }
    @conns = Hash.new { |h, k| h[k] = {} }
    @log = []
    @queue = []
    @hold = nil
  end

  def add(name, lsr)
    @lsrs[name] = lsr
  end

  def link(link, *ends)
    ends.each { |name, iface| @links[[name, iface]] = link }
  end

  def address_of(name)
    @lsrs.fetch(name).transport_address
  end

  def name_at(address)
    @lsrs.find { |_, l| l.transport_address == address }&.first
  end

  # A block that answers true for [from, action] holds that action back:
  # it is kept in held instead of being delivered.
  def hold(&block)
    @hold = block
  end

  def held
    @held ||= []
  end

  def release_held
    acts = held.dup
    held.clear
    acts.each { |from, act| deliver(from, act) }
    drain
  end

  def start
    @lsrs.each { |name, l| enqueue(name, l.start(@now)) }
    drain
  end

  # Run the clock to time t, timer by timer.
  def run_until(t)
    loop do
      due = @lsrs.values.filter_map(&:next_due).min
      break if due.nil? || due > t

      @now = [due, @now].max
      @lsrs.each { |name, l| enqueue(name, l.tick(@now)) if l.next_due && l.next_due <= @now }
      drain
    end
    @now = t
  end

  def call(name)
    enqueue(name, yield(@lsrs.fetch(name), @now))
    drain
  end

  def events(kind = nil)
    @log.select { |_, a| a.is_a?(LDP::Lsr::Event) && (kind.nil? || a.kind == kind) }.map { |n, a| [n, a.data] }
  end

  def sent(from = nil)
    @log.select { |n, a| a.is_a?(LDP::Lsr::Send) && (from.nil? || n == from) }
  end

  # Unplug a connection: both ends see it close.
  def cut(a, b)
    addr_a = address_of(a)
    addr_b = address_of(b)
    @conns[a].delete(addr_b)
    @conns[b].delete(addr_a)
    enqueue(a, @lsrs[a].closed(addr_b, @now))
    enqueue(b, @lsrs[b].closed(addr_a, @now))
    drain
  end

  private

  def enqueue(name, actions)
    actions.each { @queue << [name, _1] }
  end

  def drain
    until @queue.empty?
      from, act = @queue.shift
      @log << [from, act]
      if @hold&.call(from, act)
        held << [from, act]
        next
      end
      deliver(from, act)
    end
  end

  def deliver(from, act)
    lsr = @lsrs[from]
    case act
    when LDP::Lsr::SendHello
      link = @links[[from, act.interface]] or return
      @links.each do |(name, iface), l|
        next if l != link || name == from

        source = lsr.interfaces[act.interface]
        enqueue(name, @lsrs[name].receive_hello(iface, source, act.pdu.encode, @now))
      end
    when LDP::Lsr::SendTargetedHello
      # Routed to whichever LSR has that transport address, from ours.
      to = name_at(act.address) or return
      enqueue(to, @lsrs[to].receive_hello(nil, lsr.transport_address, act.pdu.encode, @now))
    when LDP::Lsr::Connect
      to = name_at(act.address)
      if to.nil?
        enqueue(from, lsr.closed(act.address, @now))
        return
      end
      @conns[from][act.address] = to
      @conns[to][lsr.transport_address] = from
      enqueue(to, @lsrs[to].accepted(lsr.transport_address, @now))
      enqueue(from, lsr.connected(act.address, @now))
    when LDP::Lsr::Send
      to = @conns[from][act.address] or return
      enqueue(to, @lsrs[to].receive(lsr.transport_address, act.pdu.encode, @now))
    when LDP::Lsr::Close
      to = @conns[from].delete(act.address) or return
      @conns[to].delete(lsr.transport_address)
      enqueue(to, @lsrs[to].closed(lsr.transport_address, @now))
    end
  end
end
