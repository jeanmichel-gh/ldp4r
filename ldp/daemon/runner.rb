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

require 'ldp/daemon/core'

module LDP
  module Daemon
    # ldp4rd's one thread: it owns the Core, so no lock guards the
    # protocol state (CLAUDE.md, "One thread owns the protocol state").
    # Socket threads, the route monitor and the API only push work here.
    # The loop waits on its queue until the Lsr's next timer, never
    # sleeps, then runs what came and what is due. As bfd4r's Runner.
    class Runner
      attr_reader :core, :clock

      # io: the sockets (Io), or anything that answers act, adopt,
      # current? and drop. routes: a callable answering the kernel's
      # routes as Lsr::Route, called again on each :routes. logger:
      # (level, message), for a job that raised.
      def initialize(core:, io:, routes: -> { [] }, logger: ->(_l, _m) {})
        @log = logger
        @core = core
        @io = io
        @routes = routes
        @clock = core.clock
        @queue = Thread::Queue.new
        @thread = nil
      end

      def push(item) = @queue.push(item)

      def start
        @thread = Thread.new { run }
        self
      end

      # Closes every session, so peers hear a Shutdown and the kernel
      # loses our routes, then stops the loop.
      def stop
        on_loop { |c| act(c.clear_neighbor) } if running?
        @queue.push([:stop])
        @thread&.join(2) || @thread&.kill
        @thread = nil
        self
      end

      def running? = @thread&.alive? || false

      # Runs the block on the loop with the Core; answers its value or
      # raises what it raised.
      def on_loop(&block)
        return block.call(@core) if @thread.nil? || Thread.current == @thread

        reply = Thread::Queue.new
        @queue.push([:call, block, reply])
        ok, value = reply.pop
        ok ? value : raise(value)
      end

      def act(actions) = @io.act(actions)

      private

      def run
        loop do
          due = @core.next_due
          wait = due ? (due - @clock.now).clamp(0, 1.0) : 1.0
          job = @queue.pop(timeout: wait)
          while job
            return if job[0] == :stop

            guard(job) { work(job) }
            job = @queue.empty? ? nil : @queue.pop
          end
          # One dump for a burst of route changes.
          if @routes_changed
            @routes_changed = false
            guard([:routes]) { act(@core.update_routes(@routes.call)) }
          end
          guard([:tick]) { act(@core.tick) } if @core.next_due && @core.next_due <= @clock.now
        end
      end

      # The one thread owns the protocol: a job that raises is logged, and
      # the loop goes on with the next.
      def guard(job)
        yield
      rescue StandardError => e
        what = case job[0]
               when :hello then "hello from #{job[2]} on #{job[1]}"
               when :connected, :accepted, :failed, :bytes, :closed then "#{job[0]} #{job[1]}"
               else job[0].to_s
               end
        @log.call(:error, "#{what}: #{e.class}: #{e.message}")
      end

      def work(job)
        case job[0]
        when :hello then act(@core.receive_hello(job[1], job[2], job[3], ttl: job[4]))
        when :connected
          @io.adopt(job[1], job[2])
          act(@core.connected(job[1]))
        when :accepted
          # Who owns the address first: a second connection from a peer
          # that holds one is closed, and the held one stays adopted.
          if @core.respond_to?(:duplicate?) && @core.duplicate?(job[1])
            @io.refuse(job[2])
            return
          end

          @io.adopt(job[1], job[2])
          act(@core.accepted(job[1]))
        when :failed then act(@core.closed(job[1]))
        when :bytes then act(@core.receive(job[1], job[2])) if @io.current?(job[1], job[3])
        when :closed
          return unless @io.current?(job[1], job[2])

          @io.drop(job[1])
          act(@core.closed(job[1]))
        when :routes then @routes_changed = true
        when :call
          _, block, reply = job
          begin
            reply.push([true, block.call(@core)])
          rescue StandardError => e
            reply.push([false, e])
          end
        end
      end
    end
  end
end
