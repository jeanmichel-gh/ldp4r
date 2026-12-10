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

require 'socket'
require 'ldp/version'
require 'ldp/logging'
require 'ldp/runtime/clock'
require 'ldp/daemon/config'
require 'ldp/daemon/core'
require 'ldp/daemon/netlink'
require 'ldp/daemon/io'
require 'ldp/daemon/runner'
require 'ldp/daemon/api'

module LDP
  module Daemon
    # The ldp4rd program. In this order, so nothing touches a route
    # before it is safe to (routescope docs/design/ldp.md):
    #
    # 1. the file, checked;
    # 2. the namespace's lock: the abstract socket \0ldp4r-proto-193,
    #    which the kernel scopes to the network namespace. Refused when
    #    held: another ldp4rd, or another writer of protocol 193;
    # 3. net.mpls.platform_labels, which must take the label block;
    # 4. the API socket;
    # 5. the core: protocol 193's leftovers cleared, the kernel's routes
    #    read, discovery started; then the sockets and the route monitor.
    #
    # On INT or TERM it closes every session, which takes its routes out
    # of the kernel, and exits.
    class Server
      USAGE = <<~TEXT
        Usage: ldp4rd -f FILE [-s NAME] [--log FILE] [-d] [-v] [-h]

          -f, --file FILE     the router's file (ldp/daemon/config.rb)
          -s, --socket NAME   the API socket (default: the file's, else $LDP4R_SOCKET,
                              else @ldp4rd; @ is the abstract namespace)
              --log FILE      where to log; - is standard output, the default
          -d, --debug         log at debug
          -v, --version       the version
          -h, --help          this help

        One ldp4rd per network namespace, and no other writer of protocol 193
        (ldp) beside it: a second one finds the namespace's lock held and exits
        with status 1, before touching a route.
      TEXT

      LOCK = "\0ldp4r-proto-193"
      PLATFORM_LABELS = '/proc/sys/net/mpls/platform_labels'

      def initialize(out = $stdout, err = $stderr)
        @out = out
        @err = err
      end

      # Runs until a signal, or until stop is pushed on the queue a test
      # gives; answers the exit status. platform_labels: where to read it,
      # for a test.
      def start(argv, env = ENV, stop: nil, platform_labels: PLATFORM_LABELS)
        opts = parse(argv)
        return usage(0) if opts[:help]
        if opts[:version]
          @out.puts LDP::VERSION
          return 0
        end
        return usage(1) if opts[:error] || opts[:file].nil?

        config = Config.load(opts[:file])
        lock = take_lock or return 1
        config.check_platform_labels(read_platform_labels(platform_labels))
        name = opts[:socket] || (config.socket unless config.socket == Config::DEFAULT_SOCKET) || env['LDP4R_SOCKET']
        path = Config.socket_path(name.nil? || name.empty? ? Config::DEFAULT_SOCKET : name)
        logger = Logging.to_io(opts[:log] || '-', level: opts[:debug] ? :debug : :info)
        api = Api.new(nil, path: path, logger: logger)
        begin
          api.start
        rescue Api::InUse => e
          @err.puts "ldp4rd: #{e.message}"
          return 1
        end
        netlink = Netlink.new
        hold = Kernel::GapHold.from_env(env)
        logger.call(:warn, "test hook: overlay changes held in #{env[Kernel::GapHold::ENV_NAME]}") if hold
        core = Core.new(config: config, netlink: netlink, clock: Runtime::MonotonicClock.new, gap_hook: hold)
        logs = log_events(core.events, logger)
        runner = nil
        io = Io.new(interfaces: config.interfaces, transport_address: config.transport_address,
                    push: ->(item) { runner.push(item) }, logger: logger,
                    targeted: !config.targeted.empty? || config.accept_targeted)
        runner = Runner.new(core: core, io: io, routes: -> { netlink.igp_routes }, logger: logger)
        api.runner = runner
        warn_mpls_input(config, logger)
        acts = core.start
        route_events, more = subscribe_and_dump(core, netlink)
        acts += more
        io.start
        io.act(acts)
        runner.start
        monitor = watch_routes(runner, route_events, logger)
        logger.call(:info, "ldp4rd #{LDP::VERSION} #{config.lsr_id} answers on #{api.shown_path}; " \
                           "labels #{config.labels.first}-#{config.labels.last}")
        stop ? stop.pop : wait_for_signals
        logger.call(:info, 'ldp4rd stopping')
        0
      rescue Config::Error, Kernel::Error, SystemCallError, ArgumentError => e
        @err.puts "ldp4rd: #{e.message}"
        1
      ensure
        monitor&.kill
        route_events&.close unless route_events&.closed?
        runner&.stop
        api&.stop
        io&.close
        flush_logs(logs)
        netlink&.close
        lock&.close
      end

      private

      def take_lock
        UNIXServer.new(LOCK)
      rescue Errno::EADDRINUSE
        @err.puts 'ldp4rd: protocol 193 (ldp) already has a writer in this network namespace ' \
                  '(the lock @ldp4r-proto-193 is held); this one exits'
        nil
      end

      def read_platform_labels(path)
        Integer(File.read(path))
      rescue Errno::ENOENT
        raise Config::Error, "#{path} is missing: the kernel's MPLS (mpls_router) is not loaded"
      end

      # A labelled packet is dropped on an interface whose
      # net.mpls.conf.IF.input is 0. ldp4rd does not set it: it says so.
      def warn_mpls_input(config, logger)
        config.interfaces.each_key do |name|
          v = File.read("/proc/sys/net/mpls/conf/#{name}/input").to_i
          logger.call(:warn, "net.mpls.conf.#{name}.input is 0: labelled packets arriving on #{name} are dropped") if v.zero?
        rescue SystemCallError
          logger.call(:warn, "net.mpls.conf.#{name}.input cannot be read")
        end
      end

      # Subscribes to route events, then reads the routes: a change
      # between the two comes as an event, not lost.
      def subscribe_and_dump(core, netlink, monitor: -> { Netlink.monitor })
        sock = monitor.call
        [sock, core.update_routes(netlink.igp_routes)]
      end

      # Each route event asks the Runner to read the routes again. When
      # the kernel drops events (ENOBUFS), so does a read. Any other
      # error ends the watch, with a log line.
      def watch_routes(runner, sock, logger)
        Thread.new do
          loop do
            begin
              sock.recv(1 << 16)
            rescue Errno::ENOBUFS => e
              logger.call(:warn, "route events lost (#{e.message}): the routes are read again")
            end
            runner.push([:routes])
          end
        rescue IOError, SystemCallError => e
          logger.call(:error, "route events stopped: #{e.message}; ldp4rd no longer follows the IGP") unless sock.closed?
        ensure
          sock.close unless sock.closed?
        end
      end

      # Every event, as a log line, from a thread of its own.
      def log_events(events, logger)
        sub = events.subscribe
        Thread.new do
          loop { sub.take(1.0).each { |e| logger.call(e.level, "#{e.kind}: #{e.message}") } }
        end
      end

      # The last events, written before the logging thread goes.
      def flush_logs(thread)
        thread&.join(0.2)
        thread&.kill
      end

      def wait_for_signals
        r, w = IO.pipe
        %w[INT TERM].each do |sig|
          Signal.trap(sig) do
            w.write_nonblock('x')
          rescue IOError, SystemCallError
            nil
          end
        end
        r.read(1)
      end

      def usage(status)
        (status.zero? ? @out : @err).print USAGE
        status
      end

      def parse(argv)
        opts = {}
        i = 0
        while i < argv.size
          case argv[i]
          when '-f', '--file' then opts[:file] = value(argv, i += 1, opts)
          when '-s', '--socket' then opts[:socket] = value(argv, i += 1, opts)
          when '--log' then opts[:log] = value(argv, i += 1, opts)
          when '-d', '--debug' then opts[:debug] = true
          when '-v', '--version' then opts[:version] = true
          when '-h', '--help' then opts[:help] = true
          else opts[:error] = true
          end
          i += 1
        end
        opts
      end

      def value(argv, i, opts)
        argv[i] || (opts[:error] = true) && nil
      end
    end
  end
end
