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
require 'ldp/logging'
require 'ldp/runtime/clock'
require 'ldp/daemon/io'
require 'ldp/daemon/runner'
require 'ldp/sim/config'
require 'ldp/sim/injector'
require 'ldp/sim/http'

module LDP
  module Sim
    # The ldp4r-sim program: starts the injector on its Runner and the
    # HTTP API, and runs until INT or TERM. LDP's sockets open only when
    # a peer starts, so it can run beside an ldp4rd on other addresses.
    class Server
      USAGE = <<~TEXT
        Usage: ldp4r-sim [-f FILE] [--api HOST:PORT] [--log FILE] [-d] [-v] [-h]

          -f, --file FILE     the configuration: api
              --api ADDR      the HTTP API, HOST:PORT or PORT (default 127.0.0.1:8080)
              --log FILE      where to log; - is standard output, the default
          -d, --debug         log at debug
          -v, --version       the version
          -h, --help          this help
      TEXT

      def initialize(out = $stdout, err = $stderr)
        @out = out
        @err = err
      end

      # Runs until a signal, or until stop is pushed on the queue a test
      # gives; answers the exit status. on_start: called with the HTTP
      # API once it listens. port: LDP's port; device: whether the
      # peer's UDP sockets bind to their interface (Io's), for the
      # unprivileged test.
      def start(argv, stop: nil, port: PDU::PORT, device: true, on_start: nil)
        opts = parse(argv)
        return usage(0) if opts[:help]
        if opts[:version]
          @out.puts LDP::VERSION
          return 0
        end
        return usage(1) if opts[:error]

        config = opts[:file] ? Config.load(opts[:file]) : Config.new
        addr = Http.address(opts[:api] || config.api)
        logger = Logging.to_io(opts[:log] || '-', level: opts[:debug] ? :debug : :info)
        runner = nil
        make_io = lambda do |**o|
          Daemon::Io.new(**o, logger: logger, port: port, device: device)
        end
        injector = Injector.new(clock: Runtime::MonotonicClock.new, make_io: make_io,
                                push: ->(job) { runner.push(job) })
        runner = Daemon::Runner.new(core: injector, io: injector.sockets, logger: logger).start
        http = Http.new(injector, bind: addr[:bind], port: addr[:port], logger: logger,
                                  on_loop: ->(&b) { runner.on_loop(&b) }).start
        logger.call(:info, "ldp4r-sim #{LDP::VERSION}: API on http://#{addr[:bind]}:#{http.port}")
        on_start&.call(http)
        stop ? stop.pop : wait_for_signal
        logger.call(:info, 'ldp4r-sim stopping')
        runner.on_loop { injector.act('stop', {}) }
        0
      rescue Config::Error, ArgumentError, SystemCallError => e
        @err.puts "ldp4r-sim: #{e.message}"
        1
      ensure
        http&.stop
        runner&.stop
        injector&.io&.close
      end

      private

      def wait_for_signal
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
          when '--api' then opts[:api] = value(argv, i += 1, opts)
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
