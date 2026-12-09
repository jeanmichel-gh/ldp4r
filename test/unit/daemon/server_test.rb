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

require 'test/unit'
require 'stringio'
require 'tmpdir'
require 'socket'
require 'ldp/daemon/server'

# What ldp4rd refuses before it touches a route or opens a socket: no
# root needed. Starting for real is test/interop/daemon_test.rb.
class Server_Test < Test::Unit::TestCase
  include LDP::Daemon

  def run_server(argv, platform: 32_000)
    out = StringIO.new
    err = StringIO.new
    Dir.mktmpdir do |d|
      File.write("#{d}/pl", "#{platform}\n") if platform
      argv = argv.map { _1.sub('FILE', "#{d}/r.yml") }
      File.write("#{d}/r.yml", "lsr_id: 10.0.0.1\n")
      status = Server.new(out, err).start(argv, {}, stop: Queue.new.tap { _1 << :stop }, platform_labels: "#{d}/pl")
      return [status, out.string, err.string]
    end
  end

  def test_help_version_and_a_file_needed
    assert_equal 0, run_server(%w[-h])[0]
    assert_equal [0, "#{LDP::VERSION}\n"], run_server(%w[-v])[0, 2]
    status, _, err = run_server([])
    assert_equal 1, status
    assert_match(/Usage: ldp4rd -f FILE/, err)
  end

  # routescope docs/design/ldp.md: the lock is the namespace's, and a
  # second writer of protocol 193 stops before touching a route.
  def test_the_namespace_lock_held
    held = UNIXServer.new(Server::LOCK)
    status, _, err = run_server(%w[-f FILE])
    assert_equal 1, status
    assert_match(/protocol 193 \(ldp\) already has a writer in this network namespace/, err)
  ensure
    held&.close
  end

  def test_platform_labels_below_the_block
    status, _, err = run_server(%w[-f FILE], platform: 0)
    assert_equal 1, status
    assert_match(/net.mpls.platform_labels is 0; the label block 24000-31999 needs at least 32000/, err)
  end

  def test_mpls_not_loaded
    status, _, err = run_server(%w[-f FILE], platform: nil)
    assert_equal 1, status
    assert_match(/the kernel's MPLS \(mpls_router\) is not loaded/, err)
  end

  def test_a_bad_file
    status, _, err = run_server(%w[-f /nonexistent/r.yml])
    assert_equal 1, status
    assert_match(/ldp4rd: No such file/, err)
  end

  # Each refusal lets go of the lock.
  def test_the_lock_is_let_go
    run_server(%w[-f FILE], platform: 0)
    assert_nothing_raised { UNIXServer.new(Server::LOCK).close }
  end
end
