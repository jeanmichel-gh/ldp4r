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
require 'ldp/sim/server'

# The program's options; test/functional/sim_test.rb runs it.
class SimServer_Test < Test::Unit::TestCase
  include LDP

  def run_server(argv)
    out = StringIO.new
    err = StringIO.new
    [Sim::Server.new(out, err).start(argv), out.string, err.string]
  end

  def test_version_and_help
    assert_equal [0, "#{LDP::VERSION}\n"], run_server(%w[-v]).first(2)
    status, out, = run_server(%w[-h])
    assert_equal 0, status
    assert_match(/Usage: ldp4r-sim/, out)
  end

  def test_bad_options
    status, _, err = run_server(%w[--colour])
    assert_equal 1, status
    assert_match(/Usage/, err)
    assert_equal 1, run_server(%w[-f]).first
  end

  def test_a_bad_file_or_api
    status, _, err = run_server(%w[-f /nonexistent/sim.yml])
    assert_equal 1, status
    assert_match(/ldp4r-sim: .*No such file/, err)
    assert_match(/write it as HOST:PORT/, run_server(%w[--api x --log /dev/null])[2])
  end
end
