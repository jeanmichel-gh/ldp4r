#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of LDP4R.
# SPDX-License-Identifier: BSD-2-Clause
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
