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
require 'ldp/logging'

class Logging_Test < Test::Unit::TestCase
  def test_lines_from_the_level_up
    out = StringIO.new
    log = LDP::Logging.to_io(out, level: :info, clock: LDP::Runtime::ManualClock.new)
    log.call(:debug, 'hidden')
    log.call(:warn, 'shown')
    assert_match(/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z WARN shown\n\z/, out.string)
  end

  def test_an_unknown_level
    assert_raise(ArgumentError) { LDP::Logging.to_io(StringIO.new, level: :loud) }
  end

  def test_null
    assert_nil LDP::Logging.null.call(:error, 'x')
  end
end
