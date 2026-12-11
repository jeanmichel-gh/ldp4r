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
require 'tmpdir'
require 'timeout'
require 'ldp4r'
require 'ldp/daemon/kernel'
require_relative '../../interop/gap_release'

# GapRelease, how the PE-P-PE test lets go of ldp4rd held in its gap:
# on every path, so a failed case never leaves ldp4rd blocked in the
# FIFO's open, nor its shutdown, nor the test's teardown, with it.
class GapRelease_Test < Test::Unit::TestCase
  P = '10.255.0.4/32'

  def held(dir)
    hold = LDP::Daemon::Kernel::GapHold.new(dir)
    File.mkfifo(File.join(dir, 'release'))
    t = Thread.new { hold.call(P) }
    Timeout.timeout(5) { Thread.pass until File.exist?(File.join(dir, 'held')) }
    sleep 0.05
    t
  end

  def test_a_held_change_is_let_go
    Dir.mktmpdir do |dir|
      t = held(dir)
      assert GapRelease.call(File.join(dir, 'release')), 'a reader was there'
      assert t.join(5), 'ldp4rd no longer held'
      assert_false File.exist?(File.join(dir, 'release')), 'the next change goes through'
      assert_false File.exist?(File.join(dir, 'held'))
    end
  end

  def test_nothing_held
    Dir.mktmpdir do |dir|
      File.mkfifo(File.join(dir, 'release'))
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      assert_false GapRelease.call(File.join(dir, 'release'), wait: 0.2), 'no reader'
      assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0, :<, 2, 'never blocked on a FIFO no one reads'
      assert_false File.exist?(File.join(dir, 'release'))
    end
  end

  def test_no_fifo
    Dir.mktmpdir { |dir| assert_nil GapRelease.call(File.join(dir, 'release')) }
  end
end
