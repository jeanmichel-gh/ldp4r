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

# Lets go of ldp4rd held in its gap (Kernel::GapHold, docs/daemon.md),
# on every path of the PE-P-PE test, a failed case's too. Held, ldp4rd
# is blocked opening the FIFO for reading until a writer opens it; its
# shutdown on TERM goes through the same core, so removing the FIFO
# alone left it blocked for good, and the test's teardown waiting on it.
module GapRelease
  # Writes to the FIFO +release+, then removes it so the next change goes
  # through. The open does not block: with no reader it fails (ENXIO), and
  # is tried again for +wait+ seconds, since ldp4rd writes held just
  # before it opens. true when a reader took it, false when none came,
  # nil when there is no FIFO.
  def self.call(release, wait: 1.0)
    return nil unless File.pipe?(release)

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + wait
    begin
      loop do
        File.open(release, File::WRONLY | File::NONBLOCK) { _1.write("go\n") }
        return true
      rescue Errno::ENXIO
        return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

        sleep 0.01
      end
    ensure
      File.unlink(release) if File.exist?(release)
    end
  end
end
