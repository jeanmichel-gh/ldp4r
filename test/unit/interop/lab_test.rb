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
require_relative '../../interop/lab'

# Lab.open stops the lab whatever happens, a failing start too: the
# namespaces and FRR it made before the failure are cleaned up.
class Lab_Test < Test::Unit::TestCase
  # A lab whose commands are recorded, and whose second command fails.
  class Failing < Lab
    LABS = []

    attr_reader :ran, :cleanups

    def initialize(name)
      super
      @ran = []
      @cleanups = 0
      LABS << self
    end

    def sh(cmd)
      @ran << cmd
      raise "failed: #{cmd}" if cmd.include?('link set lo up')
    end

    def cleanup
      @cleanups += 1
    end
  end

  def setup
    @image = ENV.delete('LDP4R_FRR_IMAGE')
  end

  def teardown
    ENV['LDP4R_FRR_IMAGE'] = @image if @image
  end

  def test_a_failing_start_is_cleaned_up
    ran_block = false
    e = assert_raise(RuntimeError) { Failing.open('t1', ours: '10.88.0.3') { ran_block = true } }
    assert_match(/link set lo up/, e.message)
    refute ran_block, 'the block runs only after a start'
    lab = Failing::LABS.last
    assert_equal ['ip netns add ldp4r-t1-ours', 'ip -n ldp4r-t1-ours link set lo up'], lab.ran
    assert_equal 2, lab.cleanups, 'once as start begins, once in stop'
  end
end
