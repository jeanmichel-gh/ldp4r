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
require 'ldp4r'
require 'stringio'
require 'ldp/capture/pcap'
require_relative '../../support/frames'

class Pcap_Test < Test::Unit::TestCase
  include LDP

  def test_records
    r = Capture::Pcap.new(StringIO.new(Frames.pcap(['ab'.b, 'cde'.b])))
    assert_equal 1, r.link
    recs = r.each.to_a
    assert_equal %w[ab cde], recs.map(&:data)
    assert_equal 1_765_000_001, recs.last.time.to_i
  end

  def test_not_a_pcap
    assert_raise(Capture::Pcap::Error) { Capture::Pcap.new(StringIO.new('x' * 24)) }
    assert_raise(Capture::Pcap::Error) { Capture::Pcap.new(StringIO.new('')) }
  end

  def test_a_record_cut_short_ends_the_stream
    assert_nil Capture::Pcap.new(StringIO.new(Frames.pcap(['abcd'.b])[0..-2])).next
  end
end
