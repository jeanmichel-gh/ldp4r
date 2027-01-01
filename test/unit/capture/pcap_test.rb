#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of LDP4R.
# SPDX-License-Identifier: BSD-2-Clause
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
