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

require 'ldp/pdu'
require 'ldp/validation'

module LDP
  # Whole PDUs out of a TCP stream. LDP has no alignment and no marker
  # (RFC 5036 3.1); each PDU starts with its Version and PDU Length, so a
  # PDU ends 4 + PDU Length octets after it starts.
  #
  #   framer = Framer.new
  #   framer << octets    # => [PDU, ...] each PDU completed
  #
  # A PDU Length past the session's maximum (4096 before it is
  # negotiated, 3.1), or under 14 (3.5.1.2.1), is a
  # finding, not an exception: the framer answers it in the list, as a
  # Validation::Finding, and stops, since a TCP stream has no way to find
  # the next PDU (3.5.1.2.1 makes Bad PDU Length fatal). What it holds
  # stays in pending.
  class Framer
    DEFAULT_MAX = 4096

    attr_accessor :max
    attr_reader :finding, :pending

    def initialize(max: DEFAULT_MAX)
      @max = max
      @pending = String.new
      @finding = nil
    end

    # True once a bad PDU Length stopped it.
    def stopped?
      !@finding.nil?
    end

    # Every PDU the octets complete, each checked against max as it is
    # now.
    def <<(octets)
      feed(octets)
      out = []
      while (item = shift)
        out << item
        break if item.is_a?(Validation::Finding)
      end
      out
    end

    # Takes octets without framing them yet: shift frames one at a time,
    # so a caller can change max between two PDUs of one read, as a
    # session does once its Initialization is negotiated (3.5.3).
    def feed(octets)
      @pending << octets.b unless stopped?
      self
    end

    # The next whole PDU, the finding that stopped the framer, or nil.
    def shift
      return nil if stopped? || @pending.bytesize < 4

      len = @pending.byteslice(2, 2).unpack1('n')
      if len > @max || len < PDU::MIN_LENGTH
        why = len < PDU::MIN_LENGTH ? "under #{PDU::MIN_LENGTH}" : "over the maximum #{@max}"
        return @finding = Validation.finding(:bad_pdu_length, "PDU Length #{len}, #{why}")
      end
      return nil if @pending.bytesize < 4 + len

      pdu = PDU.new(@pending.byteslice(0, 4 + len))
      @pending = @pending.byteslice((4 + len)..)
      pdu
    end
  end
end
