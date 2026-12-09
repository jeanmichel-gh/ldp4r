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

require 'ldp/tlv'

module LDP
  class TLV
    # The Hop Count TLV, RFC 5036 3.4.4: one octet, 0 for unknown.
    class HopCount < TLV
      register 0x0103, :hop_count, 'Hop Count'
      FIELDS = { hop_count: [0, 0xff] }.freeze
      SCALAR = :hop_count

      attr_reader :hop_count

      private

      def decode(value)
        value.bytesize == 1 ? { hop_count: value.getbyte(0) } : nil
      end

      def encode_value
        [@hop_count].pack('C')
      end
    end

    # The Path Vector TLV, RFC 5036 3.4.5: LSR Ids, four octets each.
    class PathVector < TLV
      register 0x0104, :path_vector, 'Path Vector'
      FIELDS = { lsr_ids: [[].freeze, nil] }.freeze
      SCALAR = :lsr_ids

      attr_reader :lsr_ids

      private

      def decode(value)
        return nil unless (value.bytesize % 4).zero?

        { lsr_ids: (0...value.bytesize / 4).map { Codec.address_text(value.byteslice(_1 * 4, 4)) } }
      end

      def encode_value
        @lsr_ids.map { Codec.ipv4_octets(_1) }.join.b
      end

      def set_fields(h)
        @lsr_ids = Array(h.fetch(:lsr_ids, [])).map { Codec.field('LSR Id', _1, :ipv4) }
      end
    end
  end
end
