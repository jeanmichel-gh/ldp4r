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
require 'ldp/fec'

module LDP
  class TLV
    # The FEC TLV, RFC 5036 3.4.1: one or more FEC elements (LDP::FEC).
    #
    #   TLV::FEC.new(fec: [{ prefix: '10.0.0.2/32' }])
    class FEC < TLV
      register 0x0100, :fec, 'FEC'
      FIELDS = { fec: [[].freeze, nil] }.freeze
      SCALAR = :fec

      # The elements, LDP::FEC::Element each.
      attr_reader :fec

      private

      def decode(value)
        { fec: LDP::FEC.parse_all(value) }
      end

      def encode_value
        @fec.map(&:encode).join.b
      end

      def value_hash
        { fec: @fec.map(&:to_hash) }
      end

      def set_fields(h)
        @fec = Array(h.fetch(:fec, [])).map { LDP::FEC.element(_1) }
      end
    end
  end
end
