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
    # The Address List TLV, RFC 5036 3.4.3: an Address Family, then
    # addresses of that family, 4 octets for IPv4 and 16 for IPv6.
    #
    #   TLV::AddressList.new(addresses: ['10.77.0.11', '10.0.0.1'])
    #
    # The family is the first address's unless given. A family this
    # library cannot read, or octets that are not whole addresses, are
    # kept as raw.
    class AddressList < TLV
      register 0x0101, :address_list, 'Address List'
      FIELDS = { family: [1, Codec::U16], addresses: [[].freeze, nil] }.freeze
      SCALAR = :addresses

      attr_reader :family, :addresses

      # The family in the raw octets, when there are two of them.
      def raw_family
        @raw && @raw.bytesize >= 2 ? @raw.unpack1('n') : nil
      end

      private

      def decode(value)
        return nil if value.bytesize < 2

        family = value.unpack1('n')
        size = Codec::FAMILIES[family]
        rest = value.byteslice(2..)
        return nil unless size && (rest.bytesize % size).zero?

        { family: family, addresses: (0...rest.bytesize / size).map { Codec.address_text(rest.byteslice(_1 * size, size)) } }
      end

      def encode_value
        [@family].pack('n') << @addresses.map { Codec.address_octets(_1) }.join.b
      end

      def value_hash
        h = { addresses: @addresses }
        h[:family] = @family unless @family == inferred
        h
      end

      def inferred
        @addresses.empty? ? 1 : Codec.family_of(@addresses.first)
      end

      def set_fields(h)
        @addresses = Array(h.fetch(:addresses, [])).map { Codec.address_text(Codec.address_octets(_1)) }
        @family = Codec.int('family', h.fetch(:family, inferred), Codec::U16)
      end
    end
  end
end
