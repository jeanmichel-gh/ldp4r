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
    # The Common Hello Parameters TLV, RFC 5036 3.5.2, with RFC 6720
    # 2.1's G flag:
    #
    #   |      Hold Time                |T|R|G|   Reserved              |
    #
    # hold_time in seconds: 0 is the default, 0xffff infinite. targeted
    # is T, request_targeted R, gtsm G. FRR 10.7.1 sets G in its Link
    # Hellos (measured: 0x2000).
    class CommonHello < TLV
      register 0x0400, :common_hello, 'Common Hello Parameters'
      FIELDS = { hold_time: [15, Codec::U16], targeted: [false, :bool], request_targeted: [false, :bool],
                 gtsm: [false, :bool], reserved: [0, 0x1fff] }.freeze

      attr_reader :hold_time, :reserved

      def targeted? = @targeted
      def request_targeted? = @request_targeted
      def gtsm? = @gtsm

      private

      def decode(value)
        return nil unless value.bytesize == 4

        hold, flags = value.unpack('nn')
        { hold_time: hold, targeted: flags[15] == 1, request_targeted: flags[14] == 1, gtsm: flags[13] == 1,
          reserved: flags & 0x1fff }
      end

      def encode_value
        flags = (@targeted ? 0x8000 : 0) | (@request_targeted ? 0x4000 : 0) | (@gtsm ? 0x2000 : 0) | @reserved
        [@hold_time, flags].pack('nn')
      end
    end

    # The IPv4 Transport Address TLV, RFC 5036 3.5.2.
    class TransportAddress < TLV
      register 0x0401, :transport_address, 'IPv4 Transport Address'
      FIELDS = { address: ['0.0.0.0', :ipv4] }.freeze
      SCALAR = :address

      attr_reader :address

      private

      def decode(value)
        value.bytesize == 4 ? { address: Codec.address_text(value) } : nil
      end

      def encode_value
        Codec.ipv4_octets(@address)
      end
    end

    # The Configuration Sequence Number TLV, RFC 5036 3.5.2.
    class ConfigurationSequence < TLV
      register 0x0402, :configuration_sequence, 'Configuration Sequence Number'
      FIELDS = { sequence: [0, Codec::U32] }.freeze
      SCALAR = :sequence

      attr_reader :sequence

      private

      def decode(value)
        value.bytesize == 4 ? { sequence: value.unpack1('N') } : nil
      end

      def encode_value
        [@sequence].pack('N')
      end
    end

    # The IPv6 Transport Address TLV, RFC 5036 3.5.2. ldp4r is IPv4 first;
    # this one is built and read, for tests (RFC 7552 6.1).
    class TransportAddressV6 < TLV
      register 0x0403, :transport_address_v6, 'IPv6 Transport Address'
      FIELDS = { address: ['::', :ipv6] }.freeze
      SCALAR = :address

      attr_reader :address

      private

      def decode(value)
        value.bytesize == 16 ? { address: Codec.address_text(value) } : nil
      end

      def encode_value
        Codec.address_octets(@address)
      end
    end
  end
end
