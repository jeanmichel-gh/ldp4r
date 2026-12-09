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
    # A Capability Parameter, RFC 5561 3:
    #
    #   |U|F| TLV Code Point            |            Length             |
    #   |S| Reserved    |       Capability Data ...
    #
    # state is S: true announces, false withdraws. The three below have
    # no Capability Data and U set: RFC 5561 9, RFC 5918 5, RFC 5919 3.
    # FRR 10.7.1 sends all three in its Initialization (measured).
    class Capability < TLV
      FIELDS = { state: [true, :bool], reserved: [0, 0x7f], data: [String.new.freeze, :octets] }.freeze

      def state? = @state
      attr_reader :reserved, :data

      private

      def decode(value)
        return nil if value.empty?

        b = value.getbyte(0)
        { state: b[7] == 1, reserved: b & 0x7f, data: value.byteslice(1..) }
      end

      def encode_value
        [(@state ? 0x80 : 0) | @reserved].pack('C') << @data
      end
    end

    class DynamicAnnouncement < Capability
      register 0x0506, :dynamic_announcement, 'Dynamic Capability Announcement', u: true
    end

    class TypedWildcardCapability < Capability
      register 0x050b, :typed_wildcard_capability, 'Typed Wildcard FEC Capability', u: true
    end

    class UnrecognizedNotification < Capability
      register 0x0603, :unrecognized_notification, 'Unrecognized Notification Capability', u: true
    end
  end
end
