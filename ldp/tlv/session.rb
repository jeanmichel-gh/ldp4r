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
    # The Common Session Parameters TLV, RFC 5036 3.5.3:
    #
    #   | Protocol Version              |      KeepAlive Time           |
    #   |A|D|  Reserved |     PVLim     |      Max PDU Length           |
    #   |                 Receiver LDP Identifier                       |
    #   +                               +
    #
    # downstream_on_demand is A, loop_detection D. A Max PDU Length of
    # 255 or less means 4096. keepalive_time defaults to FRR 10.7.1's 180
    # (measured), as the RFC gives none.
    class CommonSession < TLV
      register 0x0500, :common_session, 'Common Session Parameters'
      FIELDS = { version: [1, Codec::U16], keepalive_time: [180, Codec::U16],
                 downstream_on_demand: [false, :bool], loop_detection: [false, :bool], reserved: [0, 0x3f],
                 pv_limit: [0, 0xff], max_pdu_length: [0, Codec::U16],
                 receiver_ldp_id: ['0.0.0.0:0', :ldp_id] }.freeze

      attr_reader :version, :keepalive_time, :reserved, :pv_limit, :max_pdu_length, :receiver_ldp_id

      def downstream_on_demand? = @downstream_on_demand
      def loop_detection? = @loop_detection

      private

      def decode(value)
        return nil unless value.bytesize == 14

        version, keepalive, flags, pvlim, max = value.unpack('nnCCn')
        { version: version, keepalive_time: keepalive, downstream_on_demand: flags[7] == 1,
          loop_detection: flags[6] == 1, reserved: flags & 0x3f, pv_limit: pvlim, max_pdu_length: max,
          receiver_ldp_id: Codec.ldp_id_text(value.byteslice(8, 6)) }
      end

      def encode_value
        flags = (@downstream_on_demand ? 0x80 : 0) | (@loop_detection ? 0x40 : 0) | @reserved
        [@version, @keepalive_time, flags, @pv_limit, @max_pdu_length].pack('nnCCn') << Codec.ldp_id_octets(@receiver_ldp_id)
      end
    end
  end
end
