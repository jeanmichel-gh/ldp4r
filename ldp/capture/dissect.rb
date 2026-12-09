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

require 'ldp/capture/field'
require 'ldp/pdu'

module LDP
  module Capture
    # One LDP PDU's fields, walked from its octets as they came, so a
    # field's offset is where the wire has it even when a length lies:
    # the header of RFC 5036 3.1, each message's of 3.5, each TLV's of
    # 3.3. base is where the PDU starts in the octets the offsets index;
    # pdu: true marks the fields as indexing the reassembled PDU.
    #
    #   Capture.pdu_fields(PDU.new(octets))
    module_function

    def pdu_fields(ldp, base: 0, pdu: false)
      Walker.new(ldp.encode, base, pdu).pdu(ldp)
    end

    # The summary line: tcpdump's PDU line, then the messages by name.
    def pdu_summary(pdu)
      names = pdu.messages.map { _1.class.title }
      "#{pdu}#{": #{names.join(', ')}" unless names.empty?}"
    end

    class Walker
      def initialize(octets, base, pdu)
        @b = octets
        @base = base
        @pdu = pdu
      end

      def pdu(p)
        kids = [num('version', 0, 2), num('PDU length', 2, 2),
                f('LSR ID', 4, 4, hex(4, 4), @b.byteslice(4, 4).bytes.join('.')), num('label space', 8, 2)]
        off = 10
        p.messages.each do |m|
          len = m.encode.bytesize
          kids << message(m, off, len)
          off += len
        end
        kids << f('data', off, @b.bytesize - off, hex(off, @b.bytesize - off), 'octets past the messages') if off < @b.bytesize
        f('LDP PDU', 0, @b.bytesize, nil, p.to_s, children: kids)
      end

      private

      def message(m, off, len)
        kids = [f('U bit', off, 2, u16(off) >> 15, (u16(off) >> 15).to_s, mask: 0x8000),
                f('message type', off, 2, u16(off) & 0x7fff, format('0x%04x %s', u16(off) & 0x7fff, m.class.title), mask: 0x7fff),
                num('message length', off + 2, 2)]
        kids << num('message ID', off + 4, 4, format('0x%08x', u32(off + 4))) if len >= 8
        t = off + 8
        Array(m.tlvs).each do |tlv|
          tl = tlv.encode.bytesize
          break if t + tl > off + len

          kids << tlv_field(tlv, t, tl)
          t += tl
        end
        kids << f('data', t, off + len - t, hex(t, off + len - t)) if t < off + len
        f(m.class.title, off, len, nil, m.to_s, children: kids)
      end

      def tlv_field(tlv, off, len)
        kids = [f('U bit', off, 2, u16(off) >> 15, (u16(off) >> 15).to_s, mask: 0x8000),
                f('F bit', off, 2, (u16(off) >> 14) & 1, ((u16(off) >> 14) & 1).to_s, mask: 0x4000),
                f('TLV type', off, 2, u16(off) & 0x3fff, format('0x%04x', u16(off) & 0x3fff), mask: 0x3fff),
                num('TLV length', off + 2, 2)]
        kids << f('value', off + 4, len - 4, hex(off + 4, len - 4), value_show(tlv)) if len > 4
        f(tlv.class.title, off, len, nil, tlv.to_s, children: kids)
      end

      def value_show(tlv)
        return 'malformed: kept as octets' if tlv.malformed?

        s = tlv.short
        s.is_a?(Hash) ? s.map { |k, v| "#{k}: #{v}" }.join(', ') : s.to_s
      rescue StandardError
        nil
      end

      def f(name, off, len, value = nil, show = nil, **k)
        Capture.field(name, @base + off, len, value, show, pdu: @pdu, **k)
      end

      def num(name, off, len, show = nil) = f(name, off, len, len == 2 ? u16(off) : u32(off), show)
      def u16(off) = @b.byteslice(off, 2).unpack1('n')
      def u32(off) = @b.byteslice(off, 4).unpack1('N')
      def hex(off, len) = Capture.hex(@b.byteslice(off, len))
    end
  end
end
