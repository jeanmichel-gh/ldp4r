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

require 'socket'
require 'ipaddr'
require 'ldp/capture/field'
require 'ldp/capture/dissect'
require 'ldp/validation'

module LDP
  module Capture
    # One frame dissected, its layers with their offsets in the frame, as
    # bfd4r's Capture::Frame: Ethernet or Linux cooked capture, IPv4 or
    # IPv6, then UDP or TCP. What does not parse becomes a "truncated" or
    # "data" field, and the reason goes to errors; a frame never raises.
    #
    # LDP is port 646 on both (RFC 5036 3.10.1). A UDP Hello is
    # decoded here, in the frame's own offsets. A TCP segment's payload is
    # left to Stream, which reassembles PDUs across segments: segment
    # answers what it needs.
    class Frame
      # pcap link types: Ethernet, and Linux cooked capture (tcpdump -i any).
      LINKS = { 1 => :ethernet, 113 => :sll }.freeze
      PORT = PDU::PORT

      # A TCP segment to or from port 646: its flow ("src:port>dst:port"),
      # the connection both ways share, sequence number, flags, and where
      # its payload is in the frame.
      Segment = Struct.new(:flow, :connection, :seq, :syn, :fin, :rst, :offset, :payload, keyword_init: true)

      attr_reader :summary, :fields, :errors, :segment

      def initialize(octets, link: :ethernet)
        @b = octets.b
        @fields = []
        @errors = []
        @summary = nil
        @ldp = false
        @segment = nil
        run(link)
      end

      # UDP or TCP to or from port 646 was found.
      def ldp? = @ldp

      def to_h
        { summary: @summary || 'not LDP', length: @b.bytesize, fields: @fields, errors: @errors }
      end

      private

      def run(link)
        type, off = link == :sll ? sll : ethernet
        return unless off

        ip_end = case type
                 when 0x0800 then ipv4(off)
                 when 0x86dd then ipv6(off)
                 else @errors << format('ethertype 0x%04x is not IP', type)
                      nil
                 end
        rest(ip_end || off, ip_end ? 'padding' : 'data')
      end

      def f(...) = Capture.field(...)
      def u8(off) = @b.getbyte(off)
      def u16(off) = @b.byteslice(off, 2).unpack1('n')
      def u32(off) = @b.byteslice(off, 4).unpack1('N')
      def hex(off, len) = Capture.hex(@b.byteslice(off, len))
      def num(name, off, len, show = nil) = f(name, off, len, len == 1 ? u8(off) : len == 2 ? u16(off) : u32(off), show)

      def room?(off, len, what)
        return true if off + len <= @b.bytesize

        @errors << "#{what}: needs #{len} octets at #{off}, the frame ends at #{@b.bytesize}"
        false
      end

      def rest(off, name)
        @fields << f(name, off, @b.bytesize - off, hex(off, @b.bytesize - off)) if off < @b.bytesize
      end

      # ---- link layers. Each returns [ethertype, where its payload starts].

      def ethernet
        return [nil, nil].tap { rest(0, 'data') } unless room?(0, 14, 'Ethernet header')

        mac = ->(o) { @b.byteslice(o, 6).unpack('C6').map { format('%02x', _1) }.join(':') }
        kids = [f('destination', 0, 6, hex(0, 6), mac.(0)), f('source', 6, 6, hex(6, 6), mac.(6))]
        off = 12
        while [0x8100, 0x88a8].include?(u16(off)) && room?(off, 6, 'VLAN tag')
          kids << f('VLAN tag', off, 4, hex(off, 4), "VLAN #{u16(off + 2) & 0x0fff}")
          off += 4
        end
        kids << num('ethertype', off, 2, format('0x%04x', u16(off)))
        @fields << f('Ethernet', 0, off + 2, nil, "#{mac.(6)} > #{mac.(0)}", children: kids)
        [u16(off), off + 2]
      end

      def sll
        return [nil, nil].tap { rest(0, 'data') } unless room?(0, 16, 'Linux cooked header')

        kids = [num('packet type', 0, 2), num('link type', 2, 2), num('address length', 4, 2),
                f('address', 6, 8, hex(6, 8)), num('protocol', 14, 2, format('0x%04x', u16(14)))]
        off = 14
        while [0x8100, 0x88a8].include?(u16(off)) && room?(off + 2, 4, 'VLAN tag')
          kids << f('VLAN tag', off + 2, 2, hex(off + 2, 2), "VLAN #{u16(off + 2) & 0x0fff}")
          kids << num('ethertype', off + 4, 2, format('0x%04x', u16(off + 4)))
          off += 4
        end
        @fields << f('Linux cooked capture', 0, off + 2, nil, nil, children: kids)
        [u16(off), off + 2]
      end

      # ---- IPv4 (RFC 791) and IPv6 (RFC 8200). Each returns where the
      # IP packet ends.

      def ipv4(off)
        return nil unless room?(off, 20, 'IPv4 header')

        ihl = (u8(off) & 0x0f) * 4
        return nil unless ihl >= 20 && room?(off, ihl, 'IPv4 header')

        ok = checksum(@b.byteslice(off, ihl)).zero?
        src = @b.byteslice(off + 12, 4).bytes.join('.')
        dst = @b.byteslice(off + 16, 4).bytes.join('.')
        kids = [f('version', off, 1, u8(off) >> 4, (u8(off) >> 4).to_s, mask: 0xf0),
                f('header length', off, 1, u8(off) & 0x0f, "#{ihl} octets", mask: 0x0f),
                num('DSCP and ECN', off + 1, 1), num('total length', off + 2, 2),
                num('identification', off + 4, 2, format('0x%04x', u16(off + 4))),
                num('flags and fragment offset', off + 6, 2, format('0x%04x', u16(off + 6))),
                num('TTL', off + 8, 1), num('protocol', off + 9, 1, proto_name(u8(off + 9))),
                num('header checksum', off + 10, 2, format('0x%04x%s', u16(off + 10), ok ? '' : ' wrong')),
                f('source', off + 12, 4, hex(off + 12, 4), src), f('destination', off + 16, 4, hex(off + 16, 4), dst)]
        kids << f('options', off + 20, ihl - 20, hex(off + 20, ihl - 20)) if ihl > 20
        @errors << 'IPv4 header checksum is wrong' unless ok
        @fields << f('IPv4', off, ihl, nil, "#{src} > #{dst}", children: kids)
        ip_end = [off + u16(off + 2), @b.bytesize].min
        upper(u8(off + 9), off + ihl, ip_end, u8(off + 8), src, dst)
        ip_end
      end

      def ipv6(off)
        return nil unless room?(off, 40, 'IPv6 header')

        src = ip6(off + 8)
        dst = ip6(off + 24)
        kids = [f('version', off, 1, u8(off) >> 4, (u8(off) >> 4).to_s, mask: 0xf0),
                f('traffic class and flow label', off, 4, u32(off) & 0x0fff_ffff, nil, mask: 0x0fff_ffff),
                num('payload length', off + 4, 2), num('next header', off + 6, 1, proto_name(u8(off + 6))),
                num('hop limit', off + 7, 1), f('source', off + 8, 16, hex(off + 8, 16), src),
                f('destination', off + 24, 16, hex(off + 24, 16), dst)]
        @fields << f('IPv6', off, 40, nil, "#{src} > #{dst}", children: kids)
        ip_end = [off + 40 + u16(off + 4), @b.bytesize].min
        upper(u8(off + 6), off + 40, ip_end, u8(off + 7), "[#{src}]", "[#{dst}]")
        ip_end
      end

      def ip6(off)
        words = @b.byteslice(off, 16).unpack('n8')
        IPAddr.new(words.reduce(0) { (_1 << 16) | _2 }, Socket::AF_INET6).to_s
      end

      def proto_name(p) = { 6 => '6 TCP', 17 => '17 UDP' }.fetch(p, p.to_s)

      def upper(proto, off, ip_end, ttl, src, dst)
        return if off >= ip_end

        case proto
        when 17 then udp(off, ip_end, ttl)
        when 6 then tcp(off, ip_end, src, dst)
        else @fields << f('payload', off, ip_end - off, hex(off, ip_end - off))
        end
      end

      # ---- UDP (RFC 768): an LDP Hello on port 646.

      def udp(off, ip_end, ttl)
        return @fields << f('truncated', off, ip_end - off, hex(off, ip_end - off)) unless room?(off, 8, 'UDP header') && off + 8 <= ip_end

        sport = u16(off)
        dport = u16(off + 2)
        @ldp = [sport, dport].include?(PORT)
        kids = [num('source port', off, 2), num('destination port', off + 2, 2, dport == PORT ? "#{dport} LDP" : dport.to_s),
                num('length', off + 4, 2), num('checksum', off + 6, 2, format('0x%04x', u16(off + 6)))]
        @fields << f('UDP', off, 8, nil, "#{sport} > #{dport}", children: kids)
        stop = [off + [u16(off + 4), 8].max, ip_end].min
        return unless stop > off + 8

        octets = @b.byteslice(off + 8, stop - off - 8)
        return @fields << f('payload', off + 8, octets.bytesize, Capture.hex(octets)) unless @ldp

        hello(octets, off + 8, ttl)
      end

      def hello(octets, off, ttl)
        @errors.concat(Validation.check(octets, transport: :udp, ttl: ttl).map(&:to_s))
        if octets.bytesize < PDU::MIN_LENGTH
          @fields << f('truncated', off, octets.bytesize, Capture.hex(octets))
          return
        end
        pdu = PDU.new(octets)
        @fields << Capture.pdu_fields(pdu, base: off)
        @summary = Capture.pdu_summary(pdu)
      rescue StandardError => e
        @fields << f('data', off, octets.bytesize, Capture.hex(octets))
        @errors << "not read: #{e.message}"
      end

      # ---- TCP (RFC 9293 3.1). The payload goes to Stream.

      FLAGS = { 0x01 => 'FIN', 0x02 => 'SYN', 0x04 => 'RST', 0x08 => 'PSH', 0x10 => 'ACK', 0x20 => 'URG' }.freeze

      def tcp(off, ip_end, src, dst)
        return @fields << f('truncated', off, ip_end - off, hex(off, ip_end - off)) unless room?(off, 20, 'TCP header') && off + 20 <= ip_end

        sport = u16(off)
        dport = u16(off + 2)
        @ldp = [sport, dport].include?(PORT)
        hl = (u8(off + 12) >> 4) * 4
        flags = u8(off + 13)
        names = FLAGS.filter_map { |bit, n| n if flags & bit != 0 }
        kids = [num('source port', off, 2), num('destination port', off + 2, 2),
                num('sequence number', off + 4, 4), num('acknowledgment number', off + 8, 4),
                f('header length', off + 12, 1, u8(off + 12) >> 4, "#{hl} octets", mask: 0xf0),
                f('flags', off + 13, 1, flags, names.join(' ')), num('window', off + 14, 2),
                num('checksum', off + 16, 2, format('0x%04x', u16(off + 16))), num('urgent pointer', off + 18, 2)]
        kids << f('options', off + 20, hl - 20, hex(off + 20, hl - 20)) if hl > 20 && off + hl <= ip_end
        @fields << f('TCP', off, [hl, ip_end - off].min, nil, "#{sport} > #{dport} [#{names.join(' ')}]", children: kids)
        start = off + hl
        return unless @ldp && start <= ip_end

        a = "#{src}:#{sport}"
        b = "#{dst}:#{dport}"
        @segment = Segment.new(flow: "#{a}>#{b}", connection: [a, b].sort.join('|'), seq: u32(off + 4),
                               syn: flags & 0x02 != 0, fin: flags & 0x01 != 0, rst: flags & 0x04 != 0,
                               offset: start, payload: @b.byteslice(start, ip_end - start) || String.new)
        @summary = "TCP #{a} > #{b} [#{names.join(' ')}]#{", #{ip_end - start} octets" if ip_end > start}"
      end

      def checksum(octets)
        sum = octets.unpack('n*').sum
        sum = (sum & 0xffff) + (sum >> 16) while sum > 0xffff
        ~sum & 0xffff
      end
    end
  end
end
