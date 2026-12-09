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

# The LDP octets of a capture, in a pcap of Ethernet, IPv4, and UDP or
# TCP, as tcpdump -w writes on Linux. Only what the fixtures need: no
# VLAN, no IPv6, no retransmissions.
module Pcap
  # proto is :udp or :tcp; flow is "SRC:PORT>DST:PORT".
  Segment = Struct.new(:proto, :flow, :ttl, :payload)

  module_function

  def segments(path)
    data = File.binread(path)
    off = 24
    out = []
    while off < data.bytesize
      incl = data.byteslice(off + 8, 4).unpack1('V')
      frame = data.byteslice(off + 16, incl)
      off += 16 + incl
      ip = frame.byteslice(14..)
      ihl = (ip.getbyte(0) & 0x0f) * 4
      total = ip.byteslice(2, 2).unpack1('n')
      l4 = ip.byteslice(ihl, total - ihl)
      src = ip.byteslice(12, 4).bytes.join('.')
      dst = ip.byteslice(16, 4).bytes.join('.')
      sport, dport = l4.unpack('nn')
      case ip.getbyte(9)
      when 17 then out << Segment.new(:udp, "#{src}:#{sport}>#{dst}:#{dport}", ip.getbyte(8), l4.byteslice(8..))
      when 6
        payload = l4.byteslice(((l4.getbyte(12) >> 4) * 4)..)
        out << Segment.new(:tcp, "#{src}:#{sport}>#{dst}:#{dport}", ip.getbyte(8), payload) unless payload.empty?
      end
    end
    out
  end

  # Each Hello's UDP payload.
  def hellos(path)
    segments(path).select { _1.proto == :udp }.map(&:payload)
  end

  # Each TCP direction's octets, joined in order: { flow => octets }.
  def streams(path)
    segments(path).select { _1.proto == :tcp }.each_with_object({}) do |s, h|
      (h[s.flow] ||= String.new) << s.payload
    end
  end
end
