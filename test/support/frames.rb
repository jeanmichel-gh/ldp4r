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

require 'ipaddr'

# Frames built for the capture tests: Ethernet, IPv4 with a right
# header checksum, then TCP or UDP. And a pcap file of them.
module Frames
  module_function

  def ipv4(src, dst, proto, payload, ttl: 64)
    h = [0x45, 0, 20 + payload.bytesize, 0, 0, ttl, proto, 0].pack('CCnnnCCn') + IPAddr.new(src).hton + IPAddr.new(dst).hton
    sum = h.unpack('n*').sum
    sum = (sum & 0xffff) + (sum >> 16) while sum > 0xffff
    h[10, 2] = [~sum & 0xffff].pack('n')
    h + payload
  end

  def ethernet(ip) = ("\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02\x08\x00".b + ip)

  # flags: :syn, :fin, :ack.
  def tcp(src, dst, seq, payload = ''.b, flags: [:ack], sport: 40_000, dport: 646)
    bits = { fin: 0x01, syn: 0x02, rst: 0x04, psh: 0x08, ack: 0x10 }.values_at(*flags).sum
    seg = [sport, dport, seq, 0, 5 << 4, bits, 65_535, 0, 0].pack('nnNNCCnnn') + payload.b
    ethernet(ipv4(src, dst, 6, seg))
  end

  def udp(src, dst, payload, sport: 646, dport: 646, ttl: 1)
    ethernet(ipv4(src, dst, 17, [sport, dport, 8 + payload.bytesize, 0].pack('nnnn') + payload.b, ttl: ttl))
  end

  # A pcap file's octets: microsecond, Ethernet.
  def pcap(frames)
    out = [0xa1b2c3d4, 2, 4, 0, 0, 262_144, 1].pack('VvvVVVV')
    frames.each_with_index do |f, i|
      out << [1_765_000_000 + i, 0, f.bytesize, f.bytesize].pack('VVVV') << f
    end
    out
  end
end
