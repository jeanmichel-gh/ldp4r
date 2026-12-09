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
require 'ldp/lsr'

module LDP
  module Daemon
    # ldp4rd's port to the kernel: rtnetlink over an AF_NETLINK socket,
    # packed in Ruby, no `ip` binary. Daemon::Kernel decides what to
    # write; this only writes it and answers nil, or the errno's name when
    # the kernel refuses (:EEXIST, :ESRCH, ...). Needs CAP_NET_ADMIN in
    # the network namespace.
    #
    # The layouts are linux/netlink.h, rtnetlink.h, lwtunnel.h and
    # mpls_iptunnel.h, in host byte order, as isis's
    # lib/isis/forwarding/netlink.rb packs them:
    #
    #   nlmsghdr   u32 length, u16 type, u16 flags, u32 sequence, u32 port
    #   rtmsg      u8 family, dst_len, src_len, tos, table, protocol,
    #              scope, type, then u32 flags
    #   rtattr     u16 length, u16 type, value, padded to four octets
    #   rtnexthop  u16 length, u8 flags, u8 hops (weight - 1), s32 ifindex,
    #              then its own attributes, inside RTA_MULTIPATH
    #
    # Every route carries protocol 193. An overlay goes in with
    # NLM_F_CREATE | NLM_F_EXCL, never NLM_F_REPLACE, and is deleted
    # naming protocol 193, so the kernel refuses both at a key another
    # protocol holds (routescope docs/design/ldp.md, measured). A label
    # route is written with NLM_F_REPLACE, and only Kernel's check that
    # it is in ldp4rd's exclusive block makes that safe: Linux selects
    # it by the incoming label alone and swaps the new route in at once
    # (net/mpls/af_mpls.c, mpls_route_add, mpls_route_update).
    class Netlink
      NLMSG_ERROR = 2
      NLMSG_DONE = 3
      RTM_NEWROUTE = 24
      RTM_DELROUTE = 25
      RTM_GETROUTE = 26
      NLM_F_REQUEST = 0x001
      NLM_F_ACK = 0x004
      NLM_F_DUMP = 0x300
      NLM_F_REPLACE = 0x100
      NLM_F_EXCL = 0x200
      NLM_F_CREATE = 0x400
      RTA_DST = 1
      RTA_OIF = 4
      RTA_GATEWAY = 5
      RTA_PRIORITY = 6
      RTA_MULTIPATH = 9
      RTA_TABLE = 15
      RTA_VIA = 18
      RTA_NEWDST = 19
      RTA_ENCAP_TYPE = 21
      RTA_ENCAP = 22
      NLA_F_NESTED = 0x8000
      LWTUNNEL_ENCAP_MPLS = 1
      MPLS_IPTUNNEL_DST = 1
      AF_MPLS = 28
      RT_TABLE_MAIN = 254
      RT_SCOPE_UNIVERSE = 0
      RT_SCOPE_NOWHERE = 255
      RTN_UNICAST = 1
      # linux/rtnetlink.h: the multicast group of IPv4 route changes.
      RTMGRP_IPV4_ROUTE = 0x40
      PROTO = Lsr::PROTO_LDP

      def initialize(socket: nil, interfaces: nil)
        @socket = socket
        @sequence = 0
        @ifindex = interfaces
      end

      def close
        @socket&.close
        @socket = nil
      end

      # An overlay: protocol 193, exclusive.
      def add_route(prefix:, metric:, next_hops:)
        request(route_message(prefix, metric, next_hops))
      end

      # Only a route of protocol 193 at the key.
      def delete_route(prefix:, metric:)
        addr, len = split(prefix)
        request(header(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK,
                       rtmsg(Socket::AF_INET, len, RT_SCOPE_NOWHERE, 0) +
                       attr(RTA_DST, addr.hton) + attr(RTA_PRIORITY, [metric].pack('L'))))
      end

      def route_protocol(prefix:, metric:)
        dump(Socket::AF_INET).find { _1[:table] == RT_TABLE_MAIN && _1[:prefix] == prefix && _1[:metric] == metric }&.dig(:protocol)
      end

      def set_label(label, next_hops)
        request(label_message(label, next_hops))
      end

      def delete_label(label)
        request(header(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK,
                       rtmsg(AF_MPLS, 20, RT_SCOPE_UNIVERSE, RTN_UNICAST, protocol: PROTO) + attr(RTA_DST, stack(label))))
      end

      # The main table's IPv4 unicast routes.
      def routes
        dump(Socket::AF_INET).select { _1[:table] == RT_TABLE_MAIN && _1[:type] == RTN_UNICAST }
                             .map { _1.slice(:prefix, :metric, :protocol) }
      end

      def label_routes
        dump(AF_MPLS).map { _1.slice(:label, :protocol) }
      end

      # The main table's IPv4 unicast routes as the Lsr takes them, with
      # each next hop's interface by name.
      def igp_routes
        dump(Socket::AF_INET).select { _1[:table] == RT_TABLE_MAIN && _1[:type] == RTN_UNICAST }.map do |r|
          Lsr::Route.new(prefix: r[:prefix], metric: r[:metric], protocol: r[:protocol], table: r[:table],
                         next_hops: r[:next_hops].map { Lsr::NextHop.new(via: _1[:via], dev: name(_1[:ifindex]), weight: _1[:weight]) })
        end
      end

      # A socket that reads each IPv4 route change; the caller dumps again
      # when it is readable.
      def self.monitor
        Socket.new(Socket::AF_NETLINK, Socket::SOCK_RAW, 0).tap do |s|
          s.bind([Socket::AF_NETLINK, 0, 0, RTMGRP_IPV4_ROUTE].pack('SSLL'))
        end
      end

      # The messages, public for the tests.

      def route_message(prefix, metric, hops)
        addr, len = split(prefix)
        attrs = attr(RTA_DST, addr.hton) + attr(RTA_PRIORITY, [metric].pack('L'))
        if hops.size == 1
          h = hops.first
          attrs += attr(RTA_OIF, [ifindex(h[:dev])].pack('l')) + attr(RTA_GATEWAY, IPAddr.new(h[:via]).hton) + encap(h[:label])
        else
          attrs += attr(RTA_MULTIPATH, hops.map do |h|
            body = attr(RTA_GATEWAY, IPAddr.new(h[:via]).hton) + encap(h[:label])
            [8 + body.bytesize, 0, (h[:weight] || 1) - 1, ifindex(h[:dev])].pack('SCCl').b + body
          end.join)
        end
        header(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
               rtmsg(Socket::AF_INET, len, RT_SCOPE_UNIVERSE, RTN_UNICAST) + attrs)
      end

      # A label route: RTA_NEWDST the label it leaves with, none for a pop;
      # RTA_VIA the family as a u16 and the address; and the interface.
      def label_message(label, hops)
        attrs = attr(RTA_DST, stack(label))
        if hops.size == 1
          attrs += label_hop(hops.first) + attr(RTA_OIF, [ifindex(hops.first[:dev])].pack('l'))
        else
          attrs += attr(RTA_MULTIPATH, hops.map do |h|
            body = label_hop(h)
            [8 + body.bytesize, 0, 0, ifindex(h[:dev])].pack('SCCl').b + body
          end.join)
        end
        header(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
               rtmsg(AF_MPLS, 20, RT_SCOPE_UNIVERSE, RTN_UNICAST) + attrs)
      end

      # One route of a dump, as a hash.
      def self.parse_route(body)
        family, dst_len, _, _, table, protocol, scope, type = body.unpack('C8')
        attrs = attributes(body.byteslice(12..))
        table = attrs[RTA_TABLE].unpack1('L') if attrs[RTA_TABLE]
        if family == AF_MPLS
          return { family: :mpls, label: attrs[RTA_DST] && (attrs[RTA_DST].unpack1('N') >> 12), protocol: protocol }
        end

        dst = attrs[RTA_DST] || "\0\0\0\0".b
        hops = if attrs[RTA_MULTIPATH]
                 multipath(attrs[RTA_MULTIPATH])
               else
                 [{ via: attrs[RTA_GATEWAY] && IPAddr.new_ntoh(attrs[RTA_GATEWAY]).to_s,
                    ifindex: attrs[RTA_OIF]&.unpack1('l'), weight: 1 }]
               end
        { family: :ipv4, prefix: "#{IPAddr.new_ntoh(dst)}/#{dst_len}", table: table, protocol: protocol, scope: scope,
          type: type, metric: attrs[RTA_PRIORITY]&.unpack1('L') || 0, next_hops: hops }
      end

      def self.attributes(rest)
        attrs = {}
        while rest.bytesize >= 4
          len, kind = rest.unpack('SS')
          break if len < 4

          attrs[kind & ~NLA_F_NESTED] = rest.byteslice(4, len - 4)
          rest = rest.byteslice(((len + 3) & ~3)..) || ''.b
        end
        attrs
      end

      def self.multipath(data)
        hops = []
        while data.bytesize >= 8
          len, _flags, weight, ifindex = data.unpack('SCCl')
          break if len < 8

          a = attributes(data.byteslice(8, len - 8))
          hops << { via: a[RTA_GATEWAY] && IPAddr.new_ntoh(a[RTA_GATEWAY]).to_s, ifindex: ifindex, weight: weight + 1 }
          data = data.byteslice(((len + 3) & ~3)..) || ''.b
        end
        hops
      end

      private

      def label_hop(h)
        out = h[:label] == :pop ? ''.b : attr(RTA_NEWDST, stack(h[:label]))
        out + attr(RTA_VIA, [Socket::AF_INET].pack('S') + IPAddr.new(h[:via]).hton)
      end

      # The push of one label, or nothing: implicit null is no label
      # (RFC 5036 3.10.2; routescope docs/design/ldp.md).
      def encap(label)
        return ''.b if label.nil?

        attr(RTA_ENCAP | NLA_F_NESTED, attr(MPLS_IPTUNNEL_DST, stack(label))) +
          attr(RTA_ENCAP_TYPE, [LWTUNNEL_ENCAP_MPLS].pack('S'))
      end

      # One label stack entry (RFC 3032 2.1): the label, Exp 0, the bottom
      # of stack bit, TTL 0, which the kernel fills in.
      def stack(label)
        [(label << 12) | 0x100].pack('N')
      end

      def split(prefix)
        a = IPAddr.new(prefix)
        [a, a.prefix]
      end

      def header(type, flags, body)
        @sequence += 1
        [16 + body.bytesize, type, flags, @sequence, 0].pack('LSSLL').b + body
      end

      def rtmsg(family, dst_len, scope, type, protocol: PROTO)
        [family, dst_len, 0, 0, RT_TABLE_MAIN, protocol, scope, type, 0].pack('C8L').b
      end

      def attr(type, value)
        a = [4 + value.bytesize, type].pack('SS').b + value.b
        a + ("\0".b * (-a.bytesize % 4))
      end

      def ifindexes
        @ifindex ||= Socket.getifaddrs.to_h { [_1.name, _1.ifindex] }
      end

      def ifindex(dev)
        ifindexes[dev] || (@ifindex = nil) || ifindexes.fetch(dev) { raise ArgumentError, "no interface #{dev}" }
      end

      def name(index)
        return nil if index.nil?

        ifindexes.key(index) || (@ifindex = nil) || ifindexes.key(index)
      end

      def socket
        @socket ||= Socket.new(Socket::AF_NETLINK, Socket::SOCK_RAW, 0).tap do |s|
          s.bind([Socket::AF_NETLINK, 0, 0, 0].pack('SSLL'))
        end
      end

      # Sends a request and answers nil, or the errno's name.
      def request(message)
        sequence = message.unpack1('@8L')
        socket.send(message, 0)
        loop do
          replies(socket.recv(65_536)) do |type, seq, body|
            next unless seq == sequence && type == NLMSG_ERROR

            code = body.unpack1('l')
            return nil if code.zero?

            return SystemCallError.new(nil, -code).class.name.sub('Errno::', '').to_sym
          end
        end
      end

      def dump(family)
        message = header(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, [family, 0, 0, 0, 0, 0, 0, 0, 0].pack('C8L'))
        sequence = message.unpack1('@8L')
        socket.send(message, 0)
        out = []
        loop do
          replies(socket.recv(1 << 20)) do |type, seq, body|
            next unless seq == sequence
            return out if type == NLMSG_DONE
            next unless type == RTM_NEWROUTE

            out << self.class.parse_route(body)
          end
        end
      end

      def replies(data)
        until data.bytesize < 16
          len, type, _flags, seq = data.unpack('LSSL')
          break if len < 16

          yield type, seq, data.byteslice(16, len - 16)
          data = data.byteslice(((len + 3) & ~3)..) || ''.b
        end
      end
    end
  end
end
