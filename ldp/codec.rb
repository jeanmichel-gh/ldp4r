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

module LDP
  # What the codec classes share: field checks, addresses and LDP
  # Identifiers in their text form, and the four ways in.
  module Codec
    U16 = 0xffff
    U32 = 0xffff_ffff

    # RFC 5036 3.4.1 and 3.4.3 name the family by its number in IANA's
    # Address Family Numbers: 1 is IPv4, 2 is IPv6.
    FAMILIES = { 1 => 4, 2 => 16 }.freeze

    module_function

    def binary(octets)
      String.new(octets, encoding: Encoding::BINARY)
    end

    # An Integer that fits 0..max, else ArgumentError: the one thing a
    # constructor refuses, since a wider value cannot be sent at all.
    def int(name, value, max)
      return value if value.is_a?(Integer) && value.between?(0, max)

      raise ArgumentError, "#{name} #{value.inspect} does not fit (0 to #{max})"
    end

    # A length the codec computes, when it fits its field. One that does
    # not would wrap on the wire, so it raises; an explicit length: is
    # sent as given, and is how to send a length that lies.
    def computed(name, value, max)
      return value if value <= max

      raise ArgumentError, "#{name} would be #{value}, past its field's #{max}; give length: to send another"
    end

    def bool(value)
      value ? true : false
    end

    # A field's value, checked against its kind: the largest Integer it
    # holds, :bool, :ipv4, :ipv6, :ldp_id or :octets. Addresses and LDP
    # Identifiers come back in their usual text form.
    def field(name, value, kind)
      case kind
      when Integer then int(name, value, kind)
      when :bool then bool(value)
      when :ipv4 then address_text(ipv4_octets(value))
      when :ipv6 then address_text(address_octets(value)).tap { raise ArgumentError, "#{name} #{value.inspect} is not IPv6" unless _1.include?(':') }
      when :ldp_id then ldp_id_text(ldp_id_octets(value))
      when :octets then binary(value)
      else raise ArgumentError, "unknown kind #{kind.inspect} for #{name}"
      end
    end

    # The LDP Identifier, RFC 5036 3.1: four octets of router ID, two of
    # label space, written "10.0.0.1:0" as tcpdump and FRR write it.
    def ldp_id_octets(text)
      router, space = text.to_s.split(':', 2)
      [IPAddr.new(router).hton, [int('label space', Integer(space || 0), U16)].pack('n')].join.b
    rescue IPAddr::Error, ArgumentError, TypeError
      raise ArgumentError, "LDP Identifier #{text.inspect} is not ROUTER:SPACE"
    end

    def ldp_id_text(octets)
      "#{octets.byteslice(0, 4).bytes.join('.')}:#{octets.byteslice(4, 2).unpack1('n')}"
    end

    def ipv4_octets(text)
      addr = IPAddr.new(text.to_s)
      raise ArgumentError, "#{text.inspect} is not an IPv4 address" unless addr.ipv4?

      addr.hton.b
    rescue IPAddr::Error
      raise ArgumentError, "#{text.inspect} is not an IPv4 address"
    end

    def address_octets(text)
      IPAddr.new(text.to_s).hton.b
    rescue IPAddr::Error
      raise ArgumentError, "#{text.inspect} is not an address"
    end

    # An address of 4 or 16 octets in its text form.
    def address_text(octets)
      IPAddr.new_ntoh(octets).to_s
    end

    # The family number of an address in text form.
    def family_of(text)
      text.to_s.include?(':') ? 2 : 1
    end

    def hex(octets)
      octets.unpack1('H*')
    end
  end
end
