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

require 'ldp/codec'

module LDP
  # The FEC elements a FEC TLV carries, RFC 5036 3.4.1, and the Typed
  # Wildcard of RFC 5918 3. Each is one octet of type, then a value that
  # is not a TLV.
  #
  #   FEC.element(prefix: '10.0.0.2/32')          # FEC::Prefix
  #   FEC.element(wildcard: true)                 # FEC::Wildcard
  #   FEC.element(typed_wildcard: :prefix, family: 1)
  #   FEC.element(type: 9, value: "\x01".b)       # FEC::Unknown
  #   FEC.element(octets)                         # the first element in them
  #
  # An element that cannot be read whole (too few octets, or a type this
  # library does not know) is kept as FEC::Unknown with every octet left
  # in the TLV, so encode gives back what came.
  module FEC
    TYPES = { 1 => :wildcard, 2 => :prefix, 5 => :typed_wildcard }.freeze

    module_function

    def element(arg)
      case arg
      when Element then arg.class.new(arg)
      when String then from_octets(arg)
      when Hash
        if arg.key?(:value) then Unknown.new(arg)
        elsif arg.key?(:prefix) || arg[:type] == 2 || arg[:type] == :prefix then Prefix.new(arg)
        elsif arg.key?(:wildcard) || arg[:type] == 1 || arg[:type] == :wildcard then Wildcard.new(arg)
        elsif arg.key?(:typed_wildcard) then TypedWildcard.new(arg)
        else Unknown.new(arg)
        end
      else raise ArgumentError, "invalid FEC element, #{arg.inspect}"
      end
    end

    # Every element in octets, in order.
    def parse_all(octets)
      out = []
      at = 0
      while at < octets.bytesize
        rest = octets.byteslice(at..)
        # A Typed Wildcard's extent is its Length (RFC 5918 3). One that
        # runs past the TLV is kept as octets, to the TLV's end.
        e = if rest.getbyte(0) != 5 then from_octets(rest)
            elsif TypedWildcard.whole?(rest) then TypedWildcard.new(rest.byteslice(0, 3 + rest.getbyte(2)))
            else Unknown.new(rest)
            end
        out << e
        at += e.encode.bytesize
      end
      out
    end

    def from_octets(octets)
      raise ArgumentError, 'a FEC element is at least 1 octet' if octets.empty?

      case octets.getbyte(0)
      when 1 then Wildcard.new(octets)
      when 2 then Prefix.whole?(octets) ? Prefix.new(octets) : Unknown.new(octets)
      when 5 then octets.bytesize >= 3 ? TypedWildcard.new(octets) : Unknown.new(octets)
      else Unknown.new(octets)
      end
    end

    # What every element shares: four ways in, encode, ==.
    class Element
      def initialize(arg = nil, **fields)
        case arg
        when nil then assign(fields)
        when Hash then assign(arg)
        when String then parse(arg)
        when Element then parse(arg.encode)
        else raise ArgumentError, "invalid argument, #{arg.inspect}"
        end
      end

      def to_shex
        encode.unpack1('H*')
      end

      def ==(other)
        other.is_a?(Element) && encode == other.encode
      end
      alias eql? ==

      def hash
        encode.hash
      end

      private

      def check_keys(h, keys)
        unknown = h.keys - keys
        raise ArgumentError, "unknown #{self.class.name} field #{unknown.join(', ')}" unless unknown.empty?
      end
    end

    # The Wildcard element, type 1, no value (3.4.1).
    class Wildcard < Element
      def type = 1

      def encode
        "\x01".b
      end

      def to_hash
        { wildcard: true }
      end

      def to_s
        'Wildcard FEC'
      end

      private

      def parse(_octets); end

      def assign(h)
        check_keys(h, %i[wildcard type])
      end
    end

    # The Prefix element, type 2 (3.4.1): an Address Family, a PreLen in
    # bits, and the prefix "padded to a byte boundary", so PreLen/8
    # octets rounded up. The octets are kept as they came, host bits
    # included.
    class Prefix < Element
      attr_reader :family, :prefix_length, :octets

      def self.whole?(octets)
        octets.bytesize >= 4 && octets.bytesize >= 4 + ((octets.getbyte(3) + 7) / 8)
      end

      def type = 2

      def encode
        [2, @family, @prefix_length].pack('CnC') << @octets
      end

      # "10.0.0.2/32" when the family is IPv4 or IPv6 and the octets fit
      # its address; nil otherwise.
      def prefix
        size = Codec::FAMILIES[@family]
        return nil unless size && @octets.bytesize == (@prefix_length + 7) / 8 && @octets.bytesize <= size

        "#{Codec.address_text(@octets.ljust(size, "\0".b))}/#{@prefix_length}"
      end

      def to_hash
        p = prefix
        p ? { prefix: p } : { type: :prefix, family: @family, prefix_length: @prefix_length, octets: @octets }
      end

      # tcpdump 4.99: "Prefix FEC (0x02): IPv4 prefix 10.0.0.2/32".
      def to_s
        p = prefix
        p ? "Prefix FEC (0x02): IPv#{@family == 1 ? 4 : 6} prefix #{p}" : "Prefix FEC (0x02): family #{@family}, length #{@prefix_length}"
      end

      private

      def parse(octets)
        _, @family, @prefix_length = octets.unpack('CnC')
        @octets = Codec.binary(octets.byteslice(4, (@prefix_length + 7) / 8))
      end

      def assign(h)
        check_keys(h, %i[type prefix family prefix_length octets])
        if h.key?(:prefix)
          address, len = h[:prefix].to_s.split('/', 2)
          bits = Codec.address_octets(address)
          @prefix_length = Codec.int('prefix length', Integer(len || bits.bytesize * 8), 0xff)
          @family = Codec.int('family', h.fetch(:family, Codec.family_of(address)), Codec::U16)
          @octets = bits.ljust((@prefix_length + 7) / 8, "\0".b).byteslice(0, (@prefix_length + 7) / 8)
        else
          @family = Codec.int('family', h.fetch(:family, 1), Codec::U16)
          @prefix_length = Codec.int('prefix length', h.fetch(:prefix_length, 0), 0xff)
          @octets = Codec.binary(h.fetch(:octets, ''))
        end
      end
    end

    # The Typed Wildcard element, type 5 (RFC 5918 3): the FEC type it
    # wildcards, a length, and that type's information. For the Prefix
    # type, the information is an Address Family (RFC 5918 6).
    class TypedWildcard < Element
      attr_reader :fec_type, :info

      def self.whole?(octets)
        octets.bytesize >= 3 && octets.bytesize >= 3 + octets.getbyte(2)
      end

      def type = 5

      def encode
        [5, @fec_type, @info_length || Codec.computed('Typed Wildcard length', @info.bytesize, 0xff)].pack('CCC') << @info
      end

      # The Address Family, when the wildcard is of Prefix elements.
      def family
        @fec_type == 2 && @info.bytesize == 2 ? @info.unpack1('n') : nil
      end

      def to_hash
        h = { typed_wildcard: TYPES[@fec_type] || @fec_type }
        if family then h[:family] = family
        elsif !@info.empty? then h[:info] = @info
        end
        h[:info_length] = @info_length if @info_length && @info_length != @info.bytesize
        h
      end

      def to_s
        "Typed Wildcard FEC (0x05): #{TYPES[@fec_type] || @fec_type}#{family ? ", family #{family}" : ''}"
      end

      private

      def parse(octets)
        # Every octet given is kept, and a Length that disagrees with
        # them. FEC.parse_all hands an element only its own.
        _, @fec_type, len = octets.unpack('CCC')
        @info = Codec.binary(octets.byteslice(3..) || '')
        @info_length = len unless len == @info.bytesize
      end

      def assign(h)
        check_keys(h, %i[typed_wildcard family info info_length])
        t = h.fetch(:typed_wildcard, :prefix)
        @fec_type = Codec.int('FEC type', t.is_a?(Symbol) ? TYPES.key(t) : t, 0xff)
        @info = h.key?(:family) ? [Codec.int('family', h[:family], Codec::U16)].pack('n') : Codec.binary(h.fetch(:info, ''))
        @info_length = h.key?(:info_length) ? Codec.int('info length', h[:info_length], 0xff) : nil
      end
    end

    # An element this library cannot read: its type, then every octet
    # after it up to the end of the FEC TLV (3.4.1.1 has the receiver
    # stop decoding there).
    class Unknown < Element
      attr_reader :type, :value

      def encode
        [@type].pack('C') << @value
      end

      def to_hash
        { type: @type, value: @value }
      end

      def to_s
        format('Unknown FEC (0x%02x)', @type)
      end

      private

      def parse(octets)
        @type = octets.getbyte(0)
        @value = Codec.binary(octets.byteslice(1..))
      end

      def assign(h)
        check_keys(h, %i[type value])
        t = h.fetch(:type)
        @type = Codec.int('FEC type', t.is_a?(Symbol) ? TYPES.key(t) : t, 0xff)
        @value = Codec.binary(h.fetch(:value, ''))
      end
    end
  end
end
