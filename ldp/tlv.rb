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
  # An LDP TLV, RFC 5036 3.3:
  #
  #   |U|F|        Type               |            Length             |
  #   |                             Value                             |
  #
  # The base of every TLV class, and their registry. TLV.new finds the
  # class by the type: from wire bytes, a hash with :type (a name such
  # as :fec, or a number), or another instance.
  #
  #   TLV.new(type: :generic_label, label: 16)
  #   TLV.new(octets)                     # a TLV::GenericLabel
  #   TLV::GenericLabel.new(label: 16)
  #
  # **Building is never validated.** A TLV carries any U and F bits
  # (u:, f:), any Length (length:), and any value (raw:, the value's
  # octets in place of its fields). Only a value too wide for its field
  # is refused.
  #
  # A TLV read from the wire keeps every octet: a Length that says more
  # than came, and a value its class cannot read, kept as raw. Then
  # malformed? is true, and Validation reports it. encode gives back what
  # arrived, byte for byte; a class whose fields would not give the same
  # octets keeps them as raw too.
  class TLV
    # type number => class, and name => class.
    REGISTRY = {}
    NAMES = {}

    class << self
      attr_reader :code, :tlv_name, :title, :default_u, :default_f

      # The class's type, name, its words in tcpdump or the RFC, and the
      # U and F bits its RFC section gives it.
      def register(code, name, title, u: false, f: false)
        @code = code
        @tlv_name = name
        @title = title
        @default_u = u
        @default_f = f
        TLV::REGISTRY[code] = self
        TLV::NAMES[name] = self
      end

      def class_for(type)
        type.is_a?(Symbol) ? NAMES.fetch(type) { raise ArgumentError, "unknown TLV #{type.inspect}" } : (REGISTRY[type] || Unknown)
      end

      # On TLV itself, the class for the type; on a subclass, that class.
      def new(arg = nil, **fields)
        return super unless equal?(TLV)

        klass = case arg
                when String
                  raise ArgumentError, "a TLV is at least 4 octets, got #{arg.bytesize}" if arg.bytesize < 4

                  class_for(arg.unpack1('n') & 0x3fff)
                when TLV then arg.class
                when Hash, nil
                  type = (arg || fields)[:type]
                  raise ArgumentError, 'a TLV hash needs :type' if type.nil?

                  class_for(type)
                else raise ArgumentError, "invalid argument, #{arg.inspect}"
                end
        klass.new(arg, **fields)
      end

      # The TLVs in octets, one after another, and what is left when fewer
      # than four octets remain. A TLV whose Length says more than is left
      # takes what is left (RFC 5036 3.3 has no padding or alignment).
      def parse_all(octets)
        tlvs = []
        at = 0
        while octets.bytesize - at >= 4
          # The container delimits: each TLV gets its Length's octets,
          # or what is left (3.3).
          take = [4 + octets.byteslice(at + 2, 2).unpack1('n'), octets.bytesize - at].min
          tlvs << TLV.new(octets.byteslice(at, take))
          at += take
        end
        [tlvs, Codec.binary(octets.byteslice(at..) || '')]
      end

      # The fields of the class: name => [default, kind]. A kind is the
      # largest Integer, :bool, :ipv4, :ipv6, :ldp_id or :octets.
      def fields
        const_defined?(:FIELDS) ? self::FIELDS : {}
      end

      # The field a message names this TLV by when it is the only one
      # given: label: 16 for a Generic Label TLV.
      def scalar
        const_defined?(:SCALAR) ? self::SCALAR : nil
      end
    end

    BASE = %i[type u f length raw].freeze

    attr_reader :raw

    def initialize(arg = nil, **fields)
      case arg
      when nil then assign(fields)
      when Hash then assign(arg)
      when String then parse(arg)
      when TLV then parse(arg.encode)
      else raise ArgumentError, "invalid argument, #{arg.inspect}"
      end
    end

    def type
      self.class.code
    end

    def name
      self.class.tlv_name
    end

    def u?
      @u.nil? ? default_u : @u
    end

    def f?
      @f.nil? ? default_f : @f
    end

    def default_u
      self.class.default_u
    end

    def default_f
      self.class.default_f
    end

    # A value the class could not read, kept as its octets.
    def malformed?
      !@raw.nil?
    end

    def value
      @raw || encode_value
    end

    # The Length field as it goes out.
    def length
      @length || Codec.computed("#{self.class.title} TLV length", value.bytesize, Codec::U16)
    end

    def encode
      [type | (u? ? 0x8000 : 0) | (f? ? 0x4000 : 0), length].pack('nn') << value
    end

    def to_shex
      encode.unpack1('H*')
    end

    def to_hash
      h = { type: name }
      @raw ? h[:raw] = @raw : h.merge!(value_hash)
      h[:u] = u? unless u? == default_u
      h[:f] = f? unless f? == default_f
      h[:length] = @length unless @length.nil? || @length == value.bytesize
      h
    end

    # What a message gives for this TLV by name: the scalar when it is
    # all there is, else the hash without :type.
    def short
      h = to_hash.except(:type)
      s = self.class.scalar
      s && h.keys == [s] ? h[s] : h
    end

    # tcpdump 4.99's line: "Generic Label TLV (0x0200), length: 4".
    def to_s
      format('%s TLV (0x%04x), length: %d', self.class.title, type, length)
    end

    def ==(other)
      other.is_a?(TLV) && encode == other.encode
    end
    alias eql? ==

    def hash
      encode.hash
    end

    private

    # The fields, from the value's octets, or nil when they cannot be
    # read. Each class defines it with encode_value.
    def decode(_value)
      {}
    end

    def encode_value
      String.new
    end

    # The fields that differ from their default, and the scalar always.
    def value_hash
      self.class.fields.each_with_object({}) do |(name, (default, _)), h|
        v = instance_variable_get(:"@#{name}")
        h[name] = v if v != default || name == self.class.scalar
      end
    end

    def parse(octets)
      raise ArgumentError, "a TLV is at least 4 octets, got #{octets.bytesize}" if octets.bytesize < 4

      t, len = octets.unpack('nn')
      @u = (t & 0x8000) != 0
      @f = (t & 0x4000) != 0
      parse_type(t & 0x3fff)
      # Every octet given is kept, past the Length too: a TLV built short
      # comes back as built. A container hands each TLV only its own.
      v = Codec.binary(octets.byteslice(4..) || '')
      @length = len unless len == v.bytesize
      fields = decode(v)
      set_fields(fields || {})
      @raw = v if fields.nil? || encode_value != v
    end

    def parse_type(_type); end

    def assign(h)
      h = h.dup
      check_type(h.delete(:type))
      @u = h.key?(:u) ? Codec.bool(h.delete(:u)) : nil
      @f = h.key?(:f) ? Codec.bool(h.delete(:f)) : nil
      @length = h.key?(:length) ? Codec.int('length', h.delete(:length), Codec::U16) : nil
      @raw = h.key?(:raw) ? Codec.binary(h.delete(:raw)) : nil
      unknown = h.keys - self.class.fields.keys
      unless unknown.empty?
        raise ArgumentError, "unknown #{self.class.title} TLV field #{unknown.join(', ')}; " \
                             "known: #{(self.class.fields.keys + BASE).join(', ')}"
      end

      set_fields(h)
    end

    def check_type(type)
      return if type.nil? || type == name || type == self.class.code

      raise ArgumentError, "type #{type.inspect} is not #{name}"
    end

    def set_fields(h)
      self.class.fields.each do |field, (default, kind)|
        instance_variable_set(:"@#{field}", Codec.field(field, h.fetch(field, default), kind))
      end
    end

    # A TLV whose type this library does not know, kept as it came: its
    # type, its U and F bits and its value (RFC 5036 3.3, U-bit).
    class Unknown < TLV
      # Unknown TLVs default to U and F clear, as a type number alone says
      # nothing of them.
      @code = nil
      @tlv_name = nil
      @title = 'Unknown'
      @default_u = false
      @default_f = false

      FIELDS = { type: [0, 0x3fff], value: [String.new.freeze, :octets] }.freeze

      def type
        @type
      end

      def name
        @type
      end

      def value
        @raw || @value
      end

      # An unknown type is not a malformed one.
      def malformed?
        false
      end

      def to_hash
        h = { type: @type, value: @value }
        h[:u] = u? if u?
        h[:f] = f? if f?
        h[:length] = @length unless @length.nil? || @length == value.bytesize
        h
      end

      private

      def parse_type(type)
        @type = type
      end

      def check_type(type)
        @type = Codec.int('type', type, 0x3fff)
      end

      def decode(value)
        { type: @type, value: value }
      end

      def encode_value
        @value
      end

      def set_fields(h)
        @type = Codec.int('type', h.fetch(:type, @type), 0x3fff)
        @value = Codec.binary(h.fetch(:value, ''))
      end
    end
  end
end
