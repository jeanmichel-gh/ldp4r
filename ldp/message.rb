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
require 'ldp/tlv/fec'
require 'ldp/tlv/label'
require 'ldp/tlv/address_list'
require 'ldp/tlv/loop_detection'
require 'ldp/tlv/status'
require 'ldp/tlv/hello'
require 'ldp/tlv/session'
require 'ldp/tlv/capability'

module LDP
  # An LDP message, RFC 5036 3.5:
  #
  #   |U|   Message Type              |      Message Length           |
  #   |                     Message ID                                |
  #   |                     Mandatory Parameters                      |
  #   |                     Optional Parameters                       |
  #
  # Every parameter of every message is a TLV, so a message is its
  # header and a list of TLVs. Each class names its TLVs: the mandatory
  # ones in the order 3.5 gives, then the optional ones.
  #
  #   Message::LabelMapping.new(message_id: 7, fec: [{ prefix: '10.0.0.2/32' }], label: 16)
  #   Message.new(type: :keepalive, message_id: 4)
  #   Message.new(octets)
  #
  # A named TLV takes its scalar (label: 16) or a hash
  # (label: { label: 16, u: true }). TLVs after the named ones go in
  # optional:, and tlvs: gives the whole list in any order, in place of
  # names, for a message with its parameters out of order or missing.
  # Named TLVs that are not given are left out: building is never
  # validated.
  #
  # A message read from the wire keeps a Message Length that says more
  # than came, and octets after its last whole TLV as its trailer.
  class Message
    REGISTRY = {}
    NAMES = {}

    class << self
      attr_reader :code, :message_name, :title

      def register(code, name, title)
        @code = code
        @message_name = name
        @title = title
        Message::REGISTRY[code] = self
        Message::NAMES[name] = self
      end

      def class_for(type)
        type.is_a?(Symbol) ? NAMES.fetch(type) { raise ArgumentError, "unknown message #{type.inspect}" } : (REGISTRY[type] || Unknown)
      end

      # [key, TLV class], in the order 3.5 gives them.
      def mandatory
        const_defined?(:MANDATORY) ? self::MANDATORY : []
      end

      def optional
        const_defined?(:OPTIONAL) ? self::OPTIONAL : []
      end

      def named
        mandatory + optional
      end

      def new(arg = nil, **fields)
        return super unless equal?(Message)

        klass = case arg
                when String
                  raise ArgumentError, "a message is at least 4 octets, got #{arg.bytesize}" if arg.bytesize < 4

                  class_for(arg.unpack1('n') & 0x7fff)
                when Message then arg.class
                when Hash, nil
                  type = (arg || fields)[:type]
                  raise ArgumentError, 'a message hash needs :type' if type.nil?

                  class_for(type)
                else raise ArgumentError, "invalid argument, #{arg.inspect}"
                end
        klass.new(arg, **fields)
      end

      # The message's TLVs by name, in the order 3.5 gives them, with a
      # reader each: message.label is its TLV::GenericLabel.
      def parameters(mandatory: [], optional: [])
        const_set(:MANDATORY, mandatory.freeze)
        const_set(:OPTIONAL, optional.freeze)
        (mandatory + optional).each do |key, tlv_class|
          define_method(key) { @tlvs.find { _1.instance_of?(tlv_class) } }
        end
      end
    end

    BASE = %i[type u length message_id tlvs optional trailer].freeze

    attr_reader :message_id, :tlvs, :trailer

    def initialize(arg = nil, **fields)
      case arg
      when nil then assign(fields)
      when Hash then assign(arg)
      when String then parse(arg)
      when Message then parse(arg.encode)
      else raise ArgumentError, "invalid argument, #{arg.inspect}"
      end
    end

    def type
      self.class.code
    end

    def name
      self.class.message_name
    end

    def u?
      @u
    end

    def length
      @length || Codec.computed("#{self.class.title} Message length", body.bytesize + 4, Codec::U16)
    end

    def encode
      [type | (@u ? 0x8000 : 0), length, @message_id].pack('nnN') << body
    end

    def to_shex
      encode.unpack1('H*')
    end

    # The named form when it gives the same octets back, else tlvs:.
    def to_hash
      h = { type: name, message_id: @message_id }
      named = named_hash
      if named && self.class.new(h.merge(named)).encode == base_message.encode
        h.merge!(named)
      else
        h[:tlvs] = @tlvs.map(&:to_hash)
      end
      h[:u] = true if @u
      h[:length] = @length unless @length.nil? || @length == body.bytesize + 4
      h[:trailer] = @trailer unless @trailer.empty?
      h
    end

    # tcpdump 4.99's line: "Label Mapping Message (0x0400), length: 24,
    # Message ID: 0x00000006".
    def to_s
      format('%s Message (0x%04x), length: %d, Message ID: 0x%08x', self.class.title, type, length, @message_id)
    end

    def ==(other)
      other.is_a?(Message) && encode == other.encode
    end
    alias eql? ==

    def hash
      encode.hash
    end

    private

    def body
      @tlvs.map(&:encode).join.b << @trailer
    end

    # The message without its trailer, u bit or Length: what the named
    # form describes.
    def base_message
      Message.new(type: name, message_id: @message_id, tlvs: @tlvs)
    end

    def named_hash
      h = {}
      i = 0
      self.class.named.each do |key, klass|
        tlv = @tlvs[i]
        next unless tlv.instance_of?(klass) && !tlv.malformed?

        h[key] = tlv.short
        i += 1
      end
      h[:optional] = @tlvs[i..].map(&:to_hash) if i < @tlvs.size
      h
    end

    def parse(octets)
      raise ArgumentError, "a message is at least 8 octets, got #{octets.bytesize}" if octets.bytesize < 8

      t, len, @message_id = octets.unpack('nnN')
      @u = (t & 0x8000) != 0
      parse_type(t & 0x7fff)
      # Every octet given is kept, past the Message Length too. A PDU
      # hands each message only its own (PDU#parse).
      b = Codec.binary(octets.byteslice(8..) || '')
      @tlvs, @trailer = TLV.parse_all(b)
      @length = len unless len == b.bytesize + 4
    end

    def parse_type(_type); end

    def check_type(type)
      return if type.nil? || type == name || type == self.class.code

      raise ArgumentError, "type #{type.inspect} is not #{name}"
    end

    def assign(h)
      check_type(h[:type])
      keys = self.class.named.map(&:first)
      unknown = h.keys - BASE - keys
      raise ArgumentError, "unknown #{self.class.title} field #{unknown.join(', ')}; known: #{(BASE + keys).join(', ')}" unless unknown.empty?
      raise ArgumentError, 'tlvs: gives every TLV; it does not go with named ones' if h.key?(:tlvs) && (h.keys & (keys + [:optional])).any?

      @u = Codec.bool(h.fetch(:u, false))
      @length = h.key?(:length) ? Codec.int('length', h[:length], Codec::U16) : nil
      @message_id = Codec.int('message id', h.fetch(:message_id, 0), Codec::U32)
      @trailer = Codec.binary(h.fetch(:trailer, ''))
      @tlvs = if h.key?(:tlvs)
                h[:tlvs].map { TLV.new(_1) }
              else
                self.class.named.filter_map { |key, klass| h.key?(key) && named_tlv(klass, h[key]) } +
                  Array(h[:optional]).map { TLV.new(_1) }
              end
    end

    def named_tlv(klass, value)
      return klass.new(value) if value.is_a?(TLV) || value.is_a?(Hash)
      raise ArgumentError, "#{klass.tlv_name} takes a hash" unless klass.scalar

      klass.new(klass.scalar => value)
    end

    # A message whose type this library does not know: its type, U bit
    # and every octet after its Message Length, kept as they came
    # (3.5, U-bit).
    class Unknown < Message
      @title = 'Unknown'

      attr_reader :value

      def type
        @type
      end

      def name
        @type
      end

      def length
        @length || Codec.computed('Unknown Message length', @value.bytesize, Codec::U16)
      end

      def message_id
        @value.bytesize >= 4 ? @value.unpack1('N') : nil
      end

      def encode
        [@type | (@u ? 0x8000 : 0), length].pack('nn') << @value
      end

      def tlvs
        []
      end

      def trailer
        String.new
      end

      def to_hash
        h = { type: @type, value: @value }
        h[:u] = true if @u
        h[:length] = @length unless @length.nil? || @length == @value.bytesize
        h
      end

      def to_s
        format('Unknown Message (0x%04x), length: %d', @type, length)
      end

      private

      def parse(octets)
        t, len = octets.unpack('nn')
        @u = (t & 0x8000) != 0
        @type = t & 0x7fff
        @value = Codec.binary(octets.byteslice(4..) || '')
        @length = len unless len == @value.bytesize
      end

      def assign(h)
        unknown = h.keys - %i[type u length value]
        raise ArgumentError, "unknown message field #{unknown.join(', ')}" unless unknown.empty?

        @type = Codec.int('type', h.fetch(:type), 0x7fff)
        @u = Codec.bool(h.fetch(:u, false))
        @length = h.key?(:length) ? Codec.int('length', h[:length], Codec::U16) : nil
        @value = Codec.binary(h.fetch(:value, ''))
      end
    end
  end
end

require 'ldp/message/notification'
require 'ldp/message/discovery'
require 'ldp/message/session'
require 'ldp/message/address'
require 'ldp/message/label'
require 'ldp/message/capability'
