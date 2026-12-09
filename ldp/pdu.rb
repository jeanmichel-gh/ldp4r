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

require 'ldp/message'

module LDP
  # An LDP PDU, RFC 5036 3.1: the LDP header, then one or more messages.
  #
  #   |  Version                      |         PDU Length            |
  #   |                         LDP Identifier                        |
  #   +                               +
  #
  #   PDU.new(ldp_id: '10.0.0.1:0', messages: [{ type: :keepalive, message_id: 4 }])
  #   PDU.new(version: 2, ldp_id: '10.0.0.1:0', messages: [...])   # wrong on purpose
  #   PDU.new(octets)
  #
  # PDU Length counts the LDP Identifier and the messages, not Version and
  # itself. It is worked out unless given (length:).
  #
  # A PDU read from the wire keeps a PDU Length that does not match, and
  # every octet that is not a whole message as its trailer: a message cut
  # short, or octets past the PDU Length. Its messages are read only
  # within the PDU Length; a message whose Message Length goes past it
  # keeps that length, and only what is inside.
  class PDU
    VERSION = 1
    HEADER = 10
    # RFC 5036 3.5.1.2.1: a PDU Length under 14 is too small, a fatal
    # Bad PDU Length: the LDP Identifier and the smallest message, a
    # header and a Message ID.
    MIN_LENGTH = 14
    PORT = 646

    attr_reader :version, :ldp_id, :messages, :trailer

    def initialize(arg = nil, **fields)
      case arg
      when nil then assign(fields)
      when Hash then assign(arg)
      when String then parse(arg)
      when PDU then parse(arg.encode)
      else raise ArgumentError, "invalid argument, #{arg.inspect}"
      end
    end

    # The PDU Length field as it goes out.
    def length
      @length || Codec.computed('PDU length', body.bytesize + 6, Codec::U16)
    end

    # The octets inside the PDU Length that are not whole messages.
    def cut
      @trailer.byteslice(0, [length - 6 - messages_size, 0].max) || String.new
    end

    def encode
      [@version, length].pack('nn') << Codec.ldp_id_octets(@ldp_id) << body
    end

    def to_shex
      encode.unpack1('H*')
    end

    def to_hash
      h = { ldp_id: @ldp_id, messages: @messages.map(&:to_hash) }
      h[:version] = @version unless @version == VERSION
      h[:length] = @length unless @length.nil? || @length == body.bytesize + 6
      h[:trailer] = @trailer unless @trailer.empty?
      h
    end

    # tcpdump 4.99's line: "LDP, Label-Space-ID: 10.0.0.1:0, pdu-length: 38".
    def to_s
      "LDP, Label-Space-ID: #{@ldp_id}, pdu-length: #{length}"
    end

    def ==(other)
      other.is_a?(PDU) && encode == other.encode
    end
    alias eql? ==

    def hash
      encode.hash
    end

    private

    def messages_size
      @messages.sum { _1.encode.bytesize }
    end

    def body
      @messages.map(&:encode).join.b << @trailer
    end

    def parse(octets)
      raise ArgumentError, "an LDP PDU is at least #{HEADER} octets, got #{octets.bytesize}" if octets.bytesize < HEADER

      @version, len = octets.unpack('nn')
      @ldp_id = Codec.ldp_id_text(octets.byteslice(4, 6))
      rest = octets.byteslice(HEADER..)
      inside = rest.byteslice(0, [len - 6, 0].max)
      @messages = []
      at = 0
      # A message is at least its header and Message ID (3.5); a Message
      # Length under 4 cannot hold the ID, so reading stops there.
      while inside.bytesize - at >= 8
        mlen = inside.byteslice(at + 2, 2).unpack1('n')
        break if mlen < 4

        take = [4 + mlen, inside.bytesize - at].min
        @messages << Message.new(inside.byteslice(at, take))
        at += take
      end
      @trailer = Codec.binary(rest.byteslice(at..))
      @length = len unless len == rest.bytesize + 6
    end

    def assign(h)
      unknown = h.keys - %i[version length ldp_id messages trailer]
      raise ArgumentError, "unknown PDU field #{unknown.join(', ')}" unless unknown.empty?

      @version = Codec.int('version', h.fetch(:version, VERSION), Codec::U16)
      @length = h.key?(:length) ? Codec.int('length', h[:length], Codec::U16) : nil
      @ldp_id = Codec.field('LDP Identifier', h.fetch(:ldp_id, '0.0.0.0:0'), :ldp_id)
      @messages = Array(h.fetch(:messages, [])).map { Message.new(_1) }
      @trailer = Codec.binary(h.fetch(:trailer, ''))
    end
  end
end
