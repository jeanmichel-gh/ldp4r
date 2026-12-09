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

module LDP
  class TLV
    # The Status TLV, RFC 5036 3.4.6:
    #
    #   |U|F| Status (0x0300)           |      Length                   |
    #   |E|F|                 Status Data                               |
    #   |                     Message ID                                |
    #   |      Message Type             |
    #
    #   TLV::Status.new(code: :shutdown)
    #   TLV::Status.new(code: :end_of_lib, message_type: 0)
    #
    # code is the Status Data, by name from 3.9's table (and RFC 5561 8,
    # RFC 5919 4) or a number. fatal is the E bit, the table's unless
    # given; forward the status code's F bit. The TLV's own F bit "SHOULD
    # be the same as the setting of the F-bit in the Status Code field".
    class Status < TLV
      register 0x0300, :status, 'Status'

      # name => [Status Data, E], RFC 5036 3.9, then RFC 5561 12 and
      # RFC 5919 7.
      CODES = {
        success: [0x00, false],
        bad_ldp_identifier: [0x01, true],
        bad_protocol_version: [0x02, true],
        bad_pdu_length: [0x03, true],
        unknown_message_type: [0x04, false],
        bad_message_length: [0x05, true],
        unknown_tlv: [0x06, false],
        bad_tlv_length: [0x07, true],
        malformed_tlv_value: [0x08, true],
        hold_timer_expired: [0x09, true],
        shutdown: [0x0a, true],
        loop_detected: [0x0b, false],
        unknown_fec: [0x0c, false],
        no_route: [0x0d, false],
        no_label_resources: [0x0e, false],
        label_resources_available: [0x0f, false],
        session_rejected_no_hello: [0x10, true],
        session_rejected_advertisement_mode: [0x11, true],
        session_rejected_max_pdu_length: [0x12, true],
        session_rejected_label_range: [0x13, true],
        keepalive_timer_expired: [0x14, true],
        label_request_aborted: [0x15, false],
        missing_message_parameters: [0x16, false],
        unsupported_address_family: [0x17, false],
        session_rejected_bad_keepalive_time: [0x18, true],
        internal_error: [0x19, true],
        unsupported_capability: [0x2e, false],
        end_of_lib: [0x2f, false]
      }.freeze
      E_BIT = 0x8000_0000
      F_BIT = 0x4000_0000
      DATA = 0x3fff_ffff

      FIELDS = { code: [0, DATA], fatal: [nil, :bool], forward: [false, :bool],
                 message_id: [0, Codec::U32], message_type: [0, Codec::U16] }.freeze

      attr_reader :code, :message_id, :message_type

      def self.code_for(name)
        name.is_a?(Symbol) ? CODES.fetch(name) { raise ArgumentError, "unknown status #{name.inspect}" }[0] : name
      end

      # The Status Data's name, or its number when 3.9 has none.
      def code_name
        CODES.find { |_, (data, _)| data == @code }&.first || @code
      end

      # The E bit: fatal.
      def fatal?
        @fatal.nil? ? (CODES.values.find { _1[0] == @code }&.last || false) : @fatal
      end

      def forward?
        @forward
      end

      # The TLV's F bit follows the status code's unless given.
      def default_f
        @forward
      end

      # The 32-bit Status Code as it goes out.
      def status_code
        @code | (fatal? ? E_BIT : 0) | (@forward ? F_BIT : 0)
      end

      private

      def decode(value)
        return nil unless value.bytesize == 10

        sc, id, type = value.unpack('NNn')
        { code: sc & DATA, fatal: (sc & E_BIT) != 0, forward: (sc & F_BIT) != 0, message_id: id, message_type: type }
      end

      def encode_value
        [status_code, @message_id, @message_type].pack('NNn')
      end

      def value_hash
        h = { code: code_name }
        fixed = CODES.values.find { _1[0] == @code }&.last || false
        h[:fatal] = fatal? unless fatal? == fixed
        h[:forward] = true if @forward
        h[:message_id] = @message_id unless @message_id.zero?
        h[:message_type] = @message_type unless @message_type.zero?
        h
      end

      def set_fields(h)
        @code = Codec.int('status code', Status.code_for(h.fetch(:code, 0)), DATA)
        @fatal = h[:fatal].nil? ? nil : Codec.bool(h[:fatal])
        @forward = Codec.bool(h.fetch(:forward, false))
        @message_id = Codec.int('message id', h.fetch(:message_id, 0), Codec::U32)
        t = h.fetch(:message_type, 0)
        t = Message.class_for(t).code if t.is_a?(Symbol) && defined?(Message)
        @message_type = Codec.int('message type', t, Codec::U16)
      end
    end

    # The Extended Status TLV, RFC 5036 3.5.1: four octets that add to a
    # Notification's status.
    class ExtendedStatus < TLV
      register 0x0301, :extended_status, 'Extended Status'
      FIELDS = { code: [0, Codec::U32] }.freeze
      SCALAR = :code

      attr_reader :code

      private

      def decode(value)
        value.bytesize == 4 ? { code: value.unpack1('N') } : nil
      end

      def encode_value
        [@code].pack('N')
      end
    end

    # A TLV whose value is octets the sender returns: Returned PDU and
    # Returned Message (RFC 5036 3.5.1), Returned TLVs (RFC 5561 8).
    class Returned < TLV
      FIELDS = { octets: [String.new.freeze, :octets] }.freeze
      SCALAR = :octets

      attr_reader :octets

      private

      def decode(value)
        { octets: value }
      end

      def encode_value
        @octets.dup
      end
    end

    class ReturnedPdu < Returned
      register 0x0302, :returned_pdu, 'Returned PDU'
    end

    class ReturnedMessage < Returned
      register 0x0303, :returned_message, 'Returned Message'
    end

    # RFC 5561 8: "The U-bit setting for a Returned TLVs TLV in a
    # Notification message SHOULD be 1, and the F-bit setting SHOULD be 0."
    class ReturnedTlvs < Returned
      register 0x0304, :returned_tlvs, 'Returned TLVs', u: true
    end
  end
end
