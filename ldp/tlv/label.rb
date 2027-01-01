#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of LDP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'ldp/tlv'

module LDP
  class TLV
    # The Generic Label TLV, RFC 5036 3.4.2.1: "a 20-bit label value
    # represented as a 20-bit number in a 4 octet field". FRR 10.7.1 puts
    # it in the low 20 bits (label 16 is 00000010, measured). Any 32-bit
    # value goes out, for negative tests. Label 3 is Implicit NULL
    # (3.10.2).
    class GenericLabel < TLV
      register 0x0200, :generic_label, 'Generic Label'
      FIELDS = { label: [3, Codec::U32] }.freeze
      SCALAR = :label
      IMPLICIT_NULL = 3

      attr_reader :label

      private

      def decode(value)
        value.bytesize == 4 ? { label: value.unpack1('N') } : nil
      end

      def encode_value
        [@label].pack('N')
      end
    end

    # The Label Request Message ID TLV, RFC 5036 3.5.7 and 3.5.9: the
    # Message ID of a Label Request.
    class LabelRequestMessageId < TLV
      register 0x0600, :label_request_message_id, 'Label Request Message ID'
      FIELDS = { message_id: [0, Codec::U32] }.freeze
      SCALAR = :message_id

      attr_reader :message_id

      private

      def decode(value)
        value.bytesize == 4 ? { message_id: value.unpack1('N') } : nil
      end

      def encode_value
        [@message_id].pack('N')
      end
    end
  end
end
