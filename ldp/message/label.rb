#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of LDP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'ldp/message'

module LDP
  class Message
    # The Label Mapping message, RFC 5036 3.5.7: a FEC TLV, a Label TLV,
    # and optionally the Label Request Message ID, Hop Count and Path
    # Vector.
    #
    #   Message::LabelMapping.new(message_id: 7, fec: [{ prefix: '10.0.0.2/32' }], label: 16)
    class LabelMapping < Message
      register 0x0400, :label_mapping, 'Label Mapping'
      parameters mandatory: [[:fec, TLV::FEC], [:label, TLV::GenericLabel]],
                 optional: [[:label_request_message_id, TLV::LabelRequestMessageId],
                            [:hop_count, TLV::HopCount], [:path_vector, TLV::PathVector]]
    end

    # The Label Request message, RFC 5036 3.5.8.
    class LabelRequest < Message
      register 0x0401, :label_request, 'Label Request'
      parameters mandatory: [[:fec, TLV::FEC]],
                 optional: [[:hop_count, TLV::HopCount], [:path_vector, TLV::PathVector]]
    end

    # The Label Withdraw message, RFC 5036 3.5.10: a FEC TLV, and
    # optionally the label.
    class LabelWithdraw < Message
      register 0x0402, :label_withdraw, 'Label Withdraw'
      parameters mandatory: [[:fec, TLV::FEC]], optional: [[:label, TLV::GenericLabel]]
    end

    # The Label Release message, RFC 5036 3.5.11. A Status TLV may ride
    # as an optional parameter (3.4.6), as Loop Detected does (3.4.5.1.2).
    class LabelRelease < Message
      register 0x0403, :label_release, 'Label Release'
      parameters mandatory: [[:fec, TLV::FEC]], optional: [[:label, TLV::GenericLabel], [:status, TLV::Status]]
    end

    # The Label Abort Request message, RFC 5036 3.5.9: a FEC TLV and the
    # Label Request Message ID it aborts.
    class LabelAbortRequest < Message
      register 0x0404, :label_abort_request, 'Label Abort Request'
      parameters mandatory: [[:fec, TLV::FEC], [:label_request_message_id, TLV::LabelRequestMessageId]]
    end
  end
end
