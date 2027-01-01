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
    # The Notification message, RFC 5036 3.5.1: a Status TLV, then the
    # optional parameters of 3.5.1, the Returned TLVs of RFC 5561 8, and
    # the FEC TLV that RFC 5919 4 adds to an End-of-LIB.
    #
    #   Message::Notification.new(message_id: 9, status: { code: :shutdown })
    #   Message::Notification.new(status: { code: :end_of_lib }, fec: [{ typed_wildcard: :prefix, family: 1 }])
    class Notification < Message
      register 0x0001, :notification, 'Notification'
      parameters mandatory: [[:status, TLV::Status]],
                 optional: [[:extended_status, TLV::ExtendedStatus], [:returned_pdu, TLV::ReturnedPdu],
                            [:returned_message, TLV::ReturnedMessage], [:returned_tlvs, TLV::ReturnedTlvs],
                            [:fec, TLV::FEC]]
    end
  end
end
