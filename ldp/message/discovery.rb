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
    # The Hello message, RFC 5036 3.5.2, sent over UDP to port 646
    # (3.10.1).
    #
    #   Message::Hello.new(message_id: 1, common_hello: { hold_time: 15 }, transport_address: '10.0.0.1')
    class Hello < Message
      register 0x0100, :hello, 'Hello'
      parameters mandatory: [[:common_hello, TLV::CommonHello]],
                 optional: [[:transport_address, TLV::TransportAddress],
                            [:configuration_sequence, TLV::ConfigurationSequence],
                            [:transport_address_v6, TLV::TransportAddressV6]]
    end
  end
end
