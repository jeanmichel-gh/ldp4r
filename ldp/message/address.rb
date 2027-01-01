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
    # The Address message, RFC 5036 3.5.5: the sender's interface
    # addresses, which tell which peer is a route's next hop.
    #
    #   Message::Address.new(message_id: 5, address_list: ['10.77.0.11', '10.0.0.1'])
    class Address < Message
      register 0x0300, :address, 'Address'
      parameters mandatory: [[:address_list, TLV::AddressList]]
    end

    # The Address Withdraw message, RFC 5036 3.5.6.
    class AddressWithdraw < Message
      register 0x0301, :address_withdraw, 'Address Withdraw'
      parameters mandatory: [[:address_list, TLV::AddressList]]
    end
  end
end
