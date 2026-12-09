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
