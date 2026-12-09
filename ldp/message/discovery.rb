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
