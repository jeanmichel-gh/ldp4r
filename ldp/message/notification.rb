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
