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
    # The Initialization message, RFC 5036 3.5.3. Capability Parameters
    # (RFC 5561 6) are optional TLVs after the Common Session Parameters.
    #
    #   Message::Initialization.new(message_id: 3,
    #     common_session: { keepalive_time: 180, receiver_ldp_id: '10.0.0.1:0' },
    #     optional: [{ type: :dynamic_announcement }])
    class Initialization < Message
      register 0x0200, :initialization, 'Initialization'
      parameters mandatory: [[:common_session, TLV::CommonSession]]
    end

    # The KeepAlive message, RFC 5036 3.5.4: no parameters. tcpdump
    # spells it "Keepalive".
    class KeepAlive < Message
      register 0x0201, :keepalive, 'Keepalive'
      parameters
    end
  end
end
