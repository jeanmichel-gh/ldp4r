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

require 'ldp4r'

# The handshake of the scripted peer (test/interop/peer.rb): the states
# of RFC 5036 2.5.4 up to Operational, and nothing after. Each message
# of a PDU is taken in the state the one before it left, since an
# Initialization and a KeepAlive often share a PDU.
#
#   h = Handshake.new(active: true)
#   h.start                    # => [:initialization]
#   sends, findings = h.receive(pdu)
class Handshake
  attr_reader :state

  def initialize(active:)
    @active = active
    @state = :initialized
  end

  # What to send as the connection comes up.
  def start
    return [] unless @active

    @state = :opensent
    [:initialization]
  end

  def operational? = @state == :operational

  # The messages to send, as :initialization and :keepalive, and the
  # out_of_state findings. The handshake stops at the first of those.
  def receive(pdu)
    sends = []
    pdu.messages.each do |m|
      return [sends, []] if operational?

      found = LDP::Validation.check_message_state(m, @state)
      return [sends, found] unless found.empty?

      case m
      when LDP::Message::Initialization
        if @state == :initialized
          sends.push(:initialization, :keepalive)
          @state = :openrec
        elsif @state == :opensent
          sends << :keepalive
          @state = :openrec
        end
      when LDP::Message::KeepAlive
        @state = :operational if @state == :openrec
      end
    end
    [sends, []]
  end
end
