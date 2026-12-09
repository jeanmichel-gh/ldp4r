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

module LDP
  # A packet capture's fields, in the shape routescope's packet pane reads
  # and bfd4r's, ospfv2's and isis's dissectors print:
  #
  #   { name:, offset:, length:, value:, show:, mask:, pdu:, children: }
  #
  # offset and length are in octets from the start of the frame's hex,
  # or, with pdu: true, from the start of the reassembled PDU's pdu_hex
  # (routescope docs/design/ldp.md, "Capture: frames, not messages").
  # mask is a field's bits within its octets, big endian. value is what
  # the wire holds: an Integer, or the octets as hex. show is the text for
  # a person. Keys with no value are left out.
  module Capture
    module_function

    def field(name, offset, length, value = nil, show = nil, mask: nil, pdu: nil, children: nil)
      h = { name: name, offset: offset, length: length }
      h[:value] = value unless value.nil?
      h[:show] = show unless show.nil?
      h[:mask] = mask if mask
      h[:pdu] = true if pdu
      h[:children] = children if children && !children.empty?
      h
    end

    def hex(octets)
      octets.unpack1('H*')
    end
  end
end
