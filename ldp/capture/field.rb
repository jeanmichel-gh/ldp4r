#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of LDP4R.
# SPDX-License-Identifier: BSD-2-Clause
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
