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
    # The Capability message, RFC 5561 4: Capability Parameters only, to
    # change a capability's state after the session is up.
    #
    #   Message::Capability.new(optional: [{ type: :typed_wildcard_capability, state: false }])
    class Capability < Message
      register 0x0202, :capability, 'Capability'
      parameters
    end
  end
end
