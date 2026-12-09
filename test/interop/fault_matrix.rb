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

# docs/fault-matrix.md: what each receiver does with each entry of
# LDP::Fault's catalog, against what the RFC expects. As bfd4r's.
module FaultMatrix
  module_function

  # Each receiver's column. FRR's runs in the design's step 9
  # (routescope docs/design/protocol-conventions.md, amendment 1).
  RECEIVERS = { ldp4rd: 'ldp4rd', frr: 'FRR ldpd' }.freeze
  DEFERRED = 'deferred: step 9'

  # Why ldp4rd cannot be set up to meet an entry yet, as
  # test/functional/faults_test.rb's NOT_REACHED.
  NOT_RUN = {
    advertisement_mode: 'ldp4rd accepts the mode the 3.5.3 rule picks, always',
    max_pdu_length: 'ldp4rd accepts every Max PDU Length',
    end_of_lib_unasked: 'ldp4rd always announces Unrecognized Notification'
  }.freeze

  def expects(e)
    case e[:action]
    when :close then "close, #{e[:status]}"
    when :notify then "notify, #{e[:status]}"
    when :use_first then 'use the first'
    when :drop then 'drop'
    when :ignore_message then 'ignore the message'
    else 'record'
    end
  end

  # What ldp4rd did, as measured: the Notifications it sent after the
  # fault, whether the session is Operational, and for an advisory
  # fault whether its state changed.
  # probe: for no_hello, whether ldp4rd closed the connection the entry
  # came on; the other session is then the sim's own, kept.
  def outcome(notes:, operational:, unchanged: nil, transport: nil, probe: nil)
    sent = notes.empty? ? 'no Notification' : notes.map { |n| "#{n['status']}#{' (fatal)' if n['fatal']}" }.uniq.join(', ')
    parts = [sent]
    parts << (probe['closed'] ? 'its connection closed' : 'its connection left open') if probe
    parts << if probe then operational ? 'the adjacent session kept' : 'the adjacent session closed'
             else operational ? 'session kept' : 'session closed'
             end
    parts << (unchanged ? 'state unchanged' : 'state changed') unless unchanged.nil?
    parts << "uses #{transport}" if transport
    parts.join('; ')
  end

  # Does +outcome+ do what the RFC expects? nil when it says nothing.
  def agrees?(e, out)
    return nil if out.nil? || out.start_with?('not run', 'deferred')

    case e[:action]
    when :close
      out.include?("#{e[:status]} (fatal)") && out.match?(/; (session|its connection) closed/)
    when :notify
      out.match?(/(\A|, )#{e[:status]}(;|,)/) && out.include?('session kept') && out.include?('state unchanged')
    when :use_first then out.include?('uses 10.0.0.2')
    when :drop then out.start_with?('dropped') && out.include?('session kept')
    when :ignore_message then out.start_with?('ignored')
    end
  end

  def cell(e, out)
    return out if out.nil?

    agrees?(e, out) == false ? "**#{out}**" : out
  end

  def render(rows, versions:, date:, kernel:)
    lines = []
    lines << '# The fault matrix'
    lines << ''
    lines << 'What each receiver does with each crafted PDU of `LDP::Fault`\'s catalog,'
    lines << "against what the RFC expects. As bfd4r's `docs/fault-matrix.md`."
    lines << ''
    lines << "**Generated** by `test/interop/fault_matrix_test.rb` on #{date}, Linux #{kernel},"
    lines << "#{versions}. Do not edit it by hand; run again, as root:"
    lines << ''
    lines << '```sh'
    lines << 'sudo LDP4R_MATRIX_DOC=docs/fault-matrix.md ruby -I. test/interop/fault_matrix_test.rb'
    lines << '```'
    lines << ''
    lines << 'ldp4r-sim and ldp4rd run in two network namespaces joined by a veth pair.'
    lines << 'ldp4r-sim has the higher transport address, so it is the active side.'
    lines << 'Before each entry it starts a fresh peer, brings the session to'
    lines << 'Operational and maps a label for a prefix whose next hop it is, so'
    lines << 'ldp4rd has a binding, a label route and an overlay in its kernel. Then:'
    lines << ''
    lines << '- An entry on the session goes on the session, as `POST /api/fault`.'
    lines << '- An entry for a state before Operational replaces the peer\'s own'
    lines << '  Initialization, or the KeepAlive after it, in the next session.'
    lines << '- `no_hello` goes on a connection of its own, from an address no'
    lines << '  adjacency names. Its cell says whether ldp4rd closed that'
    lines << '  connection, and kept the session with the adjacent peer.'
    lines << '- An entry over UDP goes as a Hello.'
    lines << '- `gtsm_ttl` goes on a session with GTSM, both Hellos with G, sent with'
    lines << '  TTL 254 for 3 s. Its cell counts `TCPMinTTLDrop` in ldp4rd\'s'
    lines << '  namespace, and the KeepAlives ldp4rd read, over 2 s.'
    lines << '- `hello_without_password` goes to an ldp4rd started again with a'
    lines << '  password for another LSR only. Its cell says whether ldp4rd made an'
    lines << '  adjacency with ldp4r-sim (`show.discovery`).'
    lines << ''
    lines << 'A cell says which Notifications ldp4rd sent, read by ldp4r-sim, and'
    lines << 'whether ldp4rd kept the session (`ldp4r-cli show.neighbors`). For an'
    lines << 'advisory entry it also says whether ldp4rd\'s state is unchanged:'
    lines << '`show.bindings`, `show.labels`, and the kernel\'s label routes and'
    lines << 'overlays (`ip -j -f mpls route`, `ip -j route show proto ldp`), before'
    lines << 'and after. For `two_transport_addresses`, the transport address'
    lines << '`show.discovery` gives the adjacency.'
    lines << ''
    lines << 'A cell in bold differs from what the RFC expects. "record" means the'
    lines << 'RFC does not say what a receiver does: the matrix records it.'
    lines << ''
    lines << "| Case | What | RFC expects | #{RECEIVERS.values.join(' | ')} |"
    lines << "| --- | --- | --- |#{' --- |' * RECEIVERS.size}"
    rows.each do |r|
      cells = RECEIVERS.keys.map { |k| cell(r, r[k]) }
      lines << "| `#{r[:name]}` | #{r[:description]} | #{expects(r)} (#{r[:rfc].sub('RFC ', '')}) | #{cells.join(' | ')} |"
    end
    lines << ''
    lines << "FRR's column is deferred to the design's step 9: FRR's behaviour comes"
    lines << 'after the required gate (routescope `docs/design/protocol-conventions.md`,'
    lines << 'amendment 1). "not run" names why ldp4rd cannot be set up to meet an'
    lines << 'entry yet.'
    lines << ''
    differ = rows.flat_map do |r|
      RECEIVERS.filter_map { |k, label| "#{label} on `#{r[:name]}`" if agrees?(r, r[k]) == false }
    end
    lines << if differ.empty?
               'Every receiver run does what the RFC expects in every case it was given.'
             else
               "Differs from the RFC: #{differ.join(', ')}. Why is not known here."
             end
    "#{lines.join("\n")}\n"
  end
end
