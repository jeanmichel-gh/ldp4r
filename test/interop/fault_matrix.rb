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

require 'json'

# docs/fault-matrix.md: what each receiver does with each entry of
# LDP::Fault's catalog, against what the RFC expects, and what FRR's
# ldpd does with each of LDP::Behaviour's scripts. As bfd4r's.
#
# Each column is measured by its own test and kept in
# docs/fault-matrix.json; the document is rendered from that file, so
# one column can be run again without the other:
#
#   test/interop/fault_matrix_test.rb      ldp4rd's column, required
#   test/interop/fault_matrix_frr_test.rb  FRR's column and the
#                                          behaviours, step 9
module FaultMatrix
  module_function

  ROOT = File.expand_path('../..', __dir__)
  DATA = File.join(ROOT, 'docs/fault-matrix.json')
  DOC = File.join(ROOT, 'docs/fault-matrix.md')

  RECEIVERS = { ldp4rd: 'ldp4rd', frr: 'FRR ldpd' }.freeze

  # Why a receiver cannot be set up to meet an entry, as
  # test/functional/faults_test.rb's NOT_REACHED. FRR's are checked
  # when its column runs: the test fails if one no longer holds.
  NOT_RUN = {
    ldp4rd: {
      advertisement_mode: 'ldp4rd accepts the mode the 3.5.3 rule picks, always',
      max_pdu_length: 'ldp4rd accepts every Max PDU Length',
      end_of_lib_unasked: 'ldp4rd always announces Unrecognized Notification'
    },
    frr: {
      advertisement_mode: 'FRR 10.7.1 has no setting for Downstream on Demand under mpls ldp',
      end_of_lib_unasked: 'FRR announces Unrecognized Notification (0x0603) in its Initialization'
    }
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

  # What a receiver did, as measured: the Notifications it sent after the
  # fault, whether the session is Operational, and for an advisory
  # fault whether its state changed.
  # probe: for no_hello, whether the receiver closed the connection the
  # entry came on; the other session is then the sim's own, kept.
  # reopened: the session went down and a new one came up before the
  # check, as the sim, the active side, connects again at once.
  def outcome(notes:, operational:, unchanged: nil, transport: nil, probe: nil, reopened: false)
    sent = notes.empty? ? 'no Notification' : notes.map { |n| "#{n['status']}#{' (fatal)' if n['fatal']}" }.uniq.join(', ')
    parts = [sent]
    parts << (probe['closed'] ? 'its connection closed' : 'its connection left open') if probe
    parts << if probe then operational ? 'the adjacent session kept' : 'the adjacent session closed'
             elsif reopened then 'session closed, a new one up after'
             else operational ? 'session kept' : 'session closed'
             end
    parts << (unchanged ? 'state unchanged' : 'state changed') unless unchanged.nil?
    parts << "uses #{transport}" if transport
    parts.join('; ')
  end

  # Does +outcome+ do what the RFC expects? nil when it says nothing.
  def agrees?(e, out)
    return nil if out.nil? || out.start_with?('not run', 'not measured')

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
    return 'not measured' if out.nil?

    agrees?(e, out) == false ? "**#{out}**" : out
  end

  def load(path = DATA)
    File.exist?(path) ? JSON.parse(File.read(path)) : {}
  end

  # One column's run written into +path+, and the document rendered
  # again from the whole file.
  def save(key, run, path: DATA, doc: DOC)
    data = load(path).merge(key.to_s => run)
    File.write(path, "#{JSON.pretty_generate(data)}\n")
    File.write(doc, render(data))
  end

  def run_line(run, test)
    "`#{test}`, #{run['date']}, Linux #{run['kernel']}, #{run['versions']}"
  end

  def render(data)
    catalog = LDP::Fault.catalog
    cells = RECEIVERS.keys.to_h { [_1, data.dig(_1.to_s, 'cells') || {}] }
    lines = []
    lines << '# The fault matrix'
    lines << ''
    lines << 'What each receiver does with each crafted PDU of `LDP::Fault`\'s catalog,'
    lines << "against what the RFC expects, and what FRR's ldpd does with each of"
    lines << "`LDP::Behaviour`'s scripts. As bfd4r's `docs/fault-matrix.md`."
    lines << ''
    lines << '**Generated** from `docs/fault-matrix.json`, which each column\'s test'
    lines << 'writes. Do not edit either by hand; run a column again, as root:'
    lines << ''
    lines << '```sh'
    lines << 'sudo LDP4R_MATRIX_DOC=1 ruby -I. test/interop/fault_matrix_test.rb'
    lines << 'sudo LDP4R_MATRIX_DOC=1 LDP4R_FRR_IMAGE=quay.io/frrouting/frr:10.7.1 ruby -I. test/interop/fault_matrix_frr_test.rb'
    lines << '```'
    lines << ''
    lines << "- ldp4rd: #{data['ldp4rd'] ? run_line(data['ldp4rd'], 'fault_matrix_test.rb') : 'not run'}."
    lines << "- FRR ldpd: #{data['frr'] ? run_line(data['frr'], 'fault_matrix_frr_test.rb') : 'not run'}."
    lines << ''
    lines << 'ldp4r-sim and the receiver run in two network namespaces joined by a'
    lines << 'veth pair. ldp4r-sim has the higher transport address, so it is the'
    lines << 'active side. Before each entry it starts a fresh peer, brings the'
    lines << 'session to Operational and maps a label for a prefix whose next hop it'
    lines << 'is, so the receiver has a binding and a label route in its kernel.'
    lines << 'Then:'
    lines << ''
    lines << '- An entry on the session goes on the session, as `POST /api/fault`.'
    lines << '- An entry for a state before Operational replaces the peer\'s own'
    lines << '  Initialization, or the KeepAlive after it, in the next session.'
    lines << '- `no_hello` goes on a connection of its own, from an address no'
    lines << '  adjacency names. Its cell says whether the receiver closed that'
    lines << '  connection, and kept the session with the adjacent peer.'
    lines << '- An entry over UDP goes as a Hello.'
    lines << '- `gtsm_ttl` goes on a session with GTSM, both Hellos with G, sent with'
    lines << '  TTL 254 for 3 s. Its cell counts `TCPMinTTLDrop` in the receiver\'s'
    lines << '  namespace, and the KeepAlives the receiver read, over 2 s.'
    lines << '- `hello_without_password` goes to a receiver with a TCP MD5 password'
    lines << '  for another LSR only. Its cell says whether the receiver made an'
    lines << '  adjacency with ldp4r-sim.'
    lines << ''
    lines << 'A cell says which Notifications the receiver sent, read by ldp4r-sim,'
    lines << 'and whether it kept the session. For an advisory entry it also says'
    lines << 'whether the receiver\'s state is unchanged, before and after. ldp4rd'
    lines << 'is read with `ldp4r-cli` (`show.neighbors`, `show.bindings`,'
    lines << '`show.labels`, `show.discovery`); FRR with vtysh (`show mpls ldp'
    lines << 'neighbor`, `binding`, `discovery` and `show mpls table`, as JSON);'
    lines << 'both with the kernel\'s label routes and routes (`ip -j`).'
    lines << ''
    lines << 'A cell in bold differs from what the RFC expects. "record" means the'
    lines << 'RFC does not say what a receiver does: the matrix records it. "not'
    lines << 'run" names why a receiver cannot be set up to meet an entry.'
    lines << ''
    lines << "| Case | What | RFC expects | #{RECEIVERS.values.join(' | ')} |"
    lines << "| --- | --- | --- |#{' --- |' * RECEIVERS.size}"
    catalog.each do |e|
      row = RECEIVERS.keys.map { |k| cell(e, cells[k][e[:name].to_s]) }
      lines << "| `#{e[:name]}` | #{e[:description]} | #{expects(e)} (#{e[:rfc].sub('RFC ', '')}) | #{row.join(' | ')} |"
    end
    lines << ''
    differ = catalog.flat_map do |e|
      RECEIVERS.filter_map { |k, label| "#{label} on `#{e[:name]}`" if agrees?(e, cells[k][e[:name].to_s]) == false }
    end
    lines << if differ.empty?
               'Every receiver run does what the RFC expects in every case it was given.'
             else
               "Differs from the RFC: #{differ.join(', ')}."
             end
    lines << ''
    lines << '## Where FRR differs from ldp4rd'
    lines << ''
    lines << 'Each entry both receivers ran whose cells are not the same.'
    lines << ''
    both = catalog.select do |e|
      a = cells[:ldp4rd][e[:name].to_s]
      b = cells[:frr][e[:name].to_s]
      a && b && !a.start_with?('not run') && !b.start_with?('not run') && a != b
    end
    if both.empty?
      lines << 'None.'
    else
      both.each do |e|
        n = e[:name].to_s
        lines << "- `#{n}`: ldp4rd #{cells[:ldp4rd][n]}. FRR #{cells[:frr][n]}."
      end
    end
    lines.concat(render_behaviours(data['behaviours']))
    "#{lines.join("\n")}\n"
  end

  def render_behaviours(run)
    lines = ['', "## FRR's ldpd against the behaviours", '']
    unless run
      lines << 'Not run.'
      return lines
    end
    lines << "#{run_line(run, 'fault_matrix_frr_test.rb')}."
    lines << ''
    lines << "ldp4r-sim runs each of `LDP::Behaviour`'s scripts on a fresh peer, with"
    lines << 'a Hello hold time of 15 s and a KeepAlive time of 15 s, against FRR as'
    lines << 'the router under test. "We expect" is what the script expects of'
    lines << 'ldp4rd (test/functional/behaviours_test.rb); the cell is what FRR did.'
    lines << 'Times are from the script\'s first act, polled every 0.2 s.'
    lines << ''
    lines << '| Script | It | We expect | FRR ldpd |'
    lines << '| --- | --- | --- | --- |'
    LDP::Behaviour::SCRIPTS.each do |name, (it, expect, rfc)|
      lines << "| `#{name}` | #{it} | #{expect} (#{rfc}) | #{run.dig('rows', name.to_s) || 'not measured'} |"
    end
    lines
  end
end
