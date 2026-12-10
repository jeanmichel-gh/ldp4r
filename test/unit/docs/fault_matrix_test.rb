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

require 'test/unit'
require 'ldp4r'
require_relative '../../interop/fault_matrix'

# docs/fault-matrix.md is rendered from docs/fault-matrix.json, which
# test/interop/fault_matrix_test.rb (ldp4rd) and
# fault_matrix_frr_test.rb (FRR, the behaviours) write. This holds it
# to the catalog: a row per entry, what the RFC expects as the catalog
# says, the columns the design asks for, and the document the same as
# what the file renders.
class FaultMatrixDoc_Test < Test::Unit::TestCase
  DOC = File.expand_path('../../../docs/fault-matrix.md', __dir__)

  def rows
    # The catalog's table: the rows before the sections after it.
    File.read(DOC).split(/^## /).first.lines.grep(/\A\| `/).to_h { |l| [l[/\A\| `([^`]+)`/, 1], l.split('|').map(&:strip)] }
  end

  def test_every_catalog_entry_has_a_row
    assert_equal LDP::Fault.names.map(&:to_s), rows.keys
  end

  def test_each_row_says_what_the_rfc_expects_as_the_catalog_does
    LDP::Fault.catalog.each do |e|
      want = "#{FaultMatrix.expects(e)} (#{e[:rfc].sub('RFC ', '')})"
      assert_equal want, rows[e[:name].to_s][3], e[:name].to_s
    end
  end

  def test_two_receivers_both_measured
    assert_equal ['ldp4rd', 'FRR ldpd'], File.read(DOC)[/^\| Case .*$/].split('|').map(&:strip)[4..]
    rows.each do |name, cells|
      refute_equal 'not measured', cells[4], "#{name}: our receiver's column is required"
      refute_equal 'not measured', cells[5], "#{name}: FRR's column, step 9"
    end
  end

  def test_not_run_only_where_the_reason_is_given
    FaultMatrix::RECEIVERS.keys.each_with_index do |k, i|
      rows.each do |name, cells|
        if FaultMatrix::NOT_RUN[k].key?(name.to_sym)
          assert_equal "not run: #{FaultMatrix::NOT_RUN[k][name.to_sym]}", cells[4 + i], "#{k} #{name}"
        else
          refute_match(/not run/, cells[4 + i], "#{k} #{name}")
        end
      end
    end
  end

  def test_the_document_is_what_the_file_renders
    assert_equal FaultMatrix.render(FaultMatrix.load), File.read(DOC)
  end

  def test_each_column_names_what_ran
    data = FaultMatrix.load
    %w[ldp4rd frr behaviours].each do |k|
      assert_match(/\A\d{4}-\d\d-\d\d\z/, data.dig(k, 'date').to_s, k)
      refute_empty data.dig(k, 'versions').to_s, k
    end
    assert_match(/FRRouting 10\.7\.1/, data.dig('frr', 'versions'), 'a released FRR')
  end

  def test_a_behaviour_row_per_script
    section = File.read(DOC)[/^## FRR's ldpd against the behaviours.*/m]
    names = section.lines.grep(/\A\| `/).map { _1[/`([^`]+)`/, 1] }
    assert_equal LDP::Behaviour::SCRIPTS.keys.map(&:to_s), names
    refute_match(/not measured/, section)
  end

  def test_ldp4rd_does_what_the_rfc_expects
    LDP::Fault.catalog.each do |e|
      refute_equal false, FaultMatrix.agrees?(e, rows[e[:name].to_s][4]), e[:name].to_s
    end
  end

  def test_it_says_it_is_generated
    assert_match(/\*\*Generated\*\* from `docs\/fault-matrix.json`/, File.read(DOC))
  end

  # How a cell is judged: a close needs its fatal status and a closed
  # session or connection; an advisory one the session and state kept.
  def test_how_a_cell_is_judged
    close = { action: :close, status: :bad_pdu_length }
    notify = { action: :notify, status: :unknown_tlv }
    fatal = [{ 'status' => 'bad_pdu_length', 'fatal' => true }]
    advisory = [{ 'status' => 'unknown_tlv', 'fatal' => false }]
    assert FaultMatrix.agrees?(close, FaultMatrix.outcome(notes: fatal, operational: false))
    refute FaultMatrix.agrees?(close, FaultMatrix.outcome(notes: fatal, operational: true))
    refute FaultMatrix.agrees?(close, FaultMatrix.outcome(notes: [], operational: false))
    refute FaultMatrix.agrees?(close, FaultMatrix.outcome(notes: fatal, operational: true, probe: { 'closed' => false }))
    assert FaultMatrix.agrees?(close, FaultMatrix.outcome(notes: fatal, operational: true, probe: { 'closed' => true }))
    assert FaultMatrix.agrees?(notify, FaultMatrix.outcome(notes: advisory, operational: true, unchanged: true))
    refute FaultMatrix.agrees?(notify, FaultMatrix.outcome(notes: advisory, operational: true, unchanged: false))
    refute FaultMatrix.agrees?(notify, FaultMatrix.outcome(notes: advisory, operational: false, unchanged: true))
    assert_nil FaultMatrix.agrees?({ action: :record }, 'no Notification; session kept')
    assert_nil FaultMatrix.agrees?(close, 'not run: step 6')
    assert_nil FaultMatrix.agrees?(close, nil)
    assert_equal 'not measured', FaultMatrix.cell(close, nil)
    assert_equal '**x**', FaultMatrix.cell(close, 'x')
  end

end
