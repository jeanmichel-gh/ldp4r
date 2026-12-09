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

class Behaviour_Test < Test::Unit::TestCase
  include LDP

  def test_each_script_says_what_it_is
    Behaviour::SCRIPTS.each_key do |name|
      b = Behaviour.new(name, lsr_id: '10.0.0.2', interfaces: { 'e0' => '10.1.0.2' })
      refute_empty b.description
      refute_empty b.expect
      assert_match(/\ARFC \d+ /, b.rfc)
    end
  end

  def test_an_unknown_script_is_refused
    assert_raise(ArgumentError) { Behaviour.new(:rude, lsr_id: '10.0.0.2') }
  end

  def test_it_answers_as_an_lsr
    b = Behaviour.new(:silent_hellos, lsr_id: '10.0.0.2', interfaces: { 'e0' => '10.1.0.2' })
    assert_equal '10.0.0.2', b.transport_address
    assert_equal({ 'e0' => '10.1.0.2' }, b.interfaces)
    assert_equal [Lsr::SendHello], b.start(0).map(&:class)
    assert_equal 5.0, b.next_due
  end

  def test_silent_hellos_stops_only_the_hellos
    b = Behaviour.new(:silent_hellos, after: 0, lsr_id: '10.0.0.2', interfaces: { 'e0' => '10.1.0.2' })
    b.start(0)
    b.send(:outgoing, [Lsr::Event.new(:session, { to: :operational })], 0)
    b.tick(0)
    assert_empty b.tick(5).grep(Lsr::SendHello)
  end

  def test_no_end_of_lib_keeps_the_rest_of_the_pdu
    b = Behaviour.new(:no_end_of_lib, lsr_id: '10.0.0.2')
    pdu = PDU.new(ldp_id: '10.0.0.2:0', messages: [{ type: :address, message_id: 1, address_list: ['10.0.0.2'] },
                                                   { type: :notification, message_id: 2, status: { code: :end_of_lib } }])
    out = b.send(:outgoing, [Lsr::Send.new('p', '10.1.0.1', pdu)], 0)
    assert_equal [[:address]], out.map { _1.pdu.messages.map(&:name) }
  end
end
