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
require 'ldp/sim/http'
require_relative '../../support/sim_net'

class SimHttp_Test < Test::Unit::TestCase
  include LDP

  POST = { 'x-ldp4r' => 'routescope' }.freeze

  def setup
    @net = SimNet.new
    @calls = 0
    @http = Sim::Http.new(@net.sim, on_loop: lambda { |&b|
      @calls += 1
      b.call
    })
  end

  def test_index
    s, a = @http.handle('GET', '/')
    assert_equal 200, s
    assert_equal 'X-LDP4R: routescope', a[:post_header]
    assert_equal %w[/api/behave /api/fault /api/labels /api/peer /api/send /api/stop], a[:actions].keys
    assert_equal %w[/api/catalog /api/events /api/info /api/received /api/sent /api/status], a[:reads]
  end

  # api.info's shape, as ldp4rd answers it, so routescope's contract
  # check reads the injector too: every path, and the events' kinds and
  # number.
  def test_info
    status, info = @http.handle('GET', '/api/info')
    assert_equal [200, LDP::VERSION, 1], [status, info[:version], info[:api]]
    assert_equal ['GET /api/catalog', 'GET /api/events', 'GET /api/info', 'GET /api/received', 'GET /api/sent',
                  'GET /api/status', 'POST /api/behave', 'POST /api/fault', 'POST /api/labels', 'POST /api/peer',
                  'POST /api/send', 'POST /api/stop'], info[:methods]
    assert_equal %w[peer behave send fault armed labels session received stop overflow], info[:event_kinds]
    assert_equal 0, info[:event_seq]
    @http.handle('POST', '/api/peer', POST, '{"interface":"e0","address":"10.1.0.9"}')
    assert_equal @net.sim.events.seq, @http.handle('GET', '/api/info')[1][:event_seq]
    assert_operator @net.sim.events.seq, :>, 0
    assert_equal 405, @http.handle('POST', '/api/info', POST, '{}')[0]
  end

  def test_reads_run_on_the_loop
    %w[/api/status /api/sent /api/received /api/catalog /api/events?since=0].each do |path|
      assert_equal 200, @http.handle('GET', path)[0], path
    end
    assert_equal 5, @calls
  end

  # routescope docs/design/ldp.md: without the header, 403.
  def test_a_post_needs_the_header
    body = '{"interface":"e0","address":"10.1.0.9"}'
    s, a = @http.handle('POST', '/api/peer', {}, body)
    assert_equal 403, s
    assert_match(/X-LDP4R: routescope/, a[:error])
    assert_equal 403, @http.handle('POST', '/api/peer', { 'x-ldp4r' => 'other' }, body)[0]
    assert_equal 0, @calls
  end

  def test_actions
    body = '{"interface":"e0","address":"10.1.0.9"}'
    s, a = @http.handle('POST', '/api/peer', POST, body)
    assert_equal [200, '10.1.0.9'], [s, a[:lsr_id]]
    assert_equal 409, @http.handle('POST', '/api/peer', POST, body)[0]
    assert_equal 200, @http.handle('POST', '/api/behave', POST, '{"name":"silent_hellos"}')[0]
    assert_equal 409, @http.handle('POST', '/api/labels', POST, '{"action":"map","fec":"10.0.0.7","label":40000}')[0]
    assert_equal 200, @http.handle('POST', '/api/fault', POST, '{"case":"two_transport_addresses"}')[0]
    assert_equal 200, @http.handle('POST', '/api/stop', POST, '')[0]
  end

  def test_wrong_method_path_and_body
    assert_equal 405, @http.handle('POST', '/api/status', POST)[0]
    assert_equal 405, @http.handle('GET', '/api/send')[0]
    assert_equal 404, @http.handle('GET', '/api/nope')[0]
    assert_equal 400, @http.handle('POST', '/api/send', POST, 'not json')[0]
    assert_equal 400, @http.handle('POST', '/api/send', POST, '[1]')[0]
    assert_equal 400, @http.handle('POST', '/api/peer', POST, '{"interface":"e0","address":"x"}')[0]
    assert_equal 400, @http.handle('GET', '/api/events?since=x')[0]
  end

  def test_address
    assert_equal({ bind: '127.0.0.1', port: 8080 }, Sim::Http.address('8080'))
    assert_equal({ bind: '0.0.0.0', port: 1 }, Sim::Http.address('0.0.0.0:1'))
    assert_equal({ bind: '::1', port: 2 }, Sim::Http.address('[::1]:2'))
    assert_raise(ArgumentError) { Sim::Http.address('x') }
  end
end
