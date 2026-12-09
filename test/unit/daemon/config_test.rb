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
require 'ldp/daemon/config'
require 'json'
require 'tmpdir'

class Config_Test < Test::Unit::TestCase
  include LDP::Daemon

  def config(**h) = Config.new({ 'lsr_id' => '10.0.0.1' }.merge(h.transform_keys(&:to_s)))

  def refused(pattern, **h)
    e = assert_raise(Config::Error) { config(**h) }
    assert_match(pattern, e.message)
  end

  def test_the_defaults
    c = config
    assert_equal '@ldp4rd', c.socket
    assert_equal '10.0.0.1', c.transport_address
    assert_equal [5, 15, 180], [c.hello_interval, c.hello_hold_time, c.keepalive_time]
    assert_equal %i[independent host], [c.control, c.fecs]
    assert_equal [187, 188], c.igp_protocols
    assert_equal 24_000..31_999, c.labels
  end

  def test_a_whole_file
    c = config(interfaces: { 'eth1' => '10.1.0.1' }, addresses: ['10.0.0.1'], control: 'ordered', fecs: 'all',
               igp_protocols: ['ospf', 2], labels: { 'first' => 25_000, 'last' => 32_999 },
               other_labels: [{ 'name' => 'pe1-bgp', 'first' => 24_000, 'last' => 24_999 }])
    lsr = LDP::Lsr.new(**c.lsr_options)
    assert_equal({ 'eth1' => '10.1.0.1' }, lsr.interfaces)
    assert_equal :ordered, lsr.control
    assert_equal [188, 2], c.igp_protocols
    assert_equal({ name: 'pe1-bgp', first: 24_000, last: 24_999 }, c.to_hash[:other_labels].first)
    assert_equal c.to_hash, Config.new(YAML.safe_load(YAML.dump(JSON.parse(JSON.dump(c.to_hash))))).to_hash
  end

  def test_unknown_keys_are_refused_by_name
    refused(/unknown key helo_interval/, helo_interval: 5)
    refused(/unknown labels key size/, labels: { 'first' => 1000, 'last' => 2000, 'size' => 3 })
  end

  def test_step_6_keys_are_refused_saying_so
    refused(/password not built yet.*step 6/, password: 'x')
    refused(/targeted not built yet/, targeted: ['10.0.0.9'])
  end

  def test_needs_a_router_id
    assert_raise_message(/lsr_id is needed/) { Config.new({}) }
  end

  def test_bad_values
    refused(/lsr_id "10.0.0" is not an IPv4/, lsr_id: '10.0.0')
    refused(/interface eth1 "2001:db8::1" is not an IPv4/, interfaces: { 'eth1' => '2001:db8::1' })
    refused(/hello_interval 0 is not/, hello_interval: 0)
    refused(/control is independent or ordered, not "liberal"/, control: 'liberal')
    refused(/igp_protocols: "eigrp"/, igp_protocols: ['eigrp'])
    refused(/first 3000 is above last 2000/, labels: { 'first' => 3000, 'last' => 2000 })
  end

  def test_a_block_outside_the_label_space_is_refused
    refused(/outside 16-1048575/, labels: { 'first' => 3, 'last' => 100 })
    refused(/outside 16-1048575/, labels: { 'first' => 1_048_000, 'last' => 1_048_576 })
  end

  # routescope docs/design/ldp.md: l3vpn-lab's pe1-bgp has 24000-24999,
  # inside the default block.
  def test_a_block_overlapping_another_writer_is_refused
    refused(/the label block 24000-31999 overlaps pe1-bgp's 24000-24999/,
            other_labels: [{ 'name' => 'pe1-bgp', 'first' => 24_000, 'last' => 24_999 }])
    refused(/overlaps isisd srgb's 16000-24000/, other_labels: [{ 'name' => 'isisd srgb', 'first' => 16_000, 'last' => 24_000 }])
    assert_nothing_raised { config(other_labels: [{ 'name' => 'isisd srgb', 'first' => 16_000, 'last' => 23_999 }]) }
    refused(/a range needs a name/, other_labels: [{ 'first' => 1, 'last' => 2 }])
  end

  def test_platform_labels_must_take_the_block
    c = config
    assert_raise_message(/net.mpls.platform_labels is 0; the label block 24000-31999 needs at least 32000/) { c.check_platform_labels(0) }
    assert_raise(Config::Error) { c.check_platform_labels(31_999) }
    assert_nothing_raised { c.check_platform_labels(32_000) }
  end

  def test_load
    Dir.mktmpdir do |d|
      File.write("#{d}/f.yml", "lsr_id: 10.0.0.3\ninterfaces:\n  eth1: 10.1.0.3\n")
      assert_equal '10.0.0.3', Config.load("#{d}/f.yml").lsr_id
      File.write("#{d}/g.yml", "lsr_id: [\n")
      assert_raise(Config::Error) { Config.load("#{d}/g.yml") }
      assert_raise(Config::Error) { Config.load("#{d}/none.yml") }
    end
  end

  def test_socket_path
    assert_equal "\0ldp4rd", Config.socket_path('@ldp4rd')
    assert_equal '/run/ldp4rd.sock', Config.socket_path('/run/ldp4rd.sock')
  end
end
