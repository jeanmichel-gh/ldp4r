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

require 'yaml'
require 'ipaddr'
require 'ldp/daemon/protect'

module LDP
  module Daemon
    # ldp4rd's file, read and checked. Unknown keys are refused by name,
    # as bfdd4r and bgp4rd refuse them, so a typo is an error and not a
    # default (routescope docs/design/protocol-conventions.md, part 6).
    #
    #   socket: "@ldp4rd"            # @ is the abstract namespace, the default
    #   lsr_id: 10.0.0.1
    #   transport_address: 10.0.0.1  # lsr_id when not given
    #   interfaces:                  # name: its IPv4 address
    #     eth1: 10.1.0.1
    #   addresses: [10.0.0.1]        # more of ours, such as the loopback
    #   hello_interval: 5            # seconds; FRR's
    #   hello_hold_time: 15          # RFC 5036 2.5.5's default
    #   keepalive_time: 180          # FRR's
    #   control: independent         # or ordered (2.6.1)
    #   fecs: host                   # /32 prefixes only, or all
    #   igp_protocols: [isis, ospf]  # names or numbers
    #   labels: { first: 24000, last: 31999 }
    #   other_labels:                # every other writer's range in the namespace
    #     - { name: isisd srgb, first: 16000, last: 23999 }
    #   passwords:                   # LSR ID: TCP MD5 key (RFC 5036 2.9.2)
    #     10.0.0.2: sekrit
    #   gtsm: true                   # G in Link Hellos (RFC 6720 2.2), the default
    #   targeted: [10.0.0.4]         # Targeted Hellos to these (2.4.2)
    #   accept_targeted: false       # take them from any address, and answer
    #   targeted_hold_time: 45       # 3.5.2's default for Targeted Hellos
    #
    # With any password, Hellos from an LSR without one are ignored
    # (2.9.2), so every neighbor needs one.
    class Config
      class Error < StandardError; end

      TOP = %w[socket lsr_id transport_address interfaces addresses hello_interval hello_hold_time keepalive_time
               control fecs igp_protocols labels other_labels passwords gtsm targeted accept_targeted
               targeted_hold_time].freeze
      RANGE = %w[name first last].freeze
      DEFAULT_SOCKET = '@ldp4rd'
      DEFAULT_LABELS = (24_000..31_999).freeze
      # Labels 0 to 15 have special meanings (RFC 3032 2.1 and 6); a
      # label is 20 bits.
      FIRST_LABEL = 16
      LAST_LABEL = (1 << 20) - 1
      # As the kernel names them (iproute2's rt_protos).
      PROTOCOLS = { 'isis' => 187, 'ospf' => 188, 'bgp' => 186, 'rip' => 189, 'static' => 4, 'kernel' => 2 }.freeze

      attr_reader :socket, :lsr_id, :transport_address, :interfaces, :addresses, :hello_interval, :hello_hold_time,
                  :keepalive_time, :control, :fecs, :igp_protocols, :labels, :other_labels, :passwords, :gtsm,
                  :targeted, :accept_targeted, :targeted_hold_time

      def self.load(path)
        new(YAML.safe_load(File.read(path), filename: path) || {})
      rescue Psych::SyntaxError, SystemCallError => e
        raise Error, e.message
      end

      # "@name" is the abstract socket "\0name"; anything else a path.
      def self.socket_path(name)
        name.start_with?('@') ? "\0#{name[1..]}" : name
      end

      def initialize(hash = {})
        raise Error, 'the file is not a YAML mapping' unless hash.is_a?(Hash)

        h = hash.transform_keys(&:to_s)
        refuse(h.keys - TOP, 'key')
        @socket = (h['socket'] || DEFAULT_SOCKET).to_s
        @lsr_id = address(h['lsr_id'] || raise(Error, 'lsr_id is needed'), 'lsr_id')
        @transport_address = address(h['transport_address'] || @lsr_id, 'transport_address')
        @interfaces = parse_interfaces(h['interfaces'] || {})
        @addresses = Array(h['addresses']).map { address(_1, 'addresses') }
        @hello_interval = seconds(h, 'hello_interval', 5)
        @hello_hold_time = seconds(h, 'hello_hold_time', 15)
        @keepalive_time = seconds(h, 'keepalive_time', 180)
        @control = choice(h, 'control', %w[independent ordered])
        @fecs = choice(h, 'fecs', %w[host all])
        @igp_protocols = Array(h['igp_protocols'] || %w[isis ospf]).map { protocol(_1) }
        @labels = h.key?('labels') ? range(h['labels'], 'labels') : DEFAULT_LABELS
        @other_labels = Array(h['other_labels']).map { range(_1, 'other_labels', named: true) }
        @passwords = parse_passwords(h['passwords'] || {})
        @gtsm = h.fetch('gtsm', true)
        raise Error, "gtsm is true or false, not #{@gtsm.inspect}" unless [true, false].include?(@gtsm)

        @targeted = Array(h['targeted']).map { address(_1, 'targeted') }.uniq
        @accept_targeted = h.fetch('accept_targeted', false)
        unless [true, false].include?(@accept_targeted)
          raise Error, "accept_targeted is true or false, not #{@accept_targeted.inspect}"
        end

        @targeted_hold_time = seconds(h, 'targeted_hold_time', 45)

        check_block
      end

      # What LDP::Lsr.new takes.
      def lsr_options
        { lsr_id: @lsr_id, transport_address: @transport_address, interfaces: @interfaces, addresses: @addresses,
          hello_interval: @hello_interval, hello_hold_time: @hello_hold_time, keepalive_time: @keepalive_time,
          control: @control, fecs: @fecs, igp_protocols: @igp_protocols, labels: @labels, passwords: @passwords,
          gtsm: @gtsm, targeted: @targeted, accept_targeted: @accept_targeted,
          targeted_hold_time: @targeted_hold_time }
      end

      # net.mpls.platform_labels must take the whole block: the kernel
      # accepts labels below it only. A new network namespace starts at 0
      # (routescope docs/design/ldp.md, measured on ospflab).
      def check_platform_labels(value)
        return if value.to_i > @labels.last

        raise Error, "net.mpls.platform_labels is #{value.to_i}; the label block #{@labels.first}-#{@labels.last} " \
                     "needs at least #{@labels.last + 1}"
      end

      # The file as shown on the API: each password said to be there, never
      # what it is.
      def shown
        to_hash.merge(passwords: @passwords.transform_values { 'redacted' })
      end

      def to_hash
        { socket: @socket, lsr_id: @lsr_id, transport_address: @transport_address, interfaces: @interfaces,
          addresses: @addresses, hello_interval: @hello_interval, hello_hold_time: @hello_hold_time,
          keepalive_time: @keepalive_time, control: @control, fecs: @fecs, igp_protocols: @igp_protocols,
          labels: { first: @labels.first, last: @labels.last },
          other_labels: @other_labels.map { { name: _1[:name], first: _1[:range].first, last: _1[:range].last } },
          passwords: @passwords, gtsm: @gtsm, targeted: @targeted, accept_targeted: @accept_targeted,
          targeted_hold_time: @targeted_hold_time }
      end

      private

      # The block is the only guard on the kernel's label table, so it
      # must be clear of every other writer's range (routescope
      # docs/design/ldp.md, "Labels").
      def check_block
        if @labels.first < FIRST_LABEL || @labels.last > LAST_LABEL
          raise Error, "the label block #{@labels.first}-#{@labels.last} is outside #{FIRST_LABEL}-#{LAST_LABEL}"
        end

        @other_labels.each do |o|
          r = o[:range]
          next if r.last < @labels.first || r.first > @labels.last

          raise Error, "the label block #{@labels.first}-#{@labels.last} overlaps #{o[:name]}'s #{r.first}-#{r.last}"
        end
      end

      def parse_interfaces(value)
        raise Error, "interfaces is a mapping of name to address, not #{value.inspect}" unless value.is_a?(Hash)

        value.to_h { |name, a| [name.to_s, address(a, "interface #{name}")] }
      end

      def address(value, what)
        a = IPAddr.new(value.to_s)
        raise Error, "#{what} #{value.inspect} is not an IPv4 address" unless a.ipv4? && a.prefix == 32

        a.to_s
      rescue IPAddr::Error
        raise Error, "#{what} #{value.inspect} is not an IPv4 address"
      end

      # LSR ID => key. YAML reads 1234 as a number: its digits are the
      # key, as bgp4rd takes it.
      def parse_passwords(value)
        raise Error, 'passwords is a mapping of LSR ID to key' unless value.is_a?(Hash)

        value.to_h do |id, key|
          lsr = address(id, 'passwords')
          k = key.is_a?(Integer) ? key.to_s : key
          begin
            Protect.check(k, "passwords #{lsr}")
          rescue ArgumentError => e
            raise Error, e.message
          end
          [lsr, k]
        end
      end

      def seconds(h, key, default)
        return default unless h.key?(key)

        n = Integer(h[key])
        raise ArgumentError unless n.between?(1, 0xffff)

        n
      rescue ArgumentError, TypeError
        raise Error, "#{key} #{h[key].inspect} is not a whole number of seconds from 1 to 65535"
      end

      def choice(h, key, values)
        v = (h[key] || values.first).to_s
        raise Error, "#{key} is #{values.join(' or ')}, not #{v.inspect}" unless values.include?(v)

        v.to_sym
      end

      def protocol(value)
        return value if value.is_a?(Integer) && value.between?(0, 255)

        PROTOCOLS.fetch(value.to_s) { raise Error, "igp_protocols: #{value.inspect} is not #{PROTOCOLS.keys.join(', ')} or 0-255" }
      end

      def range(value, what, named: false)
        raise Error, "#{what}: #{value.inspect} is not a mapping of first and last" unless value.is_a?(Hash)

        v = value.transform_keys(&:to_s)
        refuse(v.keys - (named ? RANGE : RANGE - ['name']), "#{what} key")
        raise Error, "#{what}: a range needs a name" if named && v['name'].to_s.empty?

        first = Integer(v.fetch('first'))
        last = Integer(v.fetch('last'))
        raise Error, "#{what}: first #{first} is above last #{last}" if first > last

        r = first..last
        named ? { name: v['name'].to_s, range: r } : r
      rescue KeyError, ArgumentError, TypeError
        raise Error, "#{what}: #{value.inspect} needs whole numbers first and last"
      end

      def refuse(keys, what)
        raise Error, "unknown #{what} #{keys.join(', ')}" unless keys.empty?
      end
    end
  end
end
