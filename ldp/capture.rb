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
require 'time'
require 'optparse'
require 'securerandom'
require 'ldp/capture/field'
require 'ldp/capture/pcap'
require 'ldp/capture/frame'
require 'ldp/capture/stream'

module LDP
  # ldp4r capture: LDP captured next to a router, one JSON line per
  # frame, for routescope's packet pane (routescope docs/design/ldp.md,
  # "Capture: frames, not messages"):
  #
  #   {"capture": {"interface":, "file":, "link":, "filter":, "unit": "frame", "run":}}   first
  #   {"packet": {"seq":, "frame":, "time":, "length":, "hex":, "link":, "summary":, "fields":, "errors":, ...}}
  #   {"error": "..."}                                                        and the exit status is 1
  #
  # One packet per frame, a UDP Hello or a TCP segment, with the frame's
  # own octets, so a saved pcap holds the original segments. frame,
  # "ldp:RUN:N", names it for good: N counts from 1 in this run, RUN is
  # 64 random bits made at start. A TCP segment that completes a PDU
  # carries its decode: pdu_hex, spans, pieces and fields with pdu: true
  # (Capture::Stream). One that completes several carries them all in
  # pdus, the first also at the top.
  #
  # routescope runs it in a container of its own that shares the router's
  # network namespace: docker run --network container:NODE.
  #
  # Not loaded by ldp4r.rb: the library and the daemon have no use for it.
  module Capture
    PORTS = 'tcp port 646 or udp port 646'
    # Untagged, one VLAN tag, or two, as bfd4r-capture measured.
    FILTER = "#{PORTS} or (vlan and (#{PORTS} or (vlan and (#{PORTS}))))"
    # tcpdump refuses vlan on any: what is not IP comes through, and the
    # helper drops what is not LDP.
    FILTER_ANY = "#{PORTS} or not (ip or ip6)"

    module_function

    # A first word "capture" is dropped: routescope runs every capture
    # image as IMAGE capture -i IFACE, and the program is ldp4r capture.
    def run(argv, out: $stdout, run_id: SecureRandom.hex(8))
      argv = argv.drop(1) if argv.first == 'capture'
      opts = { interface: 'eth0', filter: nil, count: nil, file: nil }
      OptionParser.new do |o|
        o.banner = 'usage: ldp4r capture [-i IFACE] [-r FILE] [-f FILTER] [-c N]'
        o.on('-i', '--interface IFACE', 'where tcpdump captures, eth0 by default') { opts[:interface] = _1 }
        o.on('-r', '--read FILE', 'a pcap file, - for stdin, in place of tcpdump') { opts[:file] = _1 }
        o.on('-f', '--filter EXPR', "tcpdump's filter, LDP's port by default, tagged too") { opts[:filter] = _1 }
        o.on('-c', '--count N', Integer, 'stop after N packets') { opts[:count] = _1 }
      end.parse!(argv)
      out.sync = true
      only = opts[:filter].nil? && opts[:interface] == 'any'
      opts[:filter] ||= opts[:interface] == 'any' ? FILTER_ANY : FILTER
      io, pid = source(opts)
      # tcpdump writes the pcap header once the interface is open, so the
      # capture line comes after it.
      reader = Pcap.new(io)
      link = Frame::LINKS.fetch(reader.link) { raise ArgumentError, "link type #{reader.link} is not supported" }
      out.puts JSON.generate(capture: { interface: opts[:file] ? nil : opts[:interface], file: opts[:file],
                                        link: link, filter: opts[:filter], unit: 'frame', run: run_id })
      stream = Stream.new
      seq = 0
      reader.each do |rec|
        frame = Frame.new(rec.data, link: link)
        next if only && !frame.ldp?

        seq += 1
        id = "ldp:#{run_id}:#{seq}"
        packet = { seq: seq, frame: id, time: rec.time.utc.iso8601(6), length: rec.length,
                   hex: rec.data.unpack1('H*'), link: link }.merge(frame.to_h)
        annotate(packet, stream.feed(id, frame.segment)) if frame.segment
        out.puts JSON.generate(packet: packet)
        break if opts[:count] && seq >= opts[:count]
      end
      0
    rescue Pcap::Error, ArgumentError, OptionParser::ParseError, SystemCallError => e
      out.puts JSON.generate(error: e.message)
      1
    ensure
      if pid
        Process.kill('TERM', pid) rescue nil
        Process.wait(pid) rescue nil
      end
    end

    # What Stream said, on the segment's line.
    def annotate(packet, s)
      tcp = packet[:summary]
      pdus = s[:pdus] || []
      if pdus.any?
        first = pdus.first
        packet.merge!(first.slice(:pdu_hex, :spans, :pieces))
        packet[:fields] += first[:fields]
        packet[:pdus] = pdus if pdus.size > 1
        packet[:errors] += pdus.flat_map { _1[:errors] }
        packet[:summary] = pdus.map { _1[:summary] }.join('; ')
      end
      packet[:errors] += s[:errors] if s[:errors]
      if s[:continuation]
        packet[:continuation] = true
        packet[:summary] = "LDP continuation#{part(s[:next_pdu])}, #{tcp}"
      elsif s[:next_pdu]
        packet[:summary] += "; and the start of the next PDU#{part(s[:next_pdu])}"
      end
      packet[:next_pdu] = s[:next_pdu] if s[:next_pdu]
      %i[retransmission out_of_order unsynced gap].each { packet[_1] = true if s[_1] }
      packet[:summary] = "#{tcp}, retransmission" if s[:retransmission] && pdus.empty?
      packet[:summary] = "#{tcp}, out of order: held" if s[:out_of_order]
      packet[:summary] = "#{tcp}, unsynced#{', after a gap' if s[:gap]}" if s[:unsynced] && pdus.empty?
      packet
    end

    def part(n)
      return '' unless n

      n[:of] ? ": #{n[:octets]} of #{n[:of]} octets" : ": #{n[:octets]} octets"
    end

    # tcpdump's command. On any, Linux cooked v1 (link type 113).
    def tcpdump(opts)
      link = opts[:interface] == 'any' ? %w[-y LINUX_SLL] : []
      ['tcpdump', '-U', '-n', '-s', '0', *link, '-w', '-', '-i', opts[:interface], *opts[:filter].split]
    end

    # Only the spawn's ENOENT is a missing tcpdump; a missing file says so.
    def source(opts)
      return [$stdin.binmode, nil] if opts[:file] == '-'
      return [File.open(opts[:file], 'rb'), nil] if opts[:file]

      r, w = IO.pipe
      begin
        pid = Process.spawn(*tcpdump(opts), out: w, err: File::NULL)
      rescue Errno::ENOENT
        raise ArgumentError, 'tcpdump is not installed here'
      ensure
        w.close
      end
      [r, pid]
    end
  end
end
