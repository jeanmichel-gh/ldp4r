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

require 'ldp/pdu'
require 'ldp/validation'
require 'ldp/capture/field'
require 'ldp/capture/dissect'

module LDP
  module Capture
    # LDP PDUs out of TCP segments, one buffer per direction, in sequence
    # number order (routescope docs/design/ldp.md, "Capture: frames, not
    # messages"). Each segment is named by its frame ID. feed answers what
    # the segment's line says about LDP:
    #
    #   pdus:            each PDU this segment completes: pdu_hex,
    #                    summary, fields (pdu: true, indexing pdu_hex),
    #                    errors, spans (the frames holding part of it, in
    #                    order) and pieces ({ frame:, offset: in that
    #                    frame's hex, pdu_offset:, length: })
    #   continuation:    the segment completes nothing; its octets wait
    #                    for a later segment to complete their PDU
    #   next_pdu:        octets of a PDU begun here, not yet complete
    #   retransmission:  the octets were seen already; not decoded twice
    #   out_of_order:    held until the octets before it come
    #   unsynced:        the stream lost its place (a gap, or the capture
    #                    began inside a session); no LDP until a segment
    #                    begins with a header that reads as one
    #
    # A decode rides on the segment whose arrival completes the PDU. A
    # segment printed before that cannot name it; the completing
    # segment's spans link back to it.
    class Stream
      # Out-of-order segments held before the missing ones are taken as
      # lost: a gap.
      HOLD = 16
      MAX_PDU = 4096

      def initialize
        @dirs = {}
        @max = Hash.new(MAX_PDU)
        @proposed = Hash.new { |h, k| h[k] = [] }
        @fins = Hash.new { |h, k| h[k] = [] }
      end

      # frame: the segment's frame ID; seg: a Frame::Segment.
      def feed(frame, seg)
        if seg.rst
          # 3.5.3 negotiates per connection: one reset is retired.
          retire(seg)
          return {}
        end
        d = @dirs[seg.flow] ||= { next: nil, synced: false, buf: String.new, pieces: [], held: {} }
        if seg.syn
          # A connection on these endpoints starts: what the last one
          # negotiated is not this one's.
          @proposed.delete(seg.connection)
          @max.delete(seg.connection)
          @fins.delete(seg.connection)
          d.merge!(next: (seg.seq + 1) & 0xffff_ffff, synced: true, buf: String.new, pieces: [], held: {})
          return {}
        end
        if seg.fin && seg.payload.empty?
          # Closed both ways: retired.
          @fins[seg.connection] |= [seg.flow]
          retire(seg) if @fins[seg.connection].size == 2
          return {}
        end
        return {} if seg.payload.empty? && !seg.fin

        if d[:next].nil?
          # The capture began inside the session.
          d[:next] = seg.seq
          d[:synced] = false
        end
        ahead = diff(seg.seq, d[:next])
        len = seg.payload.bytesize
        return {} if len.zero?
        return { retransmission: true } if ahead + len <= 0

        out = { pdus: [] }
        if ahead.positive?
          d[:held][seg.seq] = [frame, seg]
          return { out_of_order: true } if d[:held].size <= HOLD

          # The octets before never came: a gap. Go on from the first
          # segment held, the stream unsynced.
          lost(d)
          out.merge!(unsynced: true, gap: true)
        else
          out[:retransmission] = true if ahead.negative?
          merge(out, take(d, frame, seg, -ahead, seg.connection))
        end
        drain(d, out, seg.connection)
        out[:continuation] = true if out[:pdus].empty? && d[:synced] && !out[:retransmission]
        out[:next_pdu] = { octets: d[:buf].bytesize, of: total_of(d, seg.connection) } if d[:synced] && !d[:buf].empty?
        out.delete(:pdus) if out[:pdus].empty? && !d[:synced]
        if seg.fin
          @fins[seg.connection] |= [seg.flow]
          retire(seg) if @fins[seg.connection].size == 2
        end
        out
      end

      private

      def diff(a, b) = ((a - b + 0x8000_0000) & 0xffff_ffff) - 0x8000_0000

      def lost(d)
        d[:synced] = false
        d[:buf] = String.new
        d[:pieces] = []
        d[:next] = d[:held].keys.min_by { diff(_1, d[:next]) }
      end

      # The held segments the stream has reached, in order. Their PDUs
      # ride on the segment whose arrival let them through.
      def drain(d, out, connection)
        loop do
          seq = d[:held].keys.find { diff(_1, d[:next]) <= 0 } or break
          frame, seg = d[:held].delete(seq)
          skip = -diff(seq, d[:next])
          next if skip >= seg.payload.bytesize

          merge(out, take(d, frame, seg, skip, connection))
        end
      end

      def merge(out, more)
        out[:pdus].concat(more[:pdus])
        out[:unsynced] = true if more[:unsynced]
        out[:errors] = (out[:errors] || []) + more[:errors] if more[:errors]
      end

      # A segment's new octets, from skip on, then each whole PDU.
      def take(d, frame, seg, skip, connection)
        octets = seg.payload.byteslice(skip..)
        d[:next] = (d[:next] + octets.bytesize) & 0xffff_ffff
        unless d[:synced]
          # A segment's start is the only place a PDU can be found again.
          return { pdus: [], unsynced: true } unless skip.zero? && header?(octets, connection)

          d[:synced] = true
          d[:buf] = String.new
          d[:pieces] = []
        end
        d[:pieces] << { frame: frame, offset: seg.offset + skip, start: d[:buf].bytesize, length: octets.bytesize }
        d[:buf] << octets
        pdus = []
        while d[:buf].bytesize >= 4
          unless header?(d[:buf], connection)
            v, l = d[:buf].unpack('nn')
            d[:synced] = false
            d[:buf] = String.new
            d[:pieces] = []
            return { pdus: pdus, unsynced: true, errors: ["no LDP header where one should start: version #{v}, length #{l}"] }
          end
          total = d[:buf].byteslice(2, 2).unpack1('n') + 4
          break if d[:buf].bytesize < total

          pdus << complete(d, total, connection)
        end
        { pdus: pdus }
      end

      def total_of(d, connection)
        d[:buf].bytesize >= 4 && header?(d[:buf], connection) ? d[:buf].byteslice(2, 2).unpack1('n') + 4 : nil
      end

      # Version 1 and a length the session allows (RFC 5036 3.1, 3.5.3).
      def header?(octets, connection)
        return true if octets.bytesize < 4

        version, len = octets.unpack('nn')
        version == PDU::VERSION && len + 4 >= PDU::MIN_LENGTH && len <= @max[connection]
      end

      def complete(d, total, connection)
        octets = d[:buf].byteslice(0, total)
        pieces = []
        d[:pieces].each do |p|
          a = p[:start]
          b = [p[:start] + p[:length], total].min
          next if b <= a

          pieces << { frame: p[:frame], offset: p[:offset], pdu_offset: a, length: b - a }
        end
        rest = []
        d[:pieces].each do |p|
          e = p[:start] + p[:length]
          next if e <= total

          cut = [total - p[:start], 0].max
          rest << { frame: p[:frame], offset: p[:offset] + cut, start: p[:start] + cut - total, length: p[:length] - cut }
        end
        d[:pieces] = rest
        d[:buf] = d[:buf].byteslice(total..) || String.new
        decode(octets, pieces, connection)
      end

      def decode(octets, pieces, connection)
        pdu = PDU.new(octets)
        negotiate(pdu, connection)
        { pdu_hex: Capture.hex(octets), summary: Capture.pdu_summary(pdu),
          fields: [Capture.pdu_fields(pdu, pdu: true)],
          errors: Validation.check(octets, transport: :tcp, max_pdu_length: @max[connection]).map(&:to_s),
          spans: pieces.map { _1[:frame] }.uniq, pieces: pieces }
      rescue StandardError => e
        { pdu_hex: Capture.hex(octets), summary: 'LDP PDU not read', fields: [], errors: ["not read: #{e.message}"],
          spans: pieces.map { _1[:frame] }.uniq, pieces: pieces }
      end

      # Forgets a connection: both directions and what it negotiated.
      def retire(seg)
        @dirs.delete(seg.flow)
        @dirs.delete(seg.flow.split('>').reverse.join('>'))
        @proposed.delete(seg.connection)
        @max.delete(seg.connection)
        @fins.delete(seg.connection)
      end

      # The session's Max PDU Length (RFC 5036 3.5.3): the smaller of the
      # two proposals, 255 or less meaning 4096.
      def negotiate(pdu, connection)
        pdu.messages.grep(Message::Initialization).each do |m|
          v = m.common_session&.max_pdu_length.to_i
          v = MAX_PDU if v <= 255
          @proposed[connection] << v
          @max[connection] = @proposed[connection].min
        end
      end
    end
  end
end
