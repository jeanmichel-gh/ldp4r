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
require_relative 'to_hash_catalog'

class ToHashCatalog_Test < Test::Unit::TestCase
  def test_each_entry_round_trips_through_its_hash_and_its_octets
    ToHashCatalog::ENTRIES.each do |klass, hash|
      object = ToHashCatalog.build(klass, hash)
      assert_instance_of klass, object, hash.inspect
      assert_equal hash, object.to_hash, klass.name
      assert_equal hash, ToHashCatalog.build(klass, object.encode).to_hash, "#{klass.name} from the wire"
    end
  end

  def test_every_codec_class_has_an_entry
    classes = ToHashCatalog.codec_classes
    assert_equal 38, classes.size, 'discovery found the classes'
    assert_equal classes.map(&:name).sort, ToHashCatalog::ENTRIES.map { _1[0].name }.uniq.sort
  end
end
