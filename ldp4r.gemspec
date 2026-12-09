require File.expand_path('ldp/version', __dir__)

Gem::Specification.new do |s|
  s.name = 'ldp4r'
  s.version = LDP::VERSION
  s.authors = ['Jean-Michel Esnault']
  s.summary = 'LDP in Ruby: build, parse and check LDP messages'
  s.description = 'A pure Ruby library to build, parse and send LDP (RFC 5036), ' \
                  'valid or not, for routing labs and protocol tests.'
  s.homepage = 'https://github.com/jeanmichel-gh/ldp4r'
  s.license = 'GPL-3.0-or-later'
  s.require_paths = ['.']
  s.bindir = 'exe'
  s.executables = %w[ldp4rd ldp4r-cli ldp4r ldp4r-sim]
  # 3.2, as bfd4r, isis, ospfv2 and bgp4r.
  s.required_ruby_version = '>= 3.2'
  # A test must not load this file: git ls-files fails where there is
  # no .git, as in a Docker image (bgp4r CLAUDE.md).
  s.files = `git ls-files -z`.split("\x0")
end
