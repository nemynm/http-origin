# Changelog

All notable changes to `http-origin` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-20

### Added

- `Origin::from_authority` constructs an origin from a scheme and a single
  HTTP `Host` or `:authority` value.
- Runnable examples show how to compare origins and handle missing, duplicate,
  null and malformed Origin headers with `http::HeaderMap`.

### Changed

- `Origin::parse("null")` now returns `OriginError::NullOrigin` instead of
  `OriginError::Malformed`. Only the exact, case-sensitive value `null` gets
  this error.
- `Origin::from_referer` now accepts literal `[` and `]` in paths and queries,
  including query-only URLs such as `https://example.com?tags[]=rust`.
  Authority validation is unchanged.
- Lowered the minimum supported Rust version from 1.88 to 1.85.

## [0.1.0] - 2026-12-14

### Added

- `Origin::parse` and `Origin::from_referer` parse HTTP and HTTPS origins
  from Origin and Referer headers.
- Origin comparison by scheme, host and effective port, with support for
  ASCII domain names, IPv4 and bracketed IPv6 addresses.
- Canonical formatting with `Display`, including lowercase domain names and
  omission of default ports.
- Support for `no_std` without dependencies, allocations or unsafe code.

[Unreleased]: https://github.com/nemynm/http-origin/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/nemynm/http-origin/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/nemynm/http-origin/releases/tag/v0.1.0
