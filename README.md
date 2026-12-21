# http-origin

[![Crates.io](https://img.shields.io/crates/v/http-origin)](https://crates.io/crates/http-origin)
[![Documentation](https://docs.rs/http-origin/badge.svg)](https://docs.rs/http-origin)
[![MSRV](https://img.shields.io/crates/msrv/http-origin)](https://github.com/nemynm/http-origin/actions/workflows/msrv.yml)
[![Tests](https://github.com/nemynm/http-origin/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/nemynm/http-origin/actions/workflows/tests.yml)
[![Fuzz](https://github.com/nemynm/http-origin/actions/workflows/fuzz.yml/badge.svg?branch=main)](https://github.com/nemynm/http-origin/actions/workflows/fuzz.yml)
[![Coverage](https://raw.githubusercontent.com/nemynm/http-origin/coverage/coverage.svg)](https://github.com/nemynm/http-origin/actions/workflows/tests.yml)

Parse and compare HTTP and HTTPS origins with Rust's `core` library. No dependencies,
allocator, standard library or unsafe code are required.

Use `http-origin` to compare request origins without retaining an entire URL.
The parser deliberately supports a narrow subset of URL syntax. Your application
decides which origins to trust and when to allow a Referer fallback.

## Installation

Add `http-origin = "0.2"` under `[dependencies]` in `Cargo.toml`. Version 0.2
requires Rust 1.85 or later.

## Basic usage

```rust
use http_origin::{Host, Origin, OriginError, Scheme};

fn main() -> Result<(), OriginError> {
    let trusted = Origin::parse("https://example.com")?;
    let request = Origin::from_referer("HTTPS://EXAMPLE.COM:443/account?tab=profile")?;

    assert_eq!(request, trusted);
    assert_eq!(request.scheme(), Scheme::Https);
    assert!(matches!(request.host(), Host::Domain("EXAMPLE.COM")));
    assert_eq!(request.port(), 443);
    assert_eq!(request.to_string(), "https://example.com");
    Ok(())
}
```

## Accepted inputs

- `Origin::parse` accepts one `http://host[:port]` or `https://host[:port]` value.
  Supply the header value without surrounding whitespace or a trailing slash.
  Exactly `null` returns `OriginError::NullOrigin`. This identifies the value
  received, without assuming why the browser sent it.
- `Origin::from_referer` also accepts an absolute URL with a path and query.
  It validates [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986#appendix-A)
  characters and percent escapes, allowing literal `[` and `]` in the path and
  query as well. It discards both components without decoding them. For example,
  `https://example.com/items[0]?tags[]=rust` yields `https://example.com`.
- `Origin::from_authority` takes a `Scheme` and a single `host[:port]` from
  `Host` or `:authority`. For example, `Origin::from_authority(Scheme::Https, "EXAMPLE.com:443")`
  yields `https://example.com`. Determine the scheme from trusted configuration
  or connection information and check that the server accepts the requested
  authority before using it as a trusted origin.
- Hosts can be ASCII DNS names, dotted-decimal IPv4 addresses or bracketed IPv6
  addresses. Supply internationalized names in ASCII form. The parser does no IDNA
  conversion, DNS lookup or validation of Punycode contents.
- DNS labels contain 1–63 ASCII letters, digits or hyphens, with no leading or
  trailing hyphen. The name can contain up to 253 bytes plus a final dot.
  A [numeric final label](https://url.spec.whatwg.org/#ends-in-a-number)
  (decimal or hexadecimal) requires canonical dotted-decimal IPv4. For example,
  `127.1`, `127.0.0.1.`, `a.123` and `a.0xff` are rejected.
- Credentials, fragments, raw Unicode, relative references and origin lists
  are outside the supported subset.

## Representation

Domain names borrow the input and retain their spelling. Equality ignores ASCII
case and preserves a final DNS dot. IP addresses are parsed into `core::net`
values. IPv4 and IPv4-mapped IPv6 addresses remain distinct. Ports accept decimal
digits only, including leading zeros, in the range 0–65535. The defaults are
80 for HTTP and 443 for HTTPS. `Display` lowercases domains, brackets IPv6
addresses and omits default ports. It formats IPv4-mapped IPv6 addresses in
hexadecimal, so `[::ffff:192.0.2.1]` becomes `[::ffff:c000:201]`.
The example's `to_string()` allocates a string. For allocation-free output,
use `write!` with a fixed buffer.

## Using header values

### Comparing origins

Compare successfully parsed `Origin` values. Two `Result` values can compare
equal when both contain the same error.

```rust
use http_origin::Origin;

fn is_allowed(value: &str, trusted: Origin<'_>) -> bool {
    Origin::parse(value).is_ok_and(|origin| origin == trusted)
}

let trusted = Origin::parse("https://example.com").unwrap();

assert!(is_allowed("https://EXAMPLE.com:443", trusted));
assert!(!is_allowed("http://example.com", trusted));
assert!(!is_allowed("https://example.com:8443", trusted));
assert!(!is_allowed("https://example.com.attacker.example", trusted));
assert!(!is_allowed("null", trusted));
```

### Handling duplicate and missing headers

Applications using the [`http` crate](https://docs.rs/http/1/http/) (`http = "1"`)
can use `HeaderMap::get_all` to check for duplicate fields before parsing.
Pass the original field value without percent-decoding it.

```rust
use http::{HeaderMap, header::ORIGIN};
use http_origin::{Origin, OriginError};

#[derive(Debug, PartialEq)]
enum RequestOrigin<'a> {
    Missing,
    Duplicate,
    Null,
    Invalid,
    Parsed(Origin<'a>),
}

fn request_origin(headers: &HeaderMap) -> RequestOrigin<'_> {
    let mut values = headers.get_all(ORIGIN).iter();
    let Some(value) = values.next() else {
        return RequestOrigin::Missing;
    };
    if values.next().is_some() {
        return RequestOrigin::Duplicate;
    }
    let Ok(value) = value.to_str() else {
        return RequestOrigin::Invalid;
    };
    match Origin::parse(value) {
        Ok(origin) => RequestOrigin::Parsed(origin),
        Err(OriginError::NullOrigin) => RequestOrigin::Null,
        Err(_) => RequestOrigin::Invalid,
    }
}

let mut headers = HeaderMap::new();
assert_eq!(request_origin(&headers), RequestOrigin::Missing);

headers.insert(ORIGIN, "null".parse().unwrap());
assert_eq!(request_origin(&headers), RequestOrigin::Null);

headers.insert(ORIGIN, "NULL".parse().unwrap());
assert_eq!(request_origin(&headers), RequestOrigin::Invalid);

headers.insert(ORIGIN, "https://EXAMPLE.com:443".parse().unwrap());
let expected = Origin::parse("https://example.com").unwrap();
assert_eq!(request_origin(&headers), RequestOrigin::Parsed(expected));

headers.append(ORIGIN, "null".parse().unwrap());
assert_eq!(request_origin(&headers), RequestOrigin::Duplicate);
```

### Referer fallback

If your application allows a Referer fallback, pass a single field value to
`Origin::from_referer`. Check for duplicates before combining values because
a comma can be part of a Referer path or query.
