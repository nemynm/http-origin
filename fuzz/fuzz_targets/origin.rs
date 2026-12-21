// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]

use http_origin::{Host, Origin, OriginError, Scheme};
use libfuzzer_sys::fuzz_target;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};

fuzz_target!(|data: &[u8]| {
    if let [flags, hi, lo, rest @ ..] = data {
        check_valid(*flags, u16::from_be_bytes([*hi, *lo]), rest);
    }
    if let Ok(input) = std::str::from_utf8(data) {
        check(input);
        // Keep reaching the authority and tail parsers when mutations break the scheme.
        let prefixed = format!("https://{input}");
        assert_eq!(
            Origin::from_authority(Scheme::Https, input),
            Origin::parse(&prefixed)
        );
        check(&prefixed);
        check(&format!("http://example.org/{input}"));
        check(&format!("http://example.org?{input}"));
    }
});

// A valid host, a distinct host of the same kind, and one of another kind.
fn host_variants(flags: u8, data: &[u8]) -> (String, String, &'static str) {
    let mut bytes = [0; 16];
    let n = data.len().min(bytes.len());
    bytes[..n].copy_from_slice(&data[..n]);
    match flags % 3 {
        0 => {
            let label: String = data
                .iter()
                .take(62)
                .map(|b| char::from(b'a' + b % 26))
                .collect();
            let host = format!("a{label}.test");
            let other = if flags & 2 == 0 {
                format!("{host}.")
            } else {
                format!("b{label}.test")
            };
            (host, other, "127.0.0.1")
        }
        1 => {
            let addr = u32::from_be_bytes(bytes[..4].try_into().unwrap());
            (
                Ipv4Addr::from(addr).to_string(),
                Ipv4Addr::from(addr ^ 1).to_string(),
                "[::1]",
            )
        }
        _ => {
            // Exercise the mapped prefix without waiting for 96 specific bits.
            if flags & 4 != 0 {
                bytes[..10].fill(0);
                bytes[10..12].fill(0xff);
            }
            let addr = u128::from_be_bytes(bytes);
            (
                format!("[{}]", Ipv6Addr::from(addr)),
                format!("[{}]", Ipv6Addr::from(addr ^ 1)),
                "example.org",
            )
        }
    }
}

// Construct valid inputs independently of the parser, even for non-UTF-8 data.
fn check_valid(flags: u8, port: u16, data: &[u8]) {
    let (scheme, other_scheme, default) = if flags & 1 == 0 {
        ("http", "https", 80)
    } else {
        ("https", "http", 443)
    };
    let (host, other_host, other_kind) = host_variants(flags, data);
    let authority = format!("{host}:{port}");
    let input = format!("{scheme}://{authority}");
    let origin = Origin::parse(&input).unwrap();
    assert_eq!(origin.port(), port);
    assert_eq!(
        Origin::from_authority(origin.scheme(), &authority),
        Ok(origin)
    );
    assert_eq!(Origin::from_referer(&input), Ok(origin));
    let url = format!("{input}/[%{flags:02X}]?p[]={port}");
    assert_eq!(Origin::from_referer(&url), Ok(origin));
    assert!(Origin::parse(&url).is_err());

    let upper = format!("{scheme}://{host}:00{port}").to_ascii_uppercase();
    assert_eq!(Origin::parse(&upper).unwrap(), origin);
    let implicit = format!("{scheme}://{host}");
    let explicit = format!("{implicit}:{default}");
    assert_eq!(
        Origin::parse(&implicit).unwrap(),
        Origin::parse(&explicit).unwrap()
    );

    // Change one component at a time, keeping the effective port explicit.
    for different in [
        format!("{other_scheme}://{host}:{port}"),
        format!("{scheme}://{other_host}:{port}"),
        format!("{scheme}://{other_kind}:{port}"),
        format!("{scheme}://{host}:{}", port ^ 1),
    ] {
        assert_ne!(origin, Origin::parse(&different).unwrap());
    }

    // Fail while writing the scheme, host, or last byte (usually the port).
    let expected = url::Url::parse(&input)
        .unwrap()
        .origin()
        .ascii_serialization();
    let mut buf = vec![0; expected.len()];
    for capacity in [0, scheme.len() + 3, expected.len() - 1] {
        assert!(write!(&mut buf[..capacity], "{origin}").is_err());
    }
    write!(&mut buf[..], "{origin}").unwrap();
    assert_eq!(buf, expected.as_bytes());
}

fn check(input: &str) {
    let bare = Origin::parse(input);
    let referer = Origin::from_referer(input);
    assert_eq!(bare == Err(OriginError::NullOrigin), input == "null");
    assert_ne!(referer, Err(OriginError::NullOrigin));
    match bare {
        Ok(origin) => assert_eq!(referer, Ok(origin)),
        Err(error) => assert!(!error.to_string().is_empty()),
    }
    let Ok(origin) = referer else { return };
    assert!(input.is_ascii() && !input.contains(['#', '\\']));

    let (scheme, rest) = input.split_once("://").unwrap();
    let authority = rest.split(['/', '?']).next().unwrap();
    assert!(!authority.contains(['@', '%']));
    assert_eq!(
        Origin::from_authority(origin.scheme(), authority),
        Ok(origin)
    );
    assert_eq!(bare.is_ok(), rest == authority);
    assert_eq!(
        Origin::parse(&format!("{scheme}://{authority}")),
        Ok(origin)
    );

    let display = origin.to_string();
    let reparsed = Origin::parse(&display).unwrap();
    assert_eq!(reparsed, origin);
    assert_eq!(reparsed.to_string(), display);

    // Compare valid A-labels too. Only IDNA validation is outside our scope.
    let url = url::Url::parse(input);
    if let Err(url::ParseError::IdnaError) = url
        && let Host::Domain(name) = origin.host()
        && name
            .split('.')
            .any(|s| s.to_ascii_lowercase().starts_with("xn--"))
    {
        return;
    }
    let url = url.unwrap();
    let scheme = match origin.scheme() {
        Scheme::Http => "http",
        Scheme::Https => "https",
    };
    assert_eq!(url.scheme(), scheme);
    assert_eq!(url.port_or_known_default(), Some(origin.port()));
    assert_eq!(display, url.origin().ascii_serialization());
    match (origin.host(), url.host().unwrap()) {
        (Host::Domain(a), url::Host::Domain(b)) => assert!(a.eq_ignore_ascii_case(b)),
        (Host::Ipv4(a), url::Host::Ipv4(b)) => assert_eq!(a, b),
        (Host::Ipv6(a), url::Host::Ipv6(b)) => assert_eq!(a, b),
        _ => panic!("host type mismatch for {input:?}"),
    }
}
