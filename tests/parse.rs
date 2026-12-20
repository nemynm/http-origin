// This file is part of http-origin.
// SPDX-FileCopyrightText: 2026 nemynm
// SPDX-License-Identifier: MIT OR Apache-2.0

use http_origin::{Host, Origin, OriginError, Scheme};

#[test]
fn parse_https_origin_with_default_port() {
    let origin: Origin = Origin::parse("https://example.com").unwrap();
    assert_eq!(origin.scheme(), Scheme::Https);
    assert_eq!(origin.host(), Host::Domain("example.com"));
    assert_eq!(origin.port(), 443);
}

#[test]
fn parse_http_origin_with_default_port() {
    let origin: Origin = Origin::parse("http://example.com").unwrap();
    assert_eq!(origin.scheme(), Scheme::Http);
    assert_eq!(origin.host(), Host::Domain("example.com"));
    assert_eq!(origin.port(), 80);
}

#[test]
fn parse_origin_with_explicit_port() {
    let origin: Origin = Origin::parse("https://example.com:8443").unwrap();
    assert_eq!(origin.scheme(), Scheme::Https);
    assert_eq!(origin.host(), Host::Domain("example.com"));
    assert_eq!(origin.port(), 8443);
}

#[test]
fn normalize_ipv6_and_default_port() {
    let origin: Origin = Origin::parse("HTTPS://[2001:DB8::1]:443").unwrap();
    assert_eq!(
        Origin::from_referer("https://[2001:db8::1]/form?step=2").unwrap(),
        origin
    );
}

#[test]
fn reject_invalid_authorities_and_fragments() {
    for value in [
        "https:///path",
        "https://user@example.com",
        "https://example.com:",
        "https://example.com:65536",
        "https://example.com:abc",
        "https://example.com/#fragment",
    ] {
        assert!(Origin::parse(value).is_err(), "{value}");
    }
}

#[test]
fn domain_borrows_original_spelling_and_displays_lowercase() {
    let input = "https://EXAMPLE.Com:443";
    let authority = &input["https://".len()..];
    for origin in [
        Origin::parse(input),
        Origin::from_referer(input),
        Origin::from_authority(Scheme::Https, authority),
    ] {
        let origin = origin.unwrap();
        assert_eq!(origin.scheme(), Scheme::Https);
        assert_eq!(origin.port(), 443);
        let Host::Domain(name) = origin.host() else {
            panic!("expected a domain");
        };
        assert_eq!(name, "EXAMPLE.Com");
        assert_eq!(name.as_ptr(), authority.as_ptr());
        assert_eq!(origin.to_string(), "https://example.com");
    }
}

#[test]
fn ip_literals_keep_their_address_family() {
    let ip = std::net::Ipv4Addr::new(192, 0, 2, 1);
    for (authority, expected) in [
        ("192.0.2.1", Host::Ipv4(ip)),
        ("[::ffff:192.0.2.1]", Host::Ipv6(ip.to_ipv6_mapped())),
        ("[::FFFF:c000:201]", Host::Ipv6(ip.to_ipv6_mapped())),
    ] {
        let input = format!("https://{authority}:00443");
        let origin = Origin::parse(&input).unwrap();
        assert_eq!(origin.host(), expected);
        let url = format!("{input}?next=https://elsewhere.example");
        assert_eq!(Origin::from_referer(&url), Ok(origin));
    }
}

#[test]
fn parse_origin_rejects_missing_host() {
    // URI without authority: just a path.
    let err = Origin::parse("/just-path").unwrap_err();
    assert!(matches!(err, OriginError::MissingHost));
}

#[test]
fn parse_origin_rejects_unsupported_scheme() {
    let err = Origin::parse("ftp://example.com").unwrap_err();
    assert!(matches!(err, OriginError::UnsupportedScheme));
}

#[test]
fn parse_origin_rejects_malformed_uri() {
    let err = Origin::parse("ht!tp://not-a-uri").unwrap_err();
    assert!(matches!(err, OriginError::Malformed));
}

#[test]
fn both_parsers_report_errors_without_echoing_the_input() {
    for (input, expected) in [
        ("https://:12345", OriginError::MissingHost),
        ("git+ssh://example.org", OriginError::UnsupportedScheme),
        ("https://user:secret@example.org", OriginError::Malformed),
    ] {
        for result in [Origin::parse(input), Origin::from_referer(input)] {
            let error = result.unwrap_err();
            assert_eq!(error, expected);
            let message = error.to_string();
            assert!(!message.is_empty());
            assert!(!message.contains("secret"));
        }
    }
}

#[test]
fn equivalent_spellings_match() {
    for (a, b) in [
        ("http://localhost", "HTTP://LOCALHOST:80"),
        ("http://127.0.0.1:80", "http://127.0.0.1"),
        (
            "https://xn--bcher-kva.example",
            "HTTPS://XN--BCHER-KVA.example:443",
        ),
        ("https://[0:0:0:0:0:0:0:1]:8080", "https://[::1]:8080"),
        ("https://[::ffff:192.0.2.1]", "https://[::ffff:c000:201]"),
    ] {
        assert_eq!(Origin::parse(a).unwrap(), Origin::parse(b).unwrap());
    }
}

#[test]
fn origin_equality_requires_scheme_host_and_effective_port() {
    let expected: Origin = Origin::parse("https://example.com").unwrap();
    for other in [
        "http://example.com:443",
        "https://example.com:80",
        "https://example.com.",
        "https://sub.example.com",
        "https://example.com.example",
    ] {
        assert_ne!(expected, Origin::parse(other).unwrap(), "{other}");
    }
    for port in [0, 1, 80, 443, 8080, 65535] {
        let input = format!("http://localhost:{port}");
        let origin = Origin::parse(&input).unwrap();
        assert_eq!(origin.port(), port);
    }
}

#[test]
fn only_the_exact_origin_field_can_be_null() {
    assert_eq!(Origin::parse("null"), Err(OriginError::NullOrigin));
    assert!(!OriginError::NullOrigin.to_string().is_empty());
    for value in ["NULL", "Null", " null ", "null ", "null\t", "null\0", ""] {
        assert_eq!(Origin::parse(value), Err(OriginError::Malformed));
    }
    assert_eq!(Origin::from_referer("null"), Err(OriginError::Malformed));
    let host = Origin::from_authority(Scheme::Https, "null").unwrap();
    assert_eq!(host.host(), Host::Domain("null"));
    assert_eq!(Origin::parse("https://null"), Ok(host));
    assert_eq!(Origin::from_referer("https://null/"), Ok(host));
}

#[test]
fn authority_matches_bare_origin_and_referer() {
    for (scheme, prefix) in [(Scheme::Http, "http"), (Scheme::Https, "https")] {
        for host in ["EXAMPLE.org.", "192.0.2.1", "[::1]", "[::ffff:192.0.2.1]"] {
            for suffix in ["", ":0", ":80", ":00443", ":65535"] {
                let authority = format!("{host}{suffix}");
                let input = format!("{prefix}://{authority}");
                let origin = Origin::parse(&input).unwrap();
                assert_eq!(Origin::from_authority(scheme, &authority), Ok(origin));
                assert_eq!(Origin::from_referer(&format!("{input}?x[]")), Ok(origin));
            }
        }
    }
    for value in ["https://host", "host/", "host?x", "host#f", "[::1]/"] {
        assert_eq!(
            Origin::from_authority(Scheme::Https, value),
            Err(OriginError::Malformed),
            "{value}"
        );
    }
}

#[test]
fn reject_invalid_or_ambiguous_hosts_and_ports() {
    for authority in [
        "",
        ":443",
        ".",
        "a..b",
        "-name",
        "name-",
        "foo_bar",
        "host[0]",
        "host]",
        "host:",
        "host:65536",
        "host:1:2",
        "host:+443",
        "host:-1",
        "host: 443",
        "host:443 ",
        "host%2eexample",
        "bücher.example",
        "127.1",
        "127.00.0.1",
        "256.0.0.1",
        "0x7f000001",
        "127.0.0.1.",
        "12345",
        "a.123",
        "[",
        "[]",
        "[::1",
        "::1",
        "[::1]x",
        "[::1][]",
        "[::1]:",
        "[::1]:65536",
        "[::1]:+1",
        "[127.0.0.1]",
        "[::ffff:192.0.02.1]",
        "[::1]:443:80",
        "[::1].example",
        "[fe80::1%25en0]",
        "user@host",
        "host\\other",
        "host,host",
        "host\n",
        "host\0",
    ] {
        let input = format!("https://{authority}");
        let expected = Err(match authority {
            "" | ":443" | "::1" => OriginError::MissingHost,
            _ => OriginError::Malformed,
        });
        assert_eq!(Origin::parse(&input), expected, "{input:?}");
        assert_eq!(Origin::from_referer(&input), expected, "{input:?}");
        assert_eq!(
            Origin::from_authority(Scheme::Https, authority),
            expected,
            "{input:?}"
        );
    }
    assert!(Origin::parse("https:/no-host-here").is_err());
}

#[test]
fn dns_label_and_name_length_limits() {
    let label = "x".repeat(63);
    let full = format!("https://{label}.{label}.{label}.{}", "y".repeat(61));
    assert!(Origin::parse(&full).is_ok());
    assert!(Origin::parse(&format!("{full}.")).is_ok());
    assert!(Origin::parse(&format!("{full}z")).is_err());
    assert!(Origin::parse(&format!("https://{label}x.test")).is_err());
}

#[test]
fn numeric_last_labels_never_fall_back_to_dns() {
    for host in ["0x", "x.0X", "a.0xff.", "a.09", "0177.0.0.1", "0x7f.0.0.1"] {
        let input = format!("http://{host}");
        assert_eq!(Origin::parse(&input), Err(OriginError::Malformed), "{host}");
        assert!(
            Origin::from_referer(&format!("{input}/")).is_err(),
            "{host}"
        );
    }
    for host in ["0x7f.example", "123.example.", "a.0xg", "a.12a"] {
        let input = format!("http://{host}");
        assert_eq!(Origin::parse(&input).unwrap().host(), Host::Domain(host));
    }
}

#[test]
fn display_preserves_the_host_type_and_effective_port() {
    for (input, expected) in [
        ("HTTPS://ExAmPlE.org.:00443", "https://example.org."),
        ("http://127.0.0.1:000", "http://127.0.0.1:0"),
        ("http://[2001:DB8:0::1]:65535", "http://[2001:db8::1]:65535"),
        ("https://[::1]:443", "https://[::1]"),
    ] {
        let origin = Origin::parse(input).unwrap();
        assert_eq!(origin.to_string(), expected);
        assert_eq!(Origin::parse(expected), Ok(origin));
    }
    assert_ne!(
        Origin::parse("http://[::ffff:192.0.2.1]").unwrap(),
        Origin::parse("http://192.0.2.1").unwrap()
    );
}

#[test]
fn display_mapped_ipv6_as_hexadecimal() {
    for (input, expected) in [
        ("::ffff:192.0.2.1", "::ffff:c000:201"),
        ("::FFFF:C000:0201", "::ffff:c000:201"),
        ("::ffff:0.0.0.0", "::ffff:0:0"),
        ("::ffff:0.1.0.0", "::ffff:1:0"),
        ("::ffff:255.255.255.255", "::ffff:ffff:ffff"),
        ("::fffe:192.0.2.1", "::fffe:c000:201"),
    ] {
        let input = format!("https://[{input}]:8443");
        let origin = Origin::parse(&input).unwrap();
        assert_eq!(origin.host().to_string(), format!("[{expected}]"));
        let expected = format!("https://[{expected}]:8443");
        assert_eq!(origin.to_string(), expected);
        assert_eq!(Origin::parse(&expected), Ok(origin));
    }
}

#[test]
fn display_propagates_fixed_buffer_write_errors() {
    use std::io::Write;

    let origin = Origin::parse("http://EXAMPLE.org:8080").unwrap();
    const EXPECTED: &[u8] = b"http://example.org:8080";
    let mut buffer = [0; EXPECTED.len()];
    for capacity in 0..EXPECTED.len() {
        assert!(write!(&mut buffer[..capacity], "{origin}").is_err());
    }
    write!(&mut buffer[..], "{origin}").unwrap();
    assert_eq!(buffer, EXPECTED);
}

#[test]
fn long_ports_are_checked_by_value() {
    let prefix = format!("https://example.org:{}", "0".repeat(8192));
    assert_eq!(Origin::parse(&format!("{prefix}443")).unwrap().port(), 443);
    for suffix in ["65536", "443x", "99999999999999999999"] {
        let input = format!("{prefix}{suffix}");
        assert!(Origin::parse(&input).is_err());
        assert!(Origin::from_referer(&format!("{input}/")).is_err());
    }
}

#[test]
fn neither_parser_trims_or_combines_header_values() {
    for value in [
        "null",
        " https://example.org",
        "https://example.org\t",
        "https://example.org https://other.org",
        "https://example.org,https://other.org",
        "https://example.org\r\nOrigin: https://other.org",
        "https://example.org\\@other.org/",
        "https://example.org:443@other.org/",
        "https://[::1]@other.org/",
        "https://example.org%2Fother.org/",
        "https://example.org%40other.org/",
        "https://example.org%3A443/",
        "https://example.org:443\r\n",
    ] {
        assert!(Origin::parse(value).is_err(), "{value:?}");
        assert!(Origin::from_referer(value).is_err(), "{value:?}");
    }
}

#[test]
fn only_referer_may_contain_path_or_query() {
    let origin: Origin = Origin::parse("https://example.com").unwrap();
    for tail in [
        "/",
        "?x=1",
        "?tags[]=rust",
        "/items[0]?tags[]=rust",
        "/items%5B0%5d?tags%5b%5D=rust",
        "/?a=b&c=d",
        "/a%20b/c?x=%23",
        "/a:@!$&'()*+,;=~?next=/one?two",
        "//other.org/@user?next=https://third.org:8443/",
        "?",
        "?next=%2f%2Fother.org%00%23",
    ] {
        let url = format!("https://example.com{tail}");
        assert_eq!(Origin::from_referer(&url).unwrap(), origin);
        assert!(Origin::parse(&url).is_err(), "{url:?}");
    }
}

#[test]
fn referer_checks_every_ascii_character_and_percent_escape() {
    let origin = Origin::parse("https://example.org").unwrap();
    for separator in ['/', '?'] {
        for c in (0..=127u8).map(char::from) {
            let input = format!("{origin}{separator}{c}");
            // RFC 3986 Appendix A plus literal brackets. A lone '%' is incomplete.
            let allowed = c.is_ascii_alphanumeric()
                || "-._~".contains(c)
                || "!$&'()*+,;=".contains(c)
                || ":@/?[]".contains(c);
            let expected = if allowed {
                Ok(origin)
            } else {
                Err(OriginError::Malformed)
            };
            assert_eq!(Origin::from_referer(&input), expected, "{input:?}");
            for escape in [format!("%{c}0"), format!("%0{c}")] {
                let input = format!("{origin}{separator}{escape}");
                let expected = if c.is_ascii_hexdigit() {
                    Ok(origin)
                } else {
                    Err(OriginError::Malformed)
                };
                assert_eq!(Origin::from_referer(&input), expected, "{input:?}");
            }
        }
    }
}

#[test]
fn referer_requires_an_absolute_url_with_valid_escapes() {
    for value in [
        "/path",
        "//example.com/path",
        "https:///path",
        "https://example.com/#f",
        "https://example.com/%",
        "https://example.com?%0",
        "https://example.com/%xx",
        "https://example.com/ü",
        "https://example.com/a b",
        "https://example.com/q\\x",
    ] {
        assert!(Origin::from_referer(value).is_err(), "{value:?}");
    }
}

#[test]
fn malformed_input_never_panics_and_valid_origins_round_trip() {
    // Exercise every ASCII byte and representative multi-byte characters at
    // each boundary without introducing a test-only fuzzing dependency.
    for seed in [
        "https://test.example:443",
        "http://[::1]",
        "https://127.0.0.1/a?b=%20",
    ] {
        for pos in 0..=seed.len() {
            for c in (0..=127u8).map(char::from).chain(['é', '漢', '🦀']) {
                let mut input = String::from(seed);
                input.insert(pos, c);
                let referer = Origin::from_referer(&input);
                if let Ok(parsed) = Origin::parse(&input) {
                    assert_eq!(referer, Ok(parsed));
                }
                if let Ok(parsed) = referer {
                    let canonical = parsed.to_string();
                    let reparsed = Origin::parse(&canonical).unwrap();
                    assert_eq!(reparsed, parsed);
                    assert_eq!(reparsed.to_string(), canonical);
                }
            }
        }
    }
}
