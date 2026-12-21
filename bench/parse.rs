// SPDX-License-Identifier: MIT OR Apache-2.0

use http_origin::{Origin, OriginError, Scheme};
use std::hint::black_box;
use std::time::{Duration, Instant};

fn measure<'a>(
    label: &str,
    parse: impl Fn(&'a str) -> Result<Origin<'a>, OriginError>,
    input: &'a str,
    expected: Result<&str, OriginError>,
) {
    let result = parse(input).map(|origin| origin.to_string());
    assert_eq!(result, expected.map(str::to_owned), "{label}");

    let run = |rounds: usize| {
        let start = Instant::now();
        for _ in 0..rounds {
            let _ = black_box(parse(black_box(input)));
        }
        start.elapsed()
    };

    let mut rounds = 1;
    while run(rounds) < Duration::from_millis(5) {
        rounds *= 2;
    }
    let mut samples = [Duration::ZERO; 9];
    for sample in &mut samples {
        *sample = run(rounds);
    }
    samples.sort_unstable();
    let nanos = samples[samples.len() / 2].as_secs_f64() * 1e9 / rounds as f64;
    println!("{label:<32} {nanos:>10.2} ns/parse");
}

fn main() {
    use OriginError::{Malformed, NullOrigin};

    let domain = Ok("https://example.com");
    let ipv6 = Ok("https://[2001:db8::1]:8443");
    let authority = |s| Origin::from_authority(Scheme::Https, s);
    measure(
        "Origin domain",
        Origin::parse,
        "https://EXAMPLE.com:443",
        domain,
    );
    measure(
        "Origin IPv4",
        Origin::parse,
        "http://192.0.2.1:80",
        Ok("http://192.0.2.1"),
    );
    measure("Origin null", Origin::parse, "null", Err(NullOrigin));
    measure("authority domain", authority, "EXAMPLE.com:443", domain);
    measure("authority IPv6", authority, "[2001:DB8::1]:8443", ipv6);
    measure(
        "authority invalid port",
        authority,
        "example.com:65536",
        Err(Malformed),
    );
    measure(
        "Referer brackets",
        Origin::from_referer,
        "https://example.com/items[0]?tags[]=rust",
        domain,
    );
    measure(
        "Referer query",
        Origin::from_referer,
        "https://[2001:db8::1]:8443?x=%5B%5D",
        ipv6,
    );

    for size in [64, 1024, 65536] {
        let mut url = String::from("https://example.com/path?q=");
        url.push_str(&"x".repeat(size - url.len() - 1));
        url.push(']');
        measure(
            &format!("Referer ({size} B)"),
            Origin::from_referer,
            &url,
            domain,
        );
        url.pop();
        url.push('%');
        measure(
            &format!("bad escape ({size} B)"),
            Origin::from_referer,
            &url,
            Err(Malformed),
        );
    }
}
