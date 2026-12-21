// This file is part of http-origin.
// SPDX-FileCopyrightText: 2026 nemynm
// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(unreachable_pub)]
#![warn(unnameable_types)]
#![warn(unused_crate_dependencies)]
#![warn(clippy::pedantic)]
#![doc = include_str!("../README.md")]

use core::{
    fmt::{self, Write},
    net::{Ipv4Addr, Ipv6Addr},
};

/// Errors when parsing an HTTP(S) origin, Referer or authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OriginError {
    /// The input is malformed or outside the supported syntax.
    Malformed,
    /// The origin URI was missing a host component.
    MissingHost,
    /// The origin scheme is not supported.
    UnsupportedScheme,
    /// The Origin field was exactly `null`. This does not indicate why it was sent.
    NullOrigin,
}
impl fmt::Display for OriginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => write!(f, "origin could not be parsed"),
            Self::MissingHost => write!(f, "origin is missing a host component"),
            Self::UnsupportedScheme => write!(f, "origin scheme is not supported"),
            Self::NullOrigin => write!(f, "Origin header is null"),
        }
    }
}

impl core::error::Error for OriginError {}

/// The scheme of an HTTP(S) origin.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scheme {
    /// HTTP, with default port 80.
    Http,
    /// HTTPS, with default port 443.
    Https,
}

impl Scheme {
    /// The effective port when the authority omits it.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// An ASCII domain borrowed from the input or a parsed IP address.
#[derive(Clone, Copy, Debug)]
pub enum Host<'a> {
    /// The original spelling. Equality ignores ASCII case but preserves a final dot.
    Domain(&'a str),
    /// An IPv4 address parsed from four decimal octets.
    Ipv4(Ipv4Addr),
    /// An IPv6 address, including IPv4-mapped addresses. Display includes brackets.
    Ipv6(Ipv6Addr),
}

impl PartialEq for Host<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Domain(a), Self::Domain(b)) => a.eq_ignore_ascii_case(b),
            (Self::Ipv4(a), Self::Ipv4(b)) => a == b,
            (Self::Ipv6(a), Self::Ipv6(b)) => a == b,
            _ => false,
        }
    }
}
impl Eq for Host<'_> {}

impl fmt::Display for Host<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(domain) => {
                for c in domain.chars() {
                    f.write_char(c.to_ascii_lowercase())?;
                }
                Ok(())
            }
            Self::Ipv4(addr) => write!(f, "{addr}"),
            Self::Ipv6(addr) => match addr.segments() {
                // URL serialization uses hex even when core prints a dotted IPv4 suffix.
                [0, 0, 0, 0, 0, 0xffff, hi, lo] => write!(f, "[::ffff:{hi:x}:{lo:x}]"),
                _ => write!(f, "[{addr}]"),
            },
        }
    }
}

/// A single HTTP(S) origin, compared by scheme, host and effective port.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Origin<'a> {
    scheme: Scheme,
    host: Host<'a>,
    port: u16,
}

impl fmt::Display for Origin<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.scheme {
            Scheme::Http => "http://",
            Scheme::Https => "https://",
        })?;
        write!(f, "{}", self.host)?;
        if self.port != self.scheme.default_port() {
            write!(f, ":{}", self.port)?;
        }
        Ok(())
    }
}

impl<'a> Origin<'a> {
    /// The HTTP or HTTPS scheme.
    #[must_use]
    pub const fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The typed host. Domain names preserve their original spelling.
    #[must_use]
    pub const fn host(&self) -> Host<'a> {
        self.host
    }

    /// The explicit port or the default for the scheme.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Parse a single serialized HTTP(S) origin without a path or query.
    ///
    /// # Errors
    ///
    /// Returns [`OriginError::NullOrigin`] for the exact value `null`. Other
    /// errors include unsupported schemes, missing hosts and invalid syntax
    /// such as a trailing slash or surrounding whitespace.
    /// Use [`Self::from_referer`] for URLs with a path or query.
    pub fn parse(value: &'a str) -> Result<Self, OriginError> {
        let Some((scheme, authority)) = value.split_once("://") else {
            return Err(if value == "null" {
                OriginError::NullOrigin
            } else if value.starts_with('/') {
                OriginError::MissingHost
            } else {
                OriginError::Malformed
            });
        };
        Self::from_parts(scheme, authority)
    }

    /// Extract the origin of an absolute HTTP(S) Referer with an optional path and query.
    ///
    /// Validates the path and query without decoding or retaining them. Literal
    /// square brackets are allowed in either component.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid origin, a fragment or an invalid
    /// character or percent escape in the path or query. The value `null`
    /// yields [`OriginError::Malformed`].
    pub fn from_referer(value: &'a str) -> Result<Self, OriginError> {
        let (scheme, rest) = value.split_once("://").ok_or(OriginError::Malformed)?;
        let (authority, tail) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        let origin = Self::from_parts(scheme, authority)?;
        validate_path_and_query(tail)?;
        Ok(origin)
    }

    fn from_parts(scheme: &str, authority: &'a str) -> Result<Self, OriginError> {
        let scheme = if scheme.eq_ignore_ascii_case("https") {
            Scheme::Https
        } else if scheme.eq_ignore_ascii_case("http") {
            Scheme::Http
        } else if scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(&c))
        {
            return Err(OriginError::UnsupportedScheme);
        } else {
            return Err(OriginError::Malformed);
        };

        Self::from_authority(scheme, authority)
    }

    /// Construct an origin from a scheme and a single `Host` or `:authority` value.
    ///
    /// Supply a host (bracketed for IPv6) and optional decimal port. An omitted
    /// port defaults to [`Scheme::default_port`]. The caller is responsible for
    /// determining the scheme and checking whether the authority is trusted.
    ///
    /// ```
    /// use http_origin::{Origin, Scheme};
    ///
    /// let origin = Origin::from_authority(Scheme::Https, "EXAMPLE.com:443").unwrap();
    /// assert_eq!(origin.to_string(), "https://example.com");
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`OriginError::MissingHost`] for an empty host and
    /// [`OriginError::Malformed`] for invalid syntax, including credentials,
    /// paths, queries and fragments.
    pub fn from_authority(scheme: Scheme, authority: &'a str) -> Result<Self, OriginError> {
        let (host, port) = if let Some(literal) = authority.strip_prefix('[') {
            let (addr, suffix) = literal.split_once(']').ok_or(OriginError::Malformed)?;
            let ip: Ipv6Addr = addr.parse().map_err(|_| OriginError::Malformed)?;
            let port = if suffix.is_empty() {
                None
            } else {
                Some(suffix.strip_prefix(':').ok_or(OriginError::Malformed)?)
            };
            (Host::Ipv6(ip), port)
        } else {
            let (name, port) = match authority.split_once(':') {
                Some((name, port)) => (name, Some(port)),
                None => (authority, None),
            };
            (parse_host(name)?, port)
        };
        let port = match port {
            None => scheme.default_port(),
            Some(digits) if digits.bytes().all(|b| b.is_ascii_digit()) => {
                digits.parse::<u16>().map_err(|_| OriginError::Malformed)?
            }
            Some(_) => return Err(OriginError::Malformed),
        };
        Ok(Self { scheme, host, port })
    }
}

// Accept ASCII DNS names and canonical dotted-decimal IPv4. A numeric final
// label can trigger browser-specific IPv4 parsing. Never treat it as DNS.
fn parse_host(host: &str) -> Result<Host<'_>, OriginError> {
    if host.is_empty() {
        return Err(OriginError::MissingHost);
    }
    // Preserve the terminal dot for comparison even though it isn't a label.
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.len() > 253
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err(OriginError::Malformed);
    }
    let last = name.rsplit('.').next().unwrap_or_default();
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    if last.bytes().all(|b| b.is_ascii_digit())
        || hex.is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return host
            .parse::<Ipv4Addr>()
            .map(Host::Ipv4)
            .map_err(|_| OriginError::Malformed);
    }
    Ok(Host::Domain(host))
}

// RFC 3986 pchar plus /, ?, [ and ]. No decoding, copying or path normalization.
fn validate_path_and_query(tail: &str) -> Result<(), OriginError> {
    let mut bytes = tail.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            for _ in 0..2 {
                if !bytes.next().is_some_and(|c| c.is_ascii_hexdigit()) {
                    return Err(OriginError::Malformed);
                }
            }
        } else if !b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?[]".contains(&b) {
            return Err(OriginError::Malformed);
        }
    }
    Ok(())
}

#[cfg(test)]
mod readme {
    // Rustdoc compiles the HeaderMap example separately from the library tests.
    use http as _;
}
