#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AcmeCause {
    DnsNxDomain,
    DnsServFail,
    Timeout,
    ConnectionRefused,
    ConnectionReset,
    TlsHandshakeFailed,
    Http4xx,
    Http5xx,
    InvalidResponse,
    Forbidden,
    #[default]
    Unknown,
}

impl std::fmt::Display for AcmeCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DnsNxDomain => write!(f, "DNS NXDOMAIN"),
            Self::DnsServFail => write!(f, "DNS SERVFAIL"),
            Self::Timeout => write!(f, "timeout"),
            Self::ConnectionRefused => write!(f, "connection refused"),
            Self::ConnectionReset => write!(f, "connection reset"),
            Self::TlsHandshakeFailed => write!(f, "TLS handshake failed"),
            Self::Http4xx => write!(f, "HTTP 4xx"),
            Self::Http5xx => write!(f, "HTTP 5xx"),
            Self::InvalidResponse => write!(f, "invalid response"),
            Self::Forbidden => write!(f, "forbidden by policy"),
            Self::Unknown => write!(f, "unknown (see details)"),
        }
    }
}

#[must_use]
pub fn parse_acme_cause(detail: &str) -> AcmeCause {
    let s = detail.to_lowercase();

    if s.contains("no such host") || s.contains("nxdomain") {
        return AcmeCause::DnsNxDomain;
    }
    if s.contains("servfail") || s.contains("server misbehaving") {
        return AcmeCause::DnsServFail;
    }

    if s.contains("timeout") || s.contains("timed out") || s.contains("deadline exceeded") {
        return AcmeCause::Timeout;
    }
    if s.contains("connection refused") {
        return AcmeCause::ConnectionRefused;
    }
    if s.contains("connection reset") || s.contains("reset by peer") {
        return AcmeCause::ConnectionReset;
    }

    if s.contains("tls")
        || s.contains("handshake failure")
        || s.contains("certificate verify failed")
    {
        return AcmeCause::TlsHandshakeFailed;
    }

    if contains_http_status(&s, 400..=499) {
        return AcmeCause::Http4xx;
    }
    if contains_http_status(&s, 500..=599) {
        return AcmeCause::Http5xx;
    }

    if s.contains("did not match")
        || s.contains("invalid response")
        || s.contains("key authorization")
    {
        return AcmeCause::InvalidResponse;
    }

    if s.contains("forbidden") || s.contains("not allowed") {
        return AcmeCause::Forbidden;
    }

    AcmeCause::Unknown
}

// Helper: detect HTTP status codes in text without heavy parsing
fn contains_http_status(s: &str, range: std::ops::RangeInclusive<u16>) -> bool {
    for code in range {
        // match " 404 ", ":404", "(404)", etc.
        let code_str = code.to_string();
        if s.contains(&format!(" {code_str}"))
            || s.contains(&format!(":{code_str}"))
            || s.contains(&format!("({code_str})"))
        {
            return true;
        }
    }
    false
}

#[must_use]
pub fn acme_error_to_string(e: &instant_acme::Error) -> String {
    match e {
        instant_acme::Error::Api(e) => {
            format!("{}\nFull error: {e}", parse_acme_cause(&e.to_string()))
        }
        e @ (instant_acme::Error::Crypto
        | instant_acme::Error::KeyRejected
        | instant_acme::Error::Http(_)
        | instant_acme::Error::Hyper(_)
        | instant_acme::Error::InvalidUri(_)
        | instant_acme::Error::Json(_)
        | instant_acme::Error::Timeout(_)
        | instant_acme::Error::Unsupported(_)
        | instant_acme::Error::Other(_)
        | instant_acme::Error::Str(_)
        | _) => e.to_string(),
    }
}
