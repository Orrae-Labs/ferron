use std::str::FromStr;

#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "solaris"
))]
#[expect(
    unsafe_code,
    reason = "`inet_aton` has no safe binding in `libc` or `nix`; declaring it is the only way to reach the C parser"
)]
unsafe extern "C" {
    fn inet_aton(source: *const libc::c_char, ip: *mut libc::in_addr) -> libc::c_int;
}

/// Tries to convert string to IP address, including alternative representations.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn convert(source: &str) -> Option<std::net::IpAddr> {
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "solaris"
    ))]
    if let Some(ip) = libc_inet_aton(source) {
        return Some(ip);
    }
    #[cfg(windows)]
    if let Some(ip) = wsa_string_to_address(source) {
        return Some(ip);
    }
    // Cross-platform fallback that doesn't support alternative representations...
    std::net::IpAddr::from_str(source)
        .map(|ip| ip.to_canonical())
        .ok()
}

/// Parses `source` with the C library's `inet_aton`, which accepts the classic alternative IPv4
/// forms (hex, octal, fewer than four parts).
#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "solaris"
))]
#[expect(
    unsafe_code,
    reason = "calls the C `inet_aton`; no safe binding exists in `libc` or `nix`"
)]
fn libc_inet_aton(source: &str) -> Option<std::net::IpAddr> {
    use std::ffi::CString;

    // inet_aton accepts null-terminated C string, not Rust &str, so convert it
    let source_c = CString::new(source).ok()?;
    let mut ip = std::mem::MaybeUninit::<libc::in_addr>::uninit();
    // SAFETY: `source_c` is a valid NUL-terminated string that outlives the call, and
    // `ip.as_mut_ptr()` points to writable memory sized and aligned for one `in_addr`.
    // `inet_aton` only reads the string and writes at most one `in_addr`.
    let parsed = unsafe { inet_aton(source_c.as_ptr(), ip.as_mut_ptr()) };
    if parsed == 0 {
        return None;
    }
    // SAFETY: `inet_aton` returned non-zero, which means it wrote a full `in_addr` to `ip`.
    let ip = unsafe { ip.assume_init() };
    // in_addr.s_addr is in network byte order (big-endian),
    // while Rust's Ipv4Addr is host order.
    let ip_u32 = u32::from_be(ip.s_addr);
    Some(std::net::Ipv4Addr::from(ip_u32).into())
}

/// Parses `source` with Winsock's `WSAStringToAddressW`, which accepts the alternative IPv4
/// forms and IPv6.
#[cfg(windows)]
fn wsa_string_to_address(source: &str) -> Option<std::net::IpAddr> {
    ensure_winsock_started();

    let source_hstring = windows::core::HSTRING::from(source);
    wsa_parse_v4(&source_hstring).or_else(|| wsa_parse_v6(&source_hstring))
}

/// Initializes Winsock, which the `WSA*` functions require, until one call succeeds.
///
/// Winsock counts successful `WSAStartup` calls and nothing here calls `WSACleanup`. No call is
/// made after the first success, so the count stays at one plus any threads that raced that call.
/// A failed startup is retried on the next call; until then the parse calls fail and `convert`
/// uses the std fallback.
#[cfg(windows)]
fn ensure_winsock_started() {
    use std::sync::atomic::{AtomicBool, Ordering};

    static WINSOCK_STARTED: AtomicBool = AtomicBool::new(false);
    if !WINSOCK_STARTED.load(Ordering::Acquire) && wsa_startup() {
        WINSOCK_STARTED.store(true, Ordering::Release);
    }
}

/// Calls `WSAStartup` for Winsock 2.2 and reports whether it succeeded.
#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "`WSAStartup` is only exposed as an unsafe FFI call by the `windows` crate"
)]
fn wsa_startup() -> bool {
    let mut wsa_data = windows::Win32::Networking::WinSock::WSADATA::default();
    // SAFETY: `wsa_data` is a valid, writable `WSADATA` for the duration of the call.
    let status =
        unsafe { windows::Win32::Networking::WinSock::WSAStartup(0x202, &raw mut wsa_data) };
    status == 0
}

/// Parses an IPv4 address (including alternative forms) with `WSAStringToAddressW`.
#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "`WSAStringToAddressW` is only exposed as an unsafe FFI call by the `windows` crate"
)]
fn wsa_parse_v4(source: &windows::core::HSTRING) -> Option<std::net::IpAddr> {
    use windows::Win32::Networking::WinSock::{SOCKADDR, SOCKADDR_IN};

    let expected_size = i32::try_from(std::mem::size_of::<SOCKADDR_IN>()).ok()?;
    let mut ip = SOCKADDR_IN::default();
    let mut ip_size = expected_size;
    // SAFETY: `ip` is a writable `SOCKADDR_IN` and `ip_size` holds its exact size, so the call
    // writes at most `ip_size` bytes into it; `source` is a valid NUL-terminated wide string.
    let result = unsafe {
        windows::Win32::Networking::WinSock::WSAStringToAddressW(
            source,
            i32::from(windows::Win32::Networking::WinSock::AF_INET.0),
            None,
            (&raw mut ip).cast::<SOCKADDR>(),
            &raw mut ip_size,
        )
    };
    if result == 0 && ip_size == expected_size {
        return Some(std::net::Ipv4Addr::from(ip.sin_addr).into());
    }
    None
}

/// Parses an IPv6 address with `WSAStringToAddressW`.
#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "`WSAStringToAddressW` is only exposed as an unsafe FFI call by the `windows` crate"
)]
fn wsa_parse_v6(source: &windows::core::HSTRING) -> Option<std::net::IpAddr> {
    use windows::Win32::Networking::WinSock::{SOCKADDR, SOCKADDR_IN6};

    let expected_size = i32::try_from(std::mem::size_of::<SOCKADDR_IN6>()).ok()?;
    let mut ip = SOCKADDR_IN6::default();
    let mut ip_size = expected_size;
    // SAFETY: `ip` is a writable `SOCKADDR_IN6` and `ip_size` holds its exact size, so the call
    // writes at most `ip_size` bytes into it; `source` is a valid NUL-terminated wide string.
    let result = unsafe {
        windows::Win32::Networking::WinSock::WSAStringToAddressW(
            source,
            i32::from(windows::Win32::Networking::WinSock::AF_INET6.0),
            None,
            (&raw mut ip).cast::<SOCKADDR>(),
            &raw mut ip_size,
        )
    };
    if result == 0 && ip_size == expected_size {
        let addr: std::net::IpAddr = std::net::Ipv6Addr::from(ip.sin6_addr).into();
        return Some(addr.to_canonical());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::convert;

    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "solaris"
    ))]
    #[test]
    fn libc_inet_aton_parses_alternative_ip() {
        assert_eq!(convert("0x7f.0.0.1"), Some("127.0.0.1".parse().unwrap()));
        assert_eq!(convert("2130706433"), Some("127.0.0.1".parse().unwrap()));
        assert_eq!(convert("0177.0.0.1"), Some("127.0.0.1".parse().unwrap()));
    }

    #[cfg(windows)]
    #[test]
    fn windows_inet_aton_parses_alternative_ip() {
        assert_eq!(convert("0x7f.0.0.1"), Some("127.0.0.1".parse().unwrap()));
        assert_eq!(convert("2130706433"), Some("127.0.0.1".parse().unwrap()));
        assert_eq!(convert("0177.0.0.1"), Some("127.0.0.1".parse().unwrap()));
    }
}
