//! Fixed local diagnostics only. No peer-controlled strings, addresses, file
//! names, payload, leaf, session identifier or raw TLS errors in reports.
use anyhow::Error;
use std::{
    io::ErrorKind,
    sync::Mutex,
    time::{Duration, Instant},
};

fn code(e: &Error) -> &'static str {
    let mut policy_error = false;
    for cause in e.chain() {
        // Match explicit local errors verbatim. Never print the original cause.
        let reason = match cause.to_string().as_str() {
            "identity changed or unavailable" => "identity_changed_restart_required",
            "key.pem requires owner-only permissions and a single link" => {
                "key_permissions (owner-only, single link)"
            }
            "regular file required" => "unsafe_entry (regular file required)",
            "unexpected credential type or file size" | "file size" => {
                "credential_format (file size)"
            }
            "multiple keys" => "credential_format (multiple keys)",
            "trust path writable by another user" => "permissions (writable)",
            "device denied" | "device not allowed" | "access denied" => "device_denied",
            "device revoked or policy unavailable" | "access revoked" => "authorization_ended",
            "wrong session owner" | "server identity changed during recovery" => {
                "identity_mismatch"
            }
            "session limit" | "session busy" => "capacity",
            "unsupported personal client" | "unsupported interface selection" => {
                "unsupported_platform"
            }
            "invalid site" => "public_ipv4_and_distinct_ports_required",
            "invalid source" => "invalid_source_ipv4",
            "trust directory must be a real directory" | "reparse point in trust path" => {
                "unsafe_directory"
            }
            "receive budget exhausted" => "receive_budget",
            "peer certificate no longer valid" => "certificate_invalid",
            "repeated recovery without progress" => "recovery_exhausted",
            "carrier interrupted" => "transport_interrupted",
            "network recovery deadline reached" | "recovery deadline" => "recovery_timeout",
            "transfer digest mismatch" => "integrity",
            "test expired" => "test_deadline",
            "read device allowlist" => {
                policy_error = true;
                continue;
            }
            "wrong version" | "invalid datagram envelope" => "protocol",
            _ => continue,
        };
        return reason;
    }
    if policy_error {
        return "policy_unavailable";
    }
    if e.is::<tokio::time::error::Elapsed>() {
        return "timeout";
    }
    if e.is::<rustls::Error>() {
        return "tls";
    }
    if let Some(q) = e.downcast_ref::<quinn::ConnectionError>() {
        return match q {
            quinn::ConnectionError::TimedOut => "timeout",
            quinn::ConnectionError::Reset => "reset",
            quinn::ConnectionError::TransportError(_) => "quic_transport",
            _ => "quic_closed",
        };
    }
    if let Some(io) = e.downcast_ref::<std::io::Error>() {
        if io.get_ref().is_some_and(|v| v.is::<rustls::Error>()) {
            return "tls";
        }
        return match io.kind() {
            ErrorKind::TimedOut => "timeout",
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe => {
                "reset"
            }
            ErrorKind::ConnectionRefused => "refused",
            ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable => "unreachable",
            ErrorKind::AddrInUse => "address_in_use",
            ErrorKind::AddrNotAvailable => "address_unavailable",
            ErrorKind::UnexpectedEof => "unexpected_eof",
            ErrorKind::NotFound => "file_missing",
            ErrorKind::PermissionDenied => "permission_denied",
            _ => "io",
        };
    }
    "invalid_state_or_configuration"
}

#[derive(Default)]
struct Throttle {
    since: Option<Instant>,
    sent: u32,
    suppressed: u64,
}
impl Throttle {
    fn next(&mut self, now: Instant) -> Option<u64> {
        if self
            .since
            .is_none_or(|start| now.duration_since(start) >= Duration::from_secs(10))
        {
            self.since = Some(now);
            self.sent = 0;
        }
        if self.sent >= 16 {
            self.suppressed = self.suppressed.saturating_add(1);
            None
        } else {
            self.sent += 1;
            Some(std::mem::take(&mut self.suppressed))
        }
    }
}
pub fn emit(stage: &'static str, e: &Error) {
    static LIMIT: Mutex<Throttle> = Mutex::new(Throttle {
        since: None,
        sent: 0,
        suppressed: 0,
    });
    let suppressed = if stage == "process" {
        Some(0)
    } else {
        LIMIT
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .next(Instant::now())
    };
    if let Some(n) = suppressed {
        eprintln!("event=error stage={stage} code={} suppressed={n}", code(e))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_keeps_permission_reason_without_path() {
        let e =
            anyhow::anyhow!("trust path writable by another user").context("read device allowlist");
        assert_eq!(code(&e), "permissions (writable)");
    }
    #[test]
    fn untrusted_error_text_never_reaches_output() {
        let e = anyhow::anyhow!("peer-controlled\nPASSWORD private.test token");
        assert_eq!(code(&e), "invalid_state_or_configuration");
        let e = std::io::Error::new(ErrorKind::ConnectionReset, "peer-controlled");
        assert_eq!(code(&e.into()), "reset");
        assert_eq!(
            code(&anyhow::anyhow!("wrong session owner")),
            "identity_mismatch"
        );
    }
    #[test]
    fn bursts_bounded_with_count() {
        let mut l = Throttle::default();
        let now = Instant::now();
        for _ in 0..16 {
            assert_eq!(l.next(now), Some(0))
        }
        for _ in 0..99 {
            assert!(l.next(now).is_none())
        }
        assert_eq!(l.next(now + Duration::from_secs(10)), Some(99));
    }
}
