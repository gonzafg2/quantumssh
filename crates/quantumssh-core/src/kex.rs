//! Key-exchange negotiation: the ADR-0021 `SSH_MSG_KEXINIT` profile,
//! byte for byte.
//!
//! ADR-0021 is the single authoritative reference this module
//! hard-codes. The binding rules implemented here:
//!
//! - **Selection is client-list-wins** (RFC 4253 §7.1): the
//!   negotiated algorithm in each slot is the first entry on the
//!   *client's* list that the server also offers.
//! - **Marker pseudo-algorithms are never selectable**: `kex-strict-*`
//!   and `ext-info-*` are filtered out before selection and before
//!   any emptiness check (RFC 8308 §2.2).
//! - **The negotiated KEX must be `mlkem768x25519-sha256`** — there is
//!   no fallback. Every *negotiation* rejection uses
//!   `SSH_DISCONNECT_KEY_EXCHANGE_FAILED` (3); a packet that is
//!   malformed at the wire level is the transport's concern and is
//!   rejected there with `SSH_DISCONNECT_PROTOCOL_ERROR` (2).
//! - **strict-kex is required on the initial KEXINIT** and the marker
//!   is ignored on re-key KEXINITs.
//! - **The MAC list never fails** under the AEAD-only profile, and
//!   languages never participate in failure.

use crate::wire::{self, Reader, Writer};

/// `SSH_MSG_DISCONNECT` (RFC 4253 §11.1).
pub const SSH_MSG_DISCONNECT: u8 = 1;
/// `SSH_MSG_EXT_INFO` (RFC 8308 §2.3).
pub const SSH_MSG_EXT_INFO: u8 = 7;
/// `SSH_MSG_KEXINIT` (RFC 4253 §7.1).
pub const SSH_MSG_KEXINIT: u8 = 20;
/// `SSH_MSG_NEWKEYS` (RFC 4253 §7.3).
pub const SSH_MSG_NEWKEYS: u8 = 21;
/// Hybrid KEX initiation, client → server
/// (RFC 10042 §2.2; shares number 30).
pub const SSH_MSG_KEX_HYBRID_INIT: u8 = 30;
/// Hybrid KEX reply, server → client.
pub const SSH_MSG_KEX_HYBRID_REPLY: u8 = 31;

/// `SSH_DISCONNECT_PROTOCOL_ERROR` (RFC 4253 §11.1).
pub const DISCONNECT_PROTOCOL_ERROR: u32 = 2;
/// `SSH_DISCONNECT_KEY_EXCHANGE_FAILED` (RFC 4253 §11.1) — the single
/// code ADR-0021 binds to every negotiation rejection.
pub const DISCONNECT_KEY_EXCHANGE_FAILED: u32 = 3;

/// The only real key exchange offered (ADR-0021).
pub const KEX_ALGORITHM: &str = "mlkem768x25519-sha256";
/// Server-side strict-kex marker (Terrapin defence).
pub const STRICT_KEX_SERVER: &str = "kex-strict-s-v00@openssh.com";
/// Client-side strict-kex marker, required on the initial KEXINIT.
pub const STRICT_KEX_CLIENT: &str = "kex-strict-c-v00@openssh.com";
/// Client indicator that it accepts `SSH_MSG_EXT_INFO` (RFC 8308) —
/// the gate for the server's `server-sig-algs` send.
pub const EXT_INFO_CLIENT: &str = "ext-info-c";

/// `kex_algorithms` as advertised on the **initial** KEXINIT (ADR-0021 §1).
pub const KEX_LIST: &str = "mlkem768x25519-sha256,kex-strict-s-v00@openssh.com";
/// `kex_algorithms` on a **re-key** KEXINIT: the `kex-strict-*` marker is
/// omitted (ADR-0021: the pseudo-algorithms are ignored on re-key, and
/// OpenSSH omits them). Just the one real KEX.
pub const KEX_LIST_REKEY: &str = "mlkem768x25519-sha256";
/// `server_host_key_algorithms`: the composite alone (ADR-0047, which
/// supersedes ADR-0021 §2).
pub const HOST_KEY_LIST: &str = "ssh-mldsa44-ed25519";
/// `encryption_algorithms_*`, both directions (ADR-0021 §3–4).
pub const ENCRYPTION_LIST: &str = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com";
/// `mac_algorithms_*`, both directions — nominal only, never
/// exercised under the AEAD-only profile (ADR-0021 §5–6).
pub const MAC_LIST: &str = "hmac-sha2-512-etm@openssh.com";
/// `compression_algorithms_*`, both directions (ADR-0021 §7–8).
pub const COMPRESSION_LIST: &str = "none";

/// Per-list parse bound: a single KEXINIT name-list longer than this
/// is hostile (OpenSSH's complete lists are under 2 KiB).
const NAME_LIST_BOUND: usize = 8192;

/// A negotiation rejection: the reason (for the `kex.failed` audit
/// event) and the disconnect code to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    /// Structured reason string (ADR-0024 `kex.failed.reason`).
    pub reason: &'static str,
    /// SSH disconnect reason code to send.
    pub disconnect_code: u32,
}

impl Rejection {
    pub(crate) const fn kex_failed(reason: &'static str) -> Self {
        Self {
            reason,
            disconnect_code: DISCONNECT_KEY_EXCHANGE_FAILED,
        }
    }
}

/// Errors from parsing or negotiating a peer KEXINIT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KexError {
    /// The KEXINIT payload is malformed at the wire level.
    Wire(wire::WireError),
    /// The negotiation rejected the peer (fail closed).
    Rejected(Rejection),
}

impl From<wire::WireError> for KexError {
    fn from(e: wire::WireError) -> Self {
        Self::Wire(e)
    }
}

impl std::fmt::Display for KexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Wire(e) => write!(f, "malformed KEXINIT: {e}"),
            Self::Rejected(r) => write!(f, "negotiation rejected: {}", r.reason),
        }
    }
}

impl std::error::Error for KexError {}

/// The peer's parsed KEXINIT (zero-copy over its payload).
#[derive(Debug)]
pub struct PeerKexInit<'a> {
    /// Peer `kex_algorithms`, markers included (filtered at
    /// negotiation, not at parse).
    pub kex_algorithms: wire::NameList<'a>,
    /// Peer `server_host_key_algorithms`.
    pub server_host_key_algorithms: wire::NameList<'a>,
    /// Peer `encryption_algorithms_client_to_server`.
    pub encryption_c2s: wire::NameList<'a>,
    /// Peer `encryption_algorithms_server_to_client`.
    pub encryption_s2c: wire::NameList<'a>,
    /// Peer `compression_algorithms_client_to_server`.
    pub compression_c2s: wire::NameList<'a>,
    /// Peer `compression_algorithms_server_to_client`.
    pub compression_s2c: wire::NameList<'a>,
    /// `first_kex_packet_follows` (RFC 4253 §7.1).
    pub first_kex_packet_follows: bool,
}

/// The negotiation outcome the transport machine proceeds with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    /// Always [`KEX_ALGORITHM`] — kept explicit for the
    /// `kex.completed` log event.
    pub kex_algorithm: &'static str,
    /// Always [`HOST_KEY_LIST`]'s one name, `ssh-mldsa44-ed25519`.
    pub host_key_algorithm: &'static str,
    /// Cipher for client→server, client's preference.
    pub cipher_c2s: String,
    /// Cipher for server→client, client's preference.
    pub cipher_s2c: String,
    /// The client offered `ext-info-c`: send one `SSH_MSG_EXT_INFO`
    /// after our first NEWKEYS (ADR-0021).
    pub ext_info: bool,
    /// The peer sent `first_kex_packet_follows = TRUE` with a wrong
    /// guess: the transport must silently skip its next KEX packet
    /// (RFC 4253 §7.1; ADR-0021).
    pub skip_guessed_packet: bool,
}

/// Builds our KEXINIT payload (message byte + cookie + the ADR-0021
/// profile), returning the exact bytes — the caller keeps them as
/// `I_S` for the exchange hash.
///
/// # Errors
///
/// Fails only if the OS random source fails to produce the 16-byte
/// cookie (RFC 4253 §7.1 requires it to be random).
pub fn build_kexinit() -> Result<Vec<u8>, KexError> {
    build_kexinit_with(KEX_LIST)
}

/// Builds a **re-key** KEXINIT (RFC 4253 §9).
///
/// Identical to [`build_kexinit`] but advertises [`KEX_LIST_REKEY`] — no
/// `kex-strict-*` marker (ADR-0021). `ext-info-*` is likewise not
/// advertised; `EXT_INFO` is an initial-handshake concern (RFC 8308) and
/// is not re-sent on re-key.
///
/// # Errors
///
/// Fails only if the OS random source fails to produce the 16-byte cookie.
pub fn build_rekey_kexinit() -> Result<Vec<u8>, KexError> {
    build_kexinit_with(KEX_LIST_REKEY)
}

/// Shared KEXINIT body; the `kex_algorithms` list is the only difference
/// between the initial and re-key variants.
fn build_kexinit_with(kex_list: &str) -> Result<Vec<u8>, KexError> {
    let mut cookie = [0u8; 16];
    getrandom::fill(&mut cookie).map_err(|_| KexError::Wire(wire::WireError::Truncated))?;

    let mut w = Writer::new();
    w.put_byte(SSH_MSG_KEXINIT);
    w.put_bytes(&cookie);
    w.put_name_list(kex_list);
    w.put_name_list(HOST_KEY_LIST);
    w.put_name_list(ENCRYPTION_LIST);
    w.put_name_list(ENCRYPTION_LIST);
    w.put_name_list(MAC_LIST);
    w.put_name_list(MAC_LIST);
    w.put_name_list(COMPRESSION_LIST);
    w.put_name_list(COMPRESSION_LIST);
    w.put_name_list(""); // languages_client_to_server
    w.put_name_list(""); // languages_server_to_client
    w.put_boolean(false); // first_kex_packet_follows (ADR-0021)
    w.put_uint32(0); // reserved
    Ok(w.into_bytes())
}

/// Parses a peer KEXINIT payload (starting at the message byte).
///
/// # Errors
///
/// [`KexError::Wire`] on any malformed, truncated, oversized, or
/// trailing-garbage payload — fail closed, no tolerance parsing.
pub fn parse_kexinit(payload: &[u8]) -> Result<PeerKexInit<'_>, KexError> {
    let mut r = Reader::new(payload);
    let msg = r.byte()?;
    if msg != SSH_MSG_KEXINIT {
        return Err(KexError::Wire(wire::WireError::Truncated));
    }
    let _cookie = r.bytes(16)?;
    let kex_algorithms = r.name_list(NAME_LIST_BOUND)?;
    let server_host_key_algorithms = r.name_list(NAME_LIST_BOUND)?;
    let encryption_c2s = r.name_list(NAME_LIST_BOUND)?;
    let encryption_s2c = r.name_list(NAME_LIST_BOUND)?;
    let _mac_c2s = r.name_list(NAME_LIST_BOUND)?;
    let _mac_s2c = r.name_list(NAME_LIST_BOUND)?;
    let compression_c2s = r.name_list(NAME_LIST_BOUND)?;
    let compression_s2c = r.name_list(NAME_LIST_BOUND)?;
    let _languages_c2s = r.name_list(NAME_LIST_BOUND)?;
    let _languages_s2c = r.name_list(NAME_LIST_BOUND)?;
    let first_kex_packet_follows = r.boolean()?;
    let _reserved = r.uint32()?;
    r.finish()?;
    Ok(PeerKexInit {
        kex_algorithms,
        server_host_key_algorithms,
        encryption_c2s,
        encryption_s2c,
        compression_c2s,
        compression_s2c,
        first_kex_packet_follows,
    })
}

/// True for the marker pseudo-algorithms that are never selectable as
/// a key exchange (RFC 8308 §2.2; strict-kex extension).
fn is_marker(name: &str) -> bool {
    name.starts_with("kex-strict-") || name.starts_with("ext-info-")
}

/// Negotiates against a peer KEXINIT per ADR-0021.
///
/// `initial` distinguishes the first KEXINIT (strict-kex marker
/// required; `ext-info-c` honoured) from re-key KEXINITs (markers
/// ignored entirely, per the strict-kex extension).
///
/// # Errors
///
/// [`KexError::Rejected`] with `SSH_DISCONNECT_KEY_EXCHANGE_FAILED`
/// (3) on every rejection path: no hybrid KEX offered, no strict-kex
/// marker on the initial KEXINIT, or an empty intersection on a
/// required list (host key, encryption, compression). The MAC and
/// language lists never fail (ADR-0021).
pub fn negotiate(peer: &PeerKexInit<'_>, initial: bool) -> Result<Negotiated, KexError> {
    // Markers are filtered BEFORE selection and before any emptiness
    // check: a hostile client echoing our own markers must not produce
    // a non-empty intersection (ADR-0021; RFC 8308 §2.2).
    let mut peer_real_kex = peer.kex_algorithms.names().filter(|n| !is_marker(n));

    // The negotiated KEX must be the hybrid — client-list-wins is
    // trivial with a single server entry, but the check is on the
    // peer's REAL algorithms only.
    if !peer_real_kex.any(|n| n == KEX_ALGORITHM) {
        return Err(KexError::Rejected(Rejection::kex_failed("no-hybrid-kex")));
    }

    // strict-kex is required, not merely offered — on the initial
    // KEXINIT only (the marker is ignored when re-keying).
    if initial && !peer.kex_algorithms.contains(STRICT_KEX_CLIENT) {
        return Err(KexError::Rejected(Rejection::kex_failed("no-strict-kex")));
    }

    // Host key: client-list-wins against our single entry.
    if !peer.server_host_key_algorithms.contains(HOST_KEY_LIST) {
        return Err(KexError::Rejected(Rejection::kex_failed(
            "no-host-key-algorithm",
        )));
    }

    // Ciphers: the first entry on the CLIENT's list that we offer
    // (RFC 4253 §7.1) — our list order expresses nothing.
    let ours: Vec<&str> = ENCRYPTION_LIST.split(',').collect();
    let pick = |peer_list: &wire::NameList<'_>| -> Option<String> {
        peer_list
            .names()
            .find(|n| ours.contains(n))
            .map(str::to_owned)
    };
    let Some(cipher_c2s) = pick(&peer.encryption_c2s) else {
        return Err(KexError::Rejected(Rejection::kex_failed("no-cipher-c2s")));
    };
    let Some(cipher_s2c) = pick(&peer.encryption_s2c) else {
        return Err(KexError::Rejected(Rejection::kex_failed("no-cipher-s2c")));
    };

    // Compression: "none" is our only entry, both directions — a peer
    // whose list omits it (e.g. offers only zlib) fails negotiation.
    // Zero legacy: no compression code is compiled in (ADR-0021 §7–8).
    if !peer.compression_c2s.contains(COMPRESSION_LIST)
        || !peer.compression_s2c.contains(COMPRESSION_LIST)
    {
        return Err(KexError::Rejected(Rejection::kex_failed("no-compression")));
    }

    // MAC: never consulted — both ciphers are AEAD, selection is
    // skipped entirely and an empty intersection is never fatal
    // (ADR-0021). Languages: never participate.

    // ext-info-c is only meaningful on the initial KEXINIT.
    let ext_info = initial && peer.kex_algorithms.contains(EXT_INFO_CLIENT);

    // first_kex_packet_follows: the guess is wrong unless the peer's
    // FIRST kex algorithm and FIRST host-key algorithm match the
    // negotiated ones (RFC 4253 §7.1). With our single-entry lists,
    // that means first-real-kex == hybrid and first-host-key ==
    // ssh-mldsa44-ed25519; a wrong guess means the transport silently skips
    // the peer's next KEX packet.
    let skip_guessed_packet = peer.first_kex_packet_follows && {
        let first_kex = peer.kex_algorithms.names().next();
        let first_hostkey = peer.server_host_key_algorithms.names().next();
        first_kex != Some(KEX_ALGORITHM) || first_hostkey != Some(HOST_KEY_LIST)
    };

    Ok(Negotiated {
        kex_algorithm: KEX_ALGORITHM,
        host_key_algorithm: HOST_KEY_LIST,
        cipher_c2s,
        cipher_s2c,
        ext_info,
        skip_guessed_packet,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a client KEXINIT payload for tests.
    fn client_kexinit(kex: &str, host_keys: &str, ciphers: &str, first_follows: bool) -> Vec<u8> {
        let mut w = Writer::new();
        w.put_byte(SSH_MSG_KEXINIT);
        w.put_bytes(&[0u8; 16]);
        w.put_name_list(kex);
        w.put_name_list(host_keys);
        w.put_name_list(ciphers);
        w.put_name_list(ciphers);
        w.put_name_list("hmac-sha2-256-etm@openssh.com");
        w.put_name_list("hmac-sha2-256-etm@openssh.com");
        w.put_name_list("none,zlib@openssh.com");
        w.put_name_list("none,zlib@openssh.com");
        w.put_name_list("");
        w.put_name_list("");
        w.put_boolean(first_follows);
        w.put_uint32(0);
        w.into_bytes()
    }

    const OPENSSH_KEX: &str = "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ext-info-c,kex-strict-c-v00@openssh.com";
    // OpenSSH 10.6 lists the composite last (`myproposal.h`).
    const OPENSSH_HOSTKEYS: &str = "ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ssh-mldsa44-ed25519";
    const OPENSSH_CIPHERS: &str = "chacha20-poly1305@openssh.com,aes128-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com";

    /// Asserts every name-list of our KEXINIT `payload` against the
    /// negotiation profile, version 1 (RFC-0015 §1), written out as
    /// literals: a changed constant fails here, not only a missing name.
    fn assert_profile_v1(payload: &[u8], kex_algorithms: &str) {
        let mut r = Reader::new(payload);
        assert_eq!(r.byte().unwrap(), SSH_MSG_KEXINIT);
        for _ in 0..16 {
            r.byte().unwrap(); // cookie
        }
        let lists = [
            kex_algorithms,
            "ssh-mldsa44-ed25519",
            "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
            "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
            "hmac-sha2-512-etm@openssh.com",
            "hmac-sha2-512-etm@openssh.com",
            "none",
            "none",
            "",
            "",
        ];
        for expected in lists {
            assert_eq!(r.string(NAME_LIST_BOUND).unwrap(), expected.as_bytes());
        }
        assert!(!r.boolean().unwrap(), "first_kex_packet_follows");
        assert_eq!(r.uint32().unwrap(), 0, "reserved");
        r.finish().unwrap();
    }

    #[test]
    fn our_kexinit_matches_the_adr_0021_profile() {
        let payload = build_kexinit().unwrap();
        assert_profile_v1(
            &payload,
            "mlkem768x25519-sha256,kex-strict-s-v00@openssh.com",
        );
        // Two distinct builds differ (random cookie).
        let second = build_kexinit().unwrap();
        assert_ne!(payload, second);
        assert_eq!(payload.len(), second.len());
    }

    #[test]
    fn rekey_kexinit_omits_strict_marker() {
        // The real KEX is offered; the strict-kex marker is NOT (ADR-0021:
        // markers are absent/ignored on re-key KEXINITs).
        assert_profile_v1(&build_rekey_kexinit().unwrap(), "mlkem768x25519-sha256");
    }

    #[test]
    fn negotiates_with_a_stock_openssh_offer() {
        let payload = client_kexinit(OPENSSH_KEX, OPENSSH_HOSTKEYS, OPENSSH_CIPHERS, false);
        let peer = parse_kexinit(&payload).unwrap();
        let n = negotiate(&peer, true).unwrap();
        assert_eq!(n.kex_algorithm, "mlkem768x25519-sha256");
        assert_eq!(n.host_key_algorithm, "ssh-mldsa44-ed25519");
        // Client's list puts chacha20 first → client preference wins.
        assert_eq!(n.cipher_c2s, "chacha20-poly1305@openssh.com");
        assert!(n.ext_info);
        assert!(!n.skip_guessed_packet);
    }

    #[test]
    fn client_cipher_preference_wins_not_ours() {
        // Client prefers AES-GCM; our list has chacha20 first. The
        // client's order must decide (RFC 4253 §7.1 — the inversion
        // the ADR-0021 review caught).
        let ciphers = "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com";
        let payload = client_kexinit(OPENSSH_KEX, OPENSSH_HOSTKEYS, ciphers, false);
        let peer = parse_kexinit(&payload).unwrap();
        let n = negotiate(&peer, true).unwrap();
        assert_eq!(n.cipher_c2s, "aes256-gcm@openssh.com");
        assert_eq!(n.cipher_s2c, "aes256-gcm@openssh.com");
    }

    #[test]
    fn compression_without_none_is_rejected() {
        // Zero legacy: a client offering only zlib — no "none" — must
        // fail negotiation with code 3; no compression code is
        // compiled in, so there is nothing to fall back to.
        let mut w = Writer::new();
        w.put_byte(SSH_MSG_KEXINIT);
        w.put_bytes(&[0u8; 16]);
        w.put_name_list(OPENSSH_KEX);
        w.put_name_list(OPENSSH_HOSTKEYS);
        w.put_name_list(OPENSSH_CIPHERS);
        w.put_name_list(OPENSSH_CIPHERS);
        w.put_name_list("hmac-sha2-256-etm@openssh.com");
        w.put_name_list("hmac-sha2-256-etm@openssh.com");
        w.put_name_list("zlib@openssh.com,zlib");
        w.put_name_list("zlib@openssh.com,zlib");
        w.put_name_list("");
        w.put_name_list("");
        w.put_boolean(false);
        w.put_uint32(0);
        let payload = w.into_bytes();
        let peer = parse_kexinit(&payload).unwrap();
        let err = negotiate(&peer, true).unwrap_err();
        assert_eq!(
            err,
            KexError::Rejected(Rejection {
                reason: "no-compression",
                disconnect_code: DISCONNECT_KEY_EXCHANGE_FAILED,
            })
        );
    }

    #[test]
    fn hostile_marker_echo_cannot_be_negotiated() {
        // The attack from the ADR-0021 review: a client echoing our
        // own markers, with no real KEX, must be rejected — the
        // literal intersection is non-empty but contains no real
        // algorithm.
        for kex in [
            "kex-strict-s-v00@openssh.com",
            "ext-info-s",
            "kex-strict-s-v00@openssh.com,ext-info-s,kex-strict-c-v00@openssh.com",
        ] {
            let payload = client_kexinit(kex, OPENSSH_HOSTKEYS, OPENSSH_CIPHERS, false);
            let peer = parse_kexinit(&payload).unwrap();
            let err = negotiate(&peer, true).unwrap_err();
            assert_eq!(
                err,
                KexError::Rejected(Rejection {
                    reason: "no-hybrid-kex",
                    disconnect_code: DISCONNECT_KEY_EXCHANGE_FAILED,
                }),
                "marker echo {kex:?} must fail closed"
            );
        }
    }

    #[test]
    fn non_hybrid_client_gets_key_exchange_failed() {
        // The ADR-0020 negative interop case: classical-only client.
        let payload = client_kexinit(
            "curve25519-sha256,ecdh-sha2-nistp256,kex-strict-c-v00@openssh.com",
            OPENSSH_HOSTKEYS,
            OPENSSH_CIPHERS,
            false,
        );
        let peer = parse_kexinit(&payload).unwrap();
        let err = negotiate(&peer, true).unwrap_err();
        let KexError::Rejected(r) = err else {
            panic!("expected rejection")
        };
        assert_eq!(r.reason, "no-hybrid-kex");
        assert_eq!(r.disconnect_code, DISCONNECT_KEY_EXCHANGE_FAILED);
    }

    #[test]
    fn missing_strict_kex_is_rejected_on_initial_but_ignored_on_rekey() {
        let kex_no_strict = "mlkem768x25519-sha256,ext-info-c";
        let payload = client_kexinit(kex_no_strict, OPENSSH_HOSTKEYS, OPENSSH_CIPHERS, false);
        let peer = parse_kexinit(&payload).unwrap();

        // Initial: required (ADR-0021), code 3.
        let err = negotiate(&peer, true).unwrap_err();
        let KexError::Rejected(r) = err else {
            panic!("expected rejection")
        };
        assert_eq!(r.reason, "no-strict-kex");
        assert_eq!(r.disconnect_code, DISCONNECT_KEY_EXCHANGE_FAILED);

        // Re-key: the marker's absence is ignored (OpenSSH omits it).
        negotiate(&peer, false).unwrap();
    }

    #[test]
    fn legacy_cipher_only_client_fails_closed_with_code_3() {
        // The flagship zero-legacy rejection from the ADR-0021 review:
        // `ssh -c aes128-ctr` passes the KEX check, then hits an empty
        // cipher intersection — which must be explicit, not undefined.
        let payload = client_kexinit(OPENSSH_KEX, OPENSSH_HOSTKEYS, "aes128-ctr", false);
        let peer = parse_kexinit(&payload).unwrap();
        let err = negotiate(&peer, true).unwrap_err();
        let KexError::Rejected(r) = err else {
            panic!("expected rejection")
        };
        assert_eq!(r.reason, "no-cipher-c2s");
        assert_eq!(r.disconnect_code, DISCONNECT_KEY_EXCHANGE_FAILED);
    }

    #[test]
    fn mac_mismatch_never_fails() {
        // Client offers only a MAC we do not list: under the AEAD-only
        // profile MAC selection is skipped entirely (ADR-0021 — the
        // 'discarded vs skipped' review finding). The helper already
        // writes a MAC list we don't offer; negotiation must succeed.
        let payload = client_kexinit(OPENSSH_KEX, OPENSSH_HOSTKEYS, OPENSSH_CIPHERS, false);
        let peer = parse_kexinit(&payload).unwrap();
        negotiate(&peer, true).unwrap();
    }

    #[test]
    fn ext_info_only_honoured_on_initial_kexinit() {
        let payload = client_kexinit(OPENSSH_KEX, OPENSSH_HOSTKEYS, OPENSSH_CIPHERS, false);
        let peer = parse_kexinit(&payload).unwrap();
        assert!(negotiate(&peer, true).unwrap().ext_info);
        assert!(!negotiate(&peer, false).unwrap().ext_info);
    }

    #[test]
    fn wrong_guess_is_skipped_right_guess_is_not() {
        // Wrong guess: client's first kex entry is not the hybrid.
        let wrong = client_kexinit(
            "curve25519-sha256,mlkem768x25519-sha256,kex-strict-c-v00@openssh.com",
            OPENSSH_HOSTKEYS,
            OPENSSH_CIPHERS,
            true,
        );
        let peer = parse_kexinit(&wrong).unwrap();
        assert!(negotiate(&peer, true).unwrap().skip_guessed_packet);

        // Right guess: hybrid first, ssh-mldsa44-ed25519 first.
        let right = client_kexinit(
            "mlkem768x25519-sha256,kex-strict-c-v00@openssh.com",
            "ssh-mldsa44-ed25519",
            OPENSSH_CIPHERS,
            true,
        );
        let peer = parse_kexinit(&right).unwrap();
        assert!(!negotiate(&peer, true).unwrap().skip_guessed_packet);

        // No guess flag: never skipped.
        let none = client_kexinit(OPENSSH_KEX, OPENSSH_HOSTKEYS, OPENSSH_CIPHERS, false);
        let peer = parse_kexinit(&none).unwrap();
        assert!(!negotiate(&peer, true).unwrap().skip_guessed_packet);
    }

    /// ADR-0047: a client that cannot verify the composite, such as one
    /// limited to `ssh-ed25519`, fails negotiation; nothing falls back.
    #[test]
    fn a_client_without_the_composite_host_key_is_refused() {
        for hostkeys in ["ssh-ed25519", "ssh-mldsa44-ed25519@openssh.com,ssh-ed25519"] {
            let payload = client_kexinit(OPENSSH_KEX, hostkeys, OPENSSH_CIPHERS, false);
            let peer = parse_kexinit(&payload).unwrap();
            let Err(KexError::Rejected(rejection)) = negotiate(&peer, true) else {
                panic!("{hostkeys} negotiated");
            };
            assert_eq!(rejection.reason, "no-host-key-algorithm");
            assert_eq!(rejection.disconnect_code, DISCONNECT_KEY_EXCHANGE_FAILED);
        }
    }

    #[test]
    fn malformed_kexinit_payloads_fail_closed() {
        // Truncated, wrong message byte, trailing garbage.
        assert!(parse_kexinit(&[]).is_err());
        assert!(parse_kexinit(&[99]).is_err());
        let mut ok = client_kexinit(OPENSSH_KEX, OPENSSH_HOSTKEYS, OPENSSH_CIPHERS, false);
        ok.push(0xFF);
        assert!(parse_kexinit(&ok).is_err());
    }
}

// ---------------------------------------------------------------------------
// Hybrid key exchange (RFC 10042)
// ---------------------------------------------------------------------------

use ml_kem::{B32, EncapsulationKey, MlKem768};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, Zeroizing};

/// ML-KEM-768 encapsulation-key encoding length (FIPS 203).
pub const MLKEM_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length (FIPS 203).
pub const MLKEM_CT_LEN: usize = 1088;
/// X25519 public-key length (RFC 7748).
pub const X25519_LEN: usize = 32;
/// `C_INIT`: client's concatenated `EK_PQ ‖ PK_CL` (RFC 10042 §2.1).
pub const CLIENT_INIT_LEN: usize = MLKEM_EK_LEN + X25519_LEN;
/// `S_REPLY`: server's concatenated `CT_PQ ‖ PK_CL` (RFC 10042 §2.1).
pub const SERVER_REPLY_LEN: usize = MLKEM_CT_LEN + X25519_LEN;

// Bytes of stack wiped below each operation (ADR-0075 §3): the
// smallest power of two at or above the operation's deepest dev-profile
// depth, measured on arm64 and x86_64. The tests of
// `tests::stack_residue` fail if an operation outgrows its wipe.
//
// The wipe is `zeroize::zeroize_stack`, called from the frame that
// called the work. That work must run in an `#[inline(never)]`
// function, or the wipe covers the wrong region (ADR-0061 §2).

/// Below the hybrid exchange: 107 KiB deep in the dev profile.
const EXCHANGE_WIPE_BYTES: usize = 128 * 1024;
/// Below the exchange hash: 19 KiB deep in the dev profile.
const HASH_WIPE_BYTES: usize = 32 * 1024;
/// Below each key derivation: 19 KiB deep in the dev profile.
const DERIVE_WIPE_BYTES: usize = 32 * 1024;

/// Outcome of the server side of the hybrid exchange.
pub struct HybridOutcome {
    /// `CT_PQ ‖ S_CL` — sent back in `SSH_MSG_KEX_HYBRID_REPLY`.
    pub server_reply: Vec<u8>,
    /// `K = SHA-256(K_PQ ‖ K_CL)` — RFC 10042 §2.5 encodes the combined
    /// secret as a **fixed-length byte string**, not an mpint
    /// (the encoding ADR-0019 mandates an explicit test for).
    ///
    /// Boxed, so that moving the outcome copies a pointer, not `K`
    /// (ADR-0075 §1).
    pub shared_secret: Box<Zeroizing<[u8; 32]>>,
}

impl std::fmt::Debug for HybridOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never expose secrets through Debug (threat model §4.3).
        f.debug_struct("HybridOutcome").finish_non_exhaustive()
    }
}

/// Runs the server side of `mlkem768x25519-sha256` over the client's
/// `C_INIT` bytes.
///
/// Both hybrid halves are validated and **failure of either half
/// aborts** (ADR-0021; threat model §5.2.1): the ML-KEM key is
/// validated per FIPS 203 §7.2 during decoding (ADR-0019), and a
/// low-order X25519 point — a non-contributory exchange — is
/// rejected rather than silently producing a known shared secret.
///
/// # Errors
///
/// [`KexError::Rejected`] with `SSH_DISCONNECT_KEY_EXCHANGE_FAILED`
/// on wrong length, an invalid ML-KEM key, a non-contributory X25519
/// exchange, or OS randomness failure.
pub fn hybrid_exchange(client_init: &[u8]) -> Result<HybridOutcome, KexError> {
    hybrid_exchange_with(client_init, getrandom::fill)
}

/// [`hybrid_exchange`] drawing its randomness from `fill`: the
/// encapsulation seed `m` first, then the X25519 secret. Only the
/// known-answer tests pass anything but `getrandom::fill`.
///
/// It is the exchange's one body, so the wipe below it runs on every
/// path (ADR-0075 §2).
fn hybrid_exchange_with(
    client_init: &[u8],
    fill: impl FnMut(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<HybridOutcome, KexError> {
    let outcome = exchange_unwiped(client_init, fill);
    zeroize::zeroize_stack::<EXCHANGE_WIPE_BYTES>();
    outcome
}

/// [`hybrid_exchange_with`] without the stack wipe.
#[inline(never)]
fn exchange_unwiped(
    client_init: &[u8],
    mut fill: impl FnMut(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<HybridOutcome, KexError> {
    if client_init.len() != CLIENT_INIT_LEN {
        return Err(KexError::Rejected(Rejection::kex_failed(
            "bad-hybrid-init-length",
        )));
    }
    let (ek_bytes, client_x25519) = client_init.split_at(MLKEM_EK_LEN);

    // PQ half — FIPS 203 §7.2 input validation happens inside
    // EncapsulationKey::new (ADR-0019's mandated check).
    let ek_array = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(ek_bytes)
        .map_err(|_| KexError::Rejected(Rejection::kex_failed("bad-hybrid-init-length")))?;
    let ek = EncapsulationKey::<MlKem768>::new(&ek_array)
        .map_err(|_| KexError::Rejected(Rejection::kex_failed("invalid-mlkem-key")))?;
    let mut m = B32::default();
    fill(m.as_mut_slice()).map_err(|_| KexError::Rejected(Rejection::kex_failed("rng-failure")))?;
    let (ct, mut k_pq) = ek.encapsulate_deterministic(&m);
    // `m` regenerates K_PQ given the public EK; erase it once consumed
    // (threat model §4.3).
    m.as_mut_slice().zeroize();

    // K = SHA-256(K_PQ ‖ K_CL): raw byte-array concatenation — K_CL is
    // NOT an mpint here (the OpenSSH big-endian bug class ADR-0019
    // cites). K_PQ is folded in and erased *before* the classical half
    // so its error paths never leave the PQ secret live; ml-kem 0.3's
    // `SharedKey` is a plain array with no zeroize-on-drop of its own.
    let mut hasher = Sha256::new();
    hasher.update(k_pq.as_slice());
    k_pq.as_mut_slice().zeroize();

    // Classical half.
    let client_pk: [u8; 32] = client_x25519
        .try_into()
        .map_err(|_| KexError::Rejected(Rejection::kex_failed("bad-hybrid-init-length")))?;
    let mut secret_bytes = Zeroizing::new([0u8; 32]);
    fill(secret_bytes.as_mut())
        .map_err(|_| KexError::Rejected(Rejection::kex_failed("rng-failure")))?;
    let server_secret = X25519Secret::from(*secret_bytes);
    let server_public = X25519Public::from(&server_secret);
    let k_cl = server_secret.diffie_hellman(&X25519Public::from(client_pk));
    if !k_cl.was_contributory() {
        return Err(KexError::Rejected(Rejection::kex_failed(
            "invalid-x25519-key",
        )));
    }

    hasher.update(k_cl.as_bytes());
    let shared_secret = Box::new(Zeroizing::new(hasher.finalize().into()));

    let mut server_reply = Vec::with_capacity(SERVER_REPLY_LEN);
    server_reply.extend_from_slice(ct.as_slice());
    server_reply.extend_from_slice(server_public.as_bytes());

    Ok(HybridOutcome {
        server_reply,
        shared_secret,
    })
}

/// Inputs to the exchange hash `H` (RFC 10042 §2.5,
/// following the RFC 4253 §8 pattern with `K` as a string).
pub struct ExchangeHashInputs<'a> {
    /// Client identification line, without CRLF.
    pub client_id: &'a [u8],
    /// Server identification line, without CRLF.
    pub server_id: &'a [u8],
    /// Client's full KEXINIT payload (`I_C`).
    pub client_kexinit: &'a [u8],
    /// Server's full KEXINIT payload (`I_S`).
    pub server_kexinit: &'a [u8],
    /// Server host key blob (`K_S`).
    pub host_key_blob: &'a [u8],
    /// Client's `C_INIT`.
    pub client_init: &'a [u8],
    /// Server's `S_REPLY` data.
    pub server_reply: &'a [u8],
    /// The combined shared secret `K`.
    pub shared_secret: &'a [u8; 32],
}

impl std::fmt::Debug for ExchangeHashInputs<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never expose `K` through Debug (threat model §4.3).
        f.debug_struct("ExchangeHashInputs").finish_non_exhaustive()
    }
}

/// Computes the exchange hash `H`.
///
/// The full `I_C`/`I_S` KEXINIT payloads are bound into the hash —
/// the anti-downgrade binding the threat model §5.2.2 mandates a
/// mutation test for. `K` enters as a **string**, per RFC 10042 §2.5
/// (unlike classical DH's mpint).
#[must_use]
pub fn exchange_hash(inputs: &ExchangeHashInputs<'_>) -> [u8; 32] {
    let h = exchange_hash_unwiped(inputs);
    zeroize::zeroize_stack::<HASH_WIPE_BYTES>();
    h
}

/// [`exchange_hash`] without the stack wipe.
#[inline(never)]
fn exchange_hash_unwiped(inputs: &ExchangeHashInputs<'_>) -> [u8; 32] {
    let mut w = Writer::new();
    w.put_string(inputs.client_id);
    w.put_string(inputs.server_id);
    w.put_string(inputs.client_kexinit);
    w.put_string(inputs.server_kexinit);
    w.put_string(inputs.host_key_blob);
    w.put_string(inputs.client_init);
    w.put_string(inputs.server_reply);
    w.put_string(inputs.shared_secret);
    // The serialized buffer embeds `K`; erase it on drop (threat
    // model §4.3).
    let buf = Zeroizing::new(w.into_bytes());
    Sha256::digest(buf.as_slice()).into()
}

/// Derives key material per RFC 4253 §7.2 with `HASH = SHA-256` and
/// `K` encoded as a string (RFC 10042 §2.5).
///
/// `letter` selects the key class (`b'A'`–`b'F'`); output is extended
/// (`K2 = HASH(K ‖ H ‖ K1)`, …) until `needed` bytes are available.
#[must_use]
pub fn derive_key(
    shared_secret: &[u8; 32],
    exchange_hash: &[u8; 32],
    letter: u8,
    session_id: &[u8; 32],
    needed: usize,
) -> Zeroizing<Vec<u8>> {
    let out = derive_key_unwiped(shared_secret, exchange_hash, letter, session_id, needed);
    zeroize::zeroize_stack::<DERIVE_WIPE_BYTES>();
    out
}

/// [`derive_key`] without the stack wipe.
#[inline(never)]
fn derive_key_unwiped(
    shared_secret: &[u8; 32],
    exchange_hash: &[u8; 32],
    letter: u8,
    session_id: &[u8; 32],
    needed: usize,
) -> Zeroizing<Vec<u8>> {
    let mut k_string = Writer::new();
    k_string.put_string(shared_secret);
    // `string(K)` is as secret as `K` itself; erase it on drop (threat
    // model §4.3).
    let k_string = Zeroizing::new(k_string.into_bytes());

    let mut out = Zeroizing::new(Vec::with_capacity(needed + 32));
    let mut hasher = Sha256::new();
    hasher.update(k_string.as_slice());
    hasher.update(exchange_hash);
    hasher.update([letter]);
    hasher.update(session_id);
    out.extend_from_slice(&hasher.finalize());

    while out.len() < needed {
        let mut hasher = Sha256::new();
        hasher.update(k_string.as_slice());
        hasher.update(exchange_hash);
        hasher.update(&out[..]);
        let mut block: [u8; 32] = hasher.finalize().into();
        out.extend_from_slice(&block);
        block.zeroize();
    }
    out.truncate(needed);
    out
}

#[cfg(test)]
mod hybrid_tests {
    use super::*;
    use crate::cipher::PacketCipher;
    use crate::composite;
    use crate::transport::SSH_MSG_SERVICE_REQUEST;
    use ml_kem::kem::{Decapsulate as _, FromSeed as _, KeyExport as _};

    /// A deterministic test client: ML-KEM keypair from a fixed seed
    /// plus a fixed X25519 secret. Returns (`C_INIT`, decapsulation
    /// closure inputs).
    fn test_client() -> (
        Vec<u8>,
        ml_kem::kem::DecapsulationKey<MlKem768>,
        X25519Secret,
    ) {
        let seed = ml_kem::Seed::try_from(&[42u8; 64][..]).unwrap();
        let (dk, ek) = MlKem768::from_seed(&seed);
        let x_secret = X25519Secret::from([7u8; 32]);
        let x_public = X25519Public::from(&x_secret);

        let mut c_init = Vec::with_capacity(CLIENT_INIT_LEN);
        c_init.extend_from_slice(ek.to_bytes().as_slice());
        c_init.extend_from_slice(x_public.as_bytes());
        (c_init, dk, x_secret)
    }

    /// Known answers derived from NIST ACVP (ML-KEM-768) and RFC 7748
    /// §6.1 (X25519) by `scripts/derive-hybrid-kex-vectors.py` (#216).
    const VECTORS: &str = include_str!("../tests/vectors/mlkem768x25519-sha256.txt");

    /// The golden vector captured against an OpenSSH peer by
    /// `scripts/capture-openssh-kex-vector.sh` (#216).
    const CAPTURED: &str = include_str!("../tests/vectors/mlkem768x25519-sha256-openssh.txt");

    fn vector(name: &str) -> Vec<u8> {
        lookup(VECTORS, name)
    }

    fn captured(name: &str) -> Vec<u8> {
        lookup(CAPTURED, name)
    }

    fn lookup(vectors: &str, name: &str) -> Vec<u8> {
        let prefix = format!("{name} = ");
        let hex = vectors
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .unwrap_or_else(|| panic!("no {name} vector"));
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// The server half with `m` and then the X25519 secret as its only
    /// two draws.
    fn replay_hybrid(client_init: &[u8], m: &[u8], x25519_secret: &[u8]) -> HybridOutcome {
        let draws = [m, x25519_secret];
        let mut next = draws.iter();
        let outcome = hybrid_exchange_with(client_init, |buf: &mut [u8]| {
            buf.copy_from_slice(next.next().expect("two draws"));
            Ok(())
        })
        .unwrap();
        assert!(next.next().is_none(), "exactly two draws");
        outcome
    }

    /// With ACVP's `m` and RFC 7748's `b` as its randomness, the server
    /// half produces `S_REPLY` and `K = SHA-256(K_PQ ‖ K_CL)` byte for
    /// byte: the ML-KEM ciphertext, the X25519 public key and both
    /// shared secrets in RFC 10042 §2.1 and §2.4's order and encoding.
    #[test]
    fn hybrid_exchange_matches_the_derived_vectors() {
        let outcome = replay_hybrid(
            &vector("client_init"),
            &vector("m"),
            &vector("server_x25519_b"),
        );
        assert_eq!(outcome.server_reply, vector("server_reply"));
        assert_eq!(outcome.shared_secret.as_slice(), vector("k"));
    }

    /// `H` over the derived `C_INIT`, `S_REPLY` and `K`, framed as RFC
    /// 10042 §2.5 lists the fields.
    #[test]
    fn exchange_hash_matches_the_derived_vector() {
        let k: [u8; 32] = vector("k").try_into().unwrap();
        let h = exchange_hash(&ExchangeHashInputs {
            client_id: &vector("client_id"),
            server_id: &vector("server_id"),
            client_kexinit: &vector("client_kexinit"),
            server_kexinit: &vector("server_kexinit"),
            host_key_blob: &vector("host_key_blob"),
            client_init: &vector("client_init"),
            server_reply: &vector("server_reply"),
            shared_secret: &k,
        });
        assert_eq!(h.as_slice(), vector("h"));
    }

    /// The 64-byte letter-C key (RFC 4253 §7.2), so the extension step
    /// runs, with `K` as a string (RFC 10042 §2.5).
    #[test]
    fn derive_key_matches_the_derived_vector() {
        let k: [u8; 32] = vector("k").try_into().unwrap();
        let h: [u8; 32] = vector("h").try_into().unwrap();
        let key = derive_key(&k, &h, b'C', &h, 64);
        assert_eq!(key.as_slice(), vector("key_c"));
    }

    /// The server half replayed on the two draws of the captured
    /// session, and the `H` it yields over the captured transcript.
    fn captured_session() -> (HybridOutcome, [u8; 32]) {
        let outcome = replay_hybrid(
            &captured("client_init"),
            &captured("m"),
            &captured("server_x25519_b"),
        );
        let h = exchange_hash(&ExchangeHashInputs {
            client_id: &captured("client_id"),
            server_id: &captured("server_id"),
            client_kexinit: &captured("client_kexinit"),
            server_kexinit: &captured("server_kexinit"),
            host_key_blob: &captured("host_key_blob"),
            client_init: &captured("client_init"),
            server_reply: &captured("server_reply"),
            shared_secret: &outcome.shared_secret,
        });
        (outcome, h)
    }

    /// The body of a `string(ALGORITHM) ‖ string(body)` blob, the framing
    /// of the composite host key and of its signature.
    fn composite_body(blob: &[u8], bound: usize) -> &[u8] {
        let mut r = Reader::new(blob);
        assert_eq!(r.string(64).unwrap(), composite::ALGORITHM.as_bytes());
        let body = r.string(bound).unwrap();
        r.finish().unwrap();
        body
    }

    /// On the captured draws, the server half reproduces the `S_REPLY`
    /// the OpenSSH peer received, byte for byte.
    #[test]
    fn hybrid_exchange_reproduces_the_openssh_capture() {
        let (outcome, _) = captured_session();
        assert_eq!(outcome.server_reply, captured("server_reply"));
    }

    /// OpenSSH verified the host key's signature over its own `H` before
    /// it sent NEWKEYS. The signature verifying over the `H` computed here
    /// shows the two are the same `H`, and so the same `K`. A flipped bit
    /// must fail, or the check would prove nothing.
    #[test]
    fn exchange_hash_is_the_one_openssh_verified() {
        let (_, mut h) = captured_session();
        let host_key_blob = captured("host_key_blob");
        let signature_blob = captured("signature_blob");
        let host_key = composite::VerifyingKey::from_bytes(composite_body(
            &host_key_blob,
            composite::PUBLIC_LEN,
        ))
        .unwrap();
        let signature = composite_body(&signature_blob, composite::SIGNATURE_LEN);
        assert!(host_key.verify(&h, signature));
        h[0] ^= 1;
        assert!(!host_key.verify(&h, signature));
    }

    /// OpenSSH sealed its first packet after NEWKEYS, the
    /// `ssh-userauth` service request, with the keys it derived (RFC 4253
    /// §7.2, `K` as a string). The keys derived here open it.
    #[test]
    fn derived_keys_open_the_packet_openssh_sealed() {
        let (outcome, h) = captured_session();
        let client_kexinit = captured("client_kexinit");
        let negotiated = negotiate(&parse_kexinit(&client_kexinit).unwrap(), true).unwrap();
        let cipher = negotiated.cipher_c2s.as_str();
        let key = derive_key(
            &outcome.shared_secret,
            &h,
            b'C',
            &h,
            PacketCipher::key_len(cipher),
        );
        let iv = derive_key(
            &outcome.shared_secret,
            &h,
            b'A',
            &h,
            PacketCipher::iv_len(cipher),
        );
        let mut c2s = PacketCipher::new(cipher, &key, &iv).unwrap();

        let sealed = captured("client_sealed");
        let length: [u8; 4] = sealed[..4].try_into().unwrap();
        // strict-kex: the first packet after NEWKEYS is sequence number 0.
        let body_len = c2s.body_len(0, length).unwrap();
        let mut body = sealed[4..4 + body_len].to_vec();
        let mut service_request = Writer::new();
        service_request.put_byte(SSH_MSG_SERVICE_REQUEST);
        service_request.put_string(b"ssh-userauth");
        assert_eq!(
            c2s.open(0, length, &mut body).unwrap(),
            service_request.into_bytes()
        );
    }

    #[test]
    fn hybrid_exchange_agrees_with_the_client_side() {
        let (c_init, dk, x_secret) = test_client();
        let outcome = hybrid_exchange(&c_init).unwrap();
        assert_eq!(outcome.server_reply.len(), SERVER_REPLY_LEN);

        // Client side: decapsulate CT_PQ, DH against S_CL.
        let (ct_bytes, server_x) = outcome.server_reply.split_at(MLKEM_CT_LEN);
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct_bytes).unwrap();
        let k_pq = dk.decapsulate(&ct);
        let server_pk: [u8; 32] = server_x.try_into().unwrap();
        let k_cl = x_secret.diffie_hellman(&X25519Public::from(server_pk));

        // K = SHA-256(K_PQ ‖ K_CL) as RAW concatenation — the ADR-0019
        // encoding test: no mpint, no length prefixes.
        let mut h = Sha256::new();
        h.update(k_pq.as_slice());
        h.update(k_cl.as_bytes());
        let client_k: [u8; 32] = h.finalize().into();
        assert_eq!(**outcome.shared_secret, client_k);
    }

    #[test]
    fn corrupted_mlkem_key_is_rejected_by_fips_validation() {
        let (mut c_init, _, _) = test_client();
        // Saturate a coefficient region: fails the FIPS 203 §7.2
        // modulus check inside EncapsulationKey::new.
        for b in &mut c_init[..64] {
            *b = 0xFF;
        }
        let err = hybrid_exchange(&c_init).unwrap_err();
        assert!(
            matches!(
                &err,
                KexError::Rejected(r) if r.reason == "invalid-mlkem-key"
                    && r.disconnect_code == DISCONNECT_KEY_EXCHANGE_FAILED
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn low_order_x25519_point_aborts_the_exchange() {
        // All-zero public key: the canonical low-order point. The
        // classical half must abort, never fall back to the PQ half
        // alone (ADR-0021: failure of either half aborts).
        let (mut c_init, _, _) = test_client();
        for b in &mut c_init[MLKEM_EK_LEN..] {
            *b = 0;
        }
        let err = hybrid_exchange(&c_init).unwrap_err();
        assert!(
            matches!(
                &err,
                KexError::Rejected(r) if r.reason == "invalid-x25519-key"
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn wrong_length_client_init_is_rejected() {
        for len in [0, 1, CLIENT_INIT_LEN - 1, CLIENT_INIT_LEN + 1] {
            let err = hybrid_exchange(&vec![1u8; len]).unwrap_err();
            assert!(matches!(&err, KexError::Rejected(_)), "len {len}");
        }
    }

    #[test]
    fn x25519_matches_rfc_7748_section_6_1() {
        // RFC 7748 §6.1 test vectors: Alice/Bob key agreement.
        let alice_priv: [u8; 32] =
            hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob_pub: [u8; 32] =
            hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let expected_shared: [u8; 32] =
            hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        let alice = X25519Secret::from(alice_priv);
        let shared = alice.diffie_hellman(&X25519Public::from(bob_pub));
        assert_eq!(shared.as_bytes(), &expected_shared);

        // And Alice's derived public key matches the RFC.
        let alice_pub_expected: [u8; 32] =
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assert_eq!(X25519Public::from(&alice).as_bytes(), &alice_pub_expected);
    }

    #[test]
    fn exchange_hash_binds_every_input() {
        let base = ExchangeHashInputs {
            client_id: b"SSH-2.0-OpenSSH_10.0p1",
            server_id: b"SSH-2.0-quantumssh_0.0.1",
            client_kexinit: b"I_C payload",
            server_kexinit: b"I_S payload",
            host_key_blob: b"host key blob",
            client_init: b"c_init bytes",
            server_reply: b"s_reply bytes",
            shared_secret: &[9u8; 32],
        };
        let h0 = exchange_hash(&base);
        assert_eq!(h0, exchange_hash(&base), "deterministic");

        // Threat model §5.2.2: mutating either KEXINIT must change H —
        // the anti-downgrade binding.
        let mutated_client_init = ExchangeHashInputs {
            client_kexinit: b"I_C payloaD",
            ..base
        };
        assert_ne!(h0, exchange_hash(&mutated_client_init));
        let mutated_server_init = ExchangeHashInputs {
            server_kexinit: b"I_S payloaD",
            ..base
        };
        assert_ne!(h0, exchange_hash(&mutated_server_init));
        let mutated_k = ExchangeHashInputs {
            shared_secret: &[10u8; 32],
            ..base
        };
        assert_ne!(h0, exchange_hash(&mutated_k));
    }

    #[test]
    fn debug_never_leaks_the_shared_secret() {
        let inputs = ExchangeHashInputs {
            client_id: b"SSH-2.0-OpenSSH_10.0p1",
            server_id: b"SSH-2.0-quantumssh_0.0.1",
            client_kexinit: b"I_C payload",
            server_kexinit: b"I_S payload",
            host_key_blob: b"host key blob",
            client_init: b"c_init bytes",
            server_reply: b"s_reply bytes",
            shared_secret: &[3u8; 32],
        };
        let debug = format!("{inputs:?}");
        // The secret bytes must not appear (0x03 repeated).
        assert!(!debug.contains("3, 3, 3"));
    }

    #[test]
    fn key_derivation_extends_and_separates() {
        let k = [1u8; 32];
        let h = [2u8; 32];
        let sid = [3u8; 32];

        // chacha20-poly1305@openssh.com needs 64 bytes — two rounds.
        let key_c = derive_key(&k, &h, b'C', &sid, 64);
        assert_eq!(key_c.len(), 64);
        // Extension is deterministic and prefix-consistent.
        let key_c_short = derive_key(&k, &h, b'C', &sid, 32);
        assert_eq!(&key_c[..32], &key_c_short[..]);
        // Different letters diverge.
        let key_d = derive_key(&k, &h, b'D', &sid, 64);
        assert_ne!(&key_c[..], &key_d[..]);
        // RFC 4253 §7.2 first block, computed independently:
        // K1 = HASH(string K ‖ H ‖ letter ‖ session_id).
        let mut w = Writer::new();
        w.put_string(&k);
        let mut hasher = Sha256::new();
        hasher.update(w.into_bytes());
        hasher.update(h);
        hasher.update(*b"C");
        hasher.update(sid);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(&key_c[..32], &expected);
    }

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    /// ADR-0075 §5: the key exchange, the exchange hash and the key
    /// derivation leave no secret on the stack, and each wipe covers its
    /// operation.
    ///
    /// Linux only: the probe, `crate::stack_probe`, reads this thread's
    /// stack through `/proc`.
    #[cfg(target_os = "linux")]
    mod stack_residue {
        use std::hint::black_box;

        use super::*;
        use crate::stack_probe::{
            assert_none_left, deep, depth_of, heap_bytes, on_a_deep_stack, scrub,
        };

        /// The secrets of one exchange, computed on another thread so
        /// that none of them is on this thread's stack.
        struct Secrets {
            client_init: Vec<u8>,
            /// The encapsulation seed: the exchange's first draw.
            m: Vec<u8>,
            /// The X25519 secret: the second draw.
            x: Vec<u8>,
            x_clamped: Vec<u8>,
            k_pq: Vec<u8>,
            k_cl: Vec<u8>,
            k: Vec<u8>,
        }

        impl Secrets {
            fn of_the_exchange(&self) -> [(&str, &[u8]); 6] {
                [
                    ("K", &self.k),
                    ("K_PQ", &self.k_pq),
                    ("K_CL", &self.k_cl),
                    ("the X25519 secret", &self.x),
                    ("the clamped X25519 secret", &self.x_clamped),
                    ("m", &self.m),
                ]
            }

            fn k(&self) -> [u8; 32] {
                self.k.as_slice().try_into().expect("32 bytes")
            }

            /// The exchange's randomness: `m`, then the X25519 secret.
            fn draws(&self) -> impl FnMut(&mut [u8]) -> Result<(), getrandom::Error> + use<> {
                let mut draws = [self.m.clone(), self.x.clone()].into_iter();
                move |dest| {
                    dest.copy_from_slice(&draws.next().expect("two draws"));
                    Ok(())
                }
            }
        }

        fn secrets() -> Secrets {
            std::thread::spawn(|| {
                let seed = ml_kem::Seed::try_from(&heap_bytes(64, 17)[..]).expect("64 bytes");
                let (_dk, ek) = MlKem768::from_seed(&seed);
                let client = X25519Secret::from(
                    <[u8; 32]>::try_from(&heap_bytes(32, 29)[..]).expect("32 bytes"),
                );
                let mut client_init = ek.to_bytes().to_vec();
                client_init.extend_from_slice(X25519Public::from(&client).as_bytes());
                let m = heap_bytes(32, 53);
                let x = heap_bytes(32, 97);
                let mut x_clamped = x.clone();
                x_clamped[0] &= 0b1111_1000;
                x_clamped[31] &= 0b0111_1111;
                x_clamped[31] |= 0b0100_0000;
                let (_ct, k_pq) =
                    ek.encapsulate_deterministic(&B32::try_from(&m[..]).expect("32 bytes"));
                let server = X25519Secret::from(<[u8; 32]>::try_from(&x[..]).expect("32 bytes"));
                let k_cl = server.diffie_hellman(&X25519Public::from(&client));
                let mut h = Sha256::new();
                h.update(k_pq.as_slice());
                h.update(k_cl.as_bytes());
                Secrets {
                    client_init,
                    m,
                    x,
                    x_clamped,
                    k_pq: k_pq.to_vec(),
                    k_cl: k_cl.as_bytes().to_vec(),
                    k: h.finalize().to_vec(),
                }
            })
            .join()
            .expect("the thread that computes the secrets")
        }

        fn hash_inputs<'a>(
            s: &'a Secrets,
            blob: &'a [u8],
            k: &'a [u8; 32],
        ) -> ExchangeHashInputs<'a> {
            ExchangeHashInputs {
                client_id: b"SSH-2.0-OpenSSH_10.6",
                server_id: b"SSH-2.0-quantumssh",
                client_kexinit: blob,
                server_kexinit: blob,
                host_key_blob: blob,
                client_init: &s.client_init,
                server_reply: blob,
                shared_secret: k,
            }
        }

        #[test]
        fn the_exchange_leaves_no_secret_on_the_stack() {
            let s = secrets();
            let draws = s.draws();
            scrub();
            assert_none_left("computing the secrets", &s.of_the_exchange());
            let outcome =
                deep(|| hybrid_exchange_with(&s.client_init, draws).expect("the exchange"));
            assert_none_left("hybrid_exchange_with", &s.of_the_exchange());
            assert_eq!(
                outcome.shared_secret.as_slice(),
                s.k.as_slice(),
                "the exchange did not use the test's draws"
            );
        }

        #[test]
        fn the_exchange_hash_leaves_no_secret_on_the_stack() {
            let s = secrets();
            let blob = heap_bytes(80, 5);
            let k = s.k();
            scrub();
            assert_none_left("computing the secrets", &[("K", &s.k)]);
            let h = deep(|| exchange_hash(&hash_inputs(&s, &blob, &k)));
            assert_none_left("exchange_hash", &[("K", &s.k)]);
            black_box(h);
        }

        #[test]
        fn the_derivation_leaves_no_secret_on_the_stack() {
            let s = secrets();
            let k = s.k();
            let h: [u8; 32] = heap_bytes(32, 7).try_into().expect("32 bytes");
            let session_id: [u8; 32] = heap_bytes(32, 13).try_into().expect("32 bytes");
            scrub();
            assert_none_left("computing the secrets", &[("K", &s.k)]);
            let key = deep(|| derive_key(&k, &h, b'C', &session_id, 64));
            assert_none_left("derive_key", &[("K", &s.k), ("the derived key", &key)]);
        }

        #[test]
        fn each_wipe_covers_its_operation() {
            on_a_deep_stack(|| {
                let s = secrets();
                let blob = heap_bytes(80, 5);
                let k = s.k();
                let id: [u8; 32] = heap_bytes(32, 7).try_into().expect("32 bytes");
                for (name, depth, wipe) in [
                    (
                        "the exchange",
                        depth_of(|| {
                            exchange_unwiped(&s.client_init, s.draws()).expect("the exchange")
                        }),
                        EXCHANGE_WIPE_BYTES,
                    ),
                    (
                        "the exchange hash",
                        depth_of(|| exchange_hash_unwiped(&hash_inputs(&s, &blob, &k))),
                        HASH_WIPE_BYTES,
                    ),
                    (
                        "a derivation",
                        depth_of(|| derive_key_unwiped(&k, &id, b'C', &id, 64)),
                        DERIVE_WIPE_BYTES,
                    ),
                ] {
                    assert!(
                        depth <= wipe,
                        "{name} reaches {depth} bytes deep, past its {wipe}-byte wipe"
                    );
                }
            });
        }
    }
}
