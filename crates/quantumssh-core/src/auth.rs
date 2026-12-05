//! Public-key authentication (RFC 4252 §7): the `ssh-userauth` service
//! implemented with exactly the `publickey` method and exactly Ed25519
//! keys (ADR-0021, ADR-0024).
//!
//! The authentication loop is driven by the transport type-state machine
//! ([`crate::transport::Expect<UserAuth>`]). This module supplies the
//! parsing, verification, and `authorized_keys` loading.
//!
//! - **One method**: `publickey` (ADR-0021). Every other method is
//!   refused with `SSH_MSG_USERAUTH_FAILURE` naming only `publickey`.
//! - **One key type**: `ssh-ed25519`, bare or certified by a trusted CA
//!   (`ssh-ed25519-cert-v01@openssh.com`, ADR-0050, [`crate::cert`]). A
//!   different key algorithm is refused with `SSH_MSG_USERAUTH_FAILURE`.
//! - **`authorized_keys`** is read once at startup (`std::fs`, per
//!   ADR-0022). A line carrying an options field is refused (ADR-0040):
//!   no option is enforced, so loading it would drop the restriction.
//!   `trusted_user_ca_keys` is read under the same rules (ADR-0050 §3).

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use crate::account::{AccountRecord, ResolveError};
use crate::cert::{self, CertIdentity, TrustedUserCaKeys};
use crate::host_key;
use crate::wire::{Reader, Writer};
use ed25519_dalek::{Signature, VerifyingKey};
use tracing::info;

/// `SSH_MSG_USERAUTH_REQUEST` (RFC 4252 §8).
pub const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
/// `SSH_MSG_USERAUTH_FAILURE` (RFC 4252 §8).
pub const SSH_MSG_USERAUTH_FAILURE: u8 = 51;
/// `SSH_MSG_USERAUTH_SUCCESS` (RFC 4252 §8).
pub const SSH_MSG_USERAUTH_SUCCESS: u8 = 52;
/// `SSH_MSG_USERAUTH_PK_OK` (RFC 4252 §7, "publickey" method).
pub const SSH_MSG_USERAUTH_PK_OK: u8 = 60;

/// The only auth method Phase 1 offers.
pub const AUTH_METHOD: &str = "publickey";
/// The only key algorithm accepted.
pub const KEY_ALGORITHM: &str = "ssh-ed25519";

/// Maximum authentication attempts per connection (per-source counter,
/// not per-user — ADR-0024 records the per-source semantics).
///
/// Chosen above OpenSSH's default of 6 to accommodate `PK_OK` probes followed
/// by signature retries without prematurely disconnecting legitimate clients.
pub const MAX_AUTH_ATTEMPTS: u32 = 12;

// Bounds for auth-request fields (wire::Reader requires explicit bounds).
pub(crate) const USER_NAME_BOUND: usize = 256;
pub(crate) const SERVICE_NAME_BOUND: usize = 64;
pub(crate) const METHOD_NAME_BOUND: usize = 32;
pub(crate) const KEY_ALGO_BOUND: usize = 64;
/// Ed25519 blob: 4(len) + 11(algo) + 4(len) + 32(key). Headroom.
pub(crate) const KEY_BLOB_BOUND: usize = 1024;
pub(crate) const SIGNATURE_BOUND: usize = 256;

/// Errors loading or parsing a key file in the `authorized_keys` format:
/// `authorized_keys` itself, or `trusted_user_ca_keys` (ADR-0050 §3).
/// The caller names the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// File cannot be read or is completely invalid.
    Io(String),
    /// A line does not contain a parsable `ssh-ed25519` key, or the key
    /// is small-order (weak) and would accept forged signatures.
    MalformedLine {
        /// 1-indexed line number.
        line: usize,
        /// What went wrong.
        reason: String,
    },
    /// The key type on the line is not the one the file holds:
    /// `ssh-ed25519` in `authorized_keys`, `ssh-mldsa44-ed25519` in
    /// `trusted_user_ca_keys` (ADR-0050 §4).
    UnsupportedKeyType {
        /// 1-indexed line number.
        line: usize,
        /// The algorithm name found.
        found: String,
        /// The algorithm the file requires.
        expected: &'static str,
    },
    /// The line carries an options field, which is not enforced (ADR-0040).
    KeyOptions {
        /// 1-indexed line number.
        line: usize,
    },
    /// No valid key entries were found.
    Empty,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot read the file: {e}"),
            Self::MalformedLine { line, reason } => write!(f, "line {line}: {reason}"),
            Self::UnsupportedKeyType {
                line,
                found,
                expected,
            } => {
                write!(
                    f,
                    "line {line}: unsupported key type '{found}' (need {expected})"
                )
            }
            Self::KeyOptions { line } => write!(
                f,
                "line {line}: key options are not enforced, so the line is refused (ADR-0040)"
            ),
            Self::Empty => write!(f, "the file contains no keys"),
        }
    }
}

impl std::error::Error for AuthError {}

/// A single parsed entry from an `authorized_keys`-format file.
pub struct AuthorizedKey {
    /// Raw wire-format key blob (string algorithm + string key).
    pub blob: Vec<u8>,
    /// `SHA256:` + base64(SHA-256(blob)) — the `authenticated_identity`
    /// field in audit events (ADR-0024).
    pub fingerprint: String,
    /// The verified public key, ready to check signatures.
    pub verifying_key: VerifyingKey,
}

impl fmt::Debug for AuthorizedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedKey")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// The parsed `authorized_keys` file, ready for lockup.
///
/// `Debug` never exposes key material (threat model §4.3).
pub struct AuthorizedKeys {
    keys: Vec<AuthorizedKey>,
}

impl fmt::Debug for AuthorizedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedKeys")
            .field("count", &self.keys.len())
            .finish_non_exhaustive()
    }
}

/// True when a field is shaped like an SSH public-key type rather than
/// an options field (the same families sshd(8) recognises).
fn looks_like_key_type(field: &str) -> bool {
    field.starts_with("ssh-") || field.starts_with("ecdsa-") || field.starts_with("sk-")
}

impl AuthorizedKeys {
    /// Loads and parses the `authorized_keys` file at `path`.
    ///
    /// Only `ssh-ed25519` keys are accepted. Lines starting with `#`
    /// and empty lines are ignored. A line with an options field before
    /// the key type fails the whole load (ADR-0040).
    ///
    /// # Errors
    ///
    /// [`AuthError::Io`] when the file cannot be read;
    /// [`AuthError::MalformedLine`] when a line's base64 blob cannot be
    /// decoded, its wire format is invalid, or its key is small-order
    /// (weak);
    /// [`AuthError::UnsupportedKeyType`] when a non-Ed25519 key is
    /// encountered;
    /// [`AuthError::KeyOptions`] when a line carries an options field;
    /// [`AuthError::Empty`] when the file contains zero valid keys.
    #[must_use]
    #[allow(clippy::double_must_use)]
    pub fn load(path: &Path) -> Result<Self, AuthError> {
        Self::parse(&read_key_file(path)?)
    }

    /// Parses `authorized_keys` content under the rules of
    /// [`Self::load`], without reading a file.
    pub(crate) fn parse(content: &str) -> Result<Self, AuthError> {
        parse_key_file(content).map(|keys| Self { keys })
    }

    /// Looks up a key blob (the exact wire-format blob the client sends
    /// in `SSH_MSG_USERAUTH_REQUEST`). Returns the matching key with
    /// its fingerprint and verifying key.
    #[must_use]
    pub fn lookup(&self, key_blob: &[u8]) -> Option<&AuthorizedKey> {
        lookup(&self.keys, key_blob)
    }

    /// An account's key file (RFC-0019 §5): the rules of [`Self::load`],
    /// except that a file with no key is allowed. The account then has no
    /// bare key, and only a certificate reaches it.
    ///
    /// # Errors
    ///
    /// Those of [`Self::load`], [`AuthError::Empty`] excepted.
    pub fn load_account(path: &Path) -> Result<Self, AuthError> {
        Self::parse_account(&read_key_file(path)?)
    }

    /// [`Self::load_account`] without reading a file.
    pub(crate) fn parse_account(content: &str) -> Result<Self, AuthError> {
        match Self::parse(content) {
            Err(AuthError::Empty) => Ok(Self { keys: Vec::new() }),
            other => other,
        }
    }

    /// An account with no key file: only a certificate reaches it
    /// (RFC-0019 §5).
    #[must_use]
    pub const fn none() -> Self {
        Self { keys: Vec::new() }
    }

    /// Whether the file holds no key.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Account mode's key files (RFC-0019 §5): one per listed account, by
/// name, and every bare key they hold, by blob, with the accounts that
/// list it.
#[derive(Default)]
pub struct AccountKeys {
    by_name: HashMap<String, AuthorizedKeys>,
    owners: HashMap<Vec<u8>, Vec<String>>,
}

impl fmt::Debug for AccountKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountKeys")
            .field("accounts", &self.by_name.len())
            .field("distinct_keys", &self.owners.len())
            .finish_non_exhaustive()
    }
}

impl AccountKeys {
    /// Lists `name` with its key file, which may hold no key. Listing a
    /// name again replaces its file.
    pub fn insert(&mut self, name: String, keys: AuthorizedKeys) {
        if let Some(old) = self.by_name.remove(&name) {
            for key in &old.keys {
                if let Some(names) = self.owners.get_mut(&key.blob) {
                    names.retain(|n| *n != name);
                    if names.is_empty() {
                        self.owners.remove(&key.blob);
                    }
                }
            }
        }
        // The name's old entries are gone, so it can already be among a
        // key's owners only from an earlier line of this file, pushed last.
        for key in &keys.keys {
            let names = self.owners.entry(key.blob.clone()).or_default();
            if names.last() != Some(&name) {
                names.push(name.clone());
            }
        }
        self.by_name.insert(name, keys);
    }

    /// Whether `name` is listed.
    #[must_use]
    pub fn is_listed(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }
}

/// Resolves a `publickey` request in account mode (RFC-0019 §3, §5): the
/// user name selects the listed account, a bare key must be in that
/// account's file, and a certificate must name the account among its
/// principals.
///
/// An unlisted name does the same work as a listed name that does not
/// list the key, or whose certificate fails, so its reply and its timing
/// do not tell the two apart (RFC-0019 §3). A key the name does list is
/// answered differently, as in every SSH server: RFC-0019's Drawbacks
/// covers that case.
/// - a bare key is looked up by its blob among every listed account's
///   keys, and the name only among the accounts that list that key. The
///   refusal of a key the name does not list reads no account's file, so
///   it depends neither on whether the name is listed nor on how many
///   keys its file holds. Only a key the name lists goes on to that
///   file. A key that another account lists is refused about 3 ns later
///   than one in no file (measured in process, in release), as the index
///   finds it and compares the names that list it with the name. Each
///   comparison checks the lengths and then the bytes, so it can also
///   vary by a few cycles with those names' lengths. That can tell
///   whether some account lists the key, and in principle the lengths of
///   the names that list it, but not whether the name is listed;
/// - a certificate is verified all the same, and then fails as a wrong
///   key does.
pub(crate) fn resolve_account(
    key_algorithm: &str,
    key_blob: &[u8],
    user: &str,
    accounts: &AccountKeys,
    trusted_cas: Option<&TrustedUserCaKeys>,
) -> Option<Candidate> {
    static NO_KEYS: AuthorizedKeys = AuthorizedKeys { keys: Vec::new() };
    if key_algorithm == KEY_ALGORITHM
        && !accounts
            .owners
            .get(key_blob)
            .is_some_and(|names| names.iter().any(|n| n == user))
    {
        return None;
    }
    let listed = accounts.by_name.get(user);
    let candidate = resolve(
        key_algorithm,
        key_blob,
        user,
        listed.unwrap_or(&NO_KEYS),
        trusted_cas,
    )?;
    listed.is_some().then_some(candidate)
}

/// The read of an account's record at authentication (RFC-0019 §4):
/// [`crate::account::resolve`] in the binary, a fixture in tests.
pub type AccountResolver = Arc<dyn Fn(&str) -> Result<AccountRecord, ResolveError> + Send + Sync>;

/// Account mode's authentication inputs (RFC-0019 §1): the key files, the
/// record read, and the UID that read refuses besides 0.
pub struct AccountMode {
    /// One key file per listed account.
    pub keys: AccountKeys,
    /// Reads the account's record once a credential has verified.
    pub resolve: AccountResolver,
    /// The service account's UID, which the network server runs as
    /// (ADR-0066 §1). The launcher refuses every session with it
    /// (ADR-0064 §2).
    pub service_uid: u32,
}

impl fmt::Debug for AccountMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountMode")
            .field("keys", &self.keys)
            .field("service_uid", &self.service_uid)
            .finish_non_exhaustive()
    }
}

/// Who may authenticate, by mode (RFC-0019 §1).
#[derive(Debug, Clone)]
pub enum Credentials {
    /// Service-account mode: one `authorized_keys` file.
    Service(Arc<AuthorizedKeys>),
    /// Account mode.
    Accounts(Arc<AccountMode>),
}

/// Resolves a `publickey` request under the mode's credentials: one
/// `authorized_keys` file, or the listed accounts (RFC-0019 §3, §5).
pub(crate) fn resolve_for(
    credentials: &Credentials,
    key_algorithm: &str,
    key_blob: &[u8],
    user: &str,
    trusted_cas: Option<&TrustedUserCaKeys>,
) -> Option<Candidate> {
    match credentials {
        Credentials::Service(keys) => resolve(key_algorithm, key_blob, user, keys, trusted_cas),
        Credentials::Accounts(mode) => {
            resolve_account(key_algorithm, key_blob, user, &mode.keys, trusted_cas)
        }
    }
}

/// RFC-0019 §4's read of the account's record, once a credential for it
/// has verified and before `SSH_MSG_USERAUTH_SUCCESS`. It runs on the
/// blocking pool, since it reads two files. A record with UID 0 or the
/// service account's UID is refused, as the launcher would refuse its
/// sessions (ADR-0064 §2). The error is the fixed reason of the
/// diagnostic record that a refusal leaves.
pub(crate) async fn read_account(
    mode: &AccountMode,
    user: &str,
) -> Result<AccountRecord, &'static str> {
    let resolve = Arc::clone(&mode.resolve);
    let user = user.to_owned();
    match tokio::task::spawn_blocking(move || resolve(&user)).await {
        Ok(Ok(record)) if record.uid == 0 => Err("uid_0"),
        Ok(Ok(record)) if record.uid == mode.service_uid => Err("service_uid"),
        Ok(Ok(record)) => Ok(record),
        Ok(Err(ResolveError::Unresolved(reason))) => Err(reason.as_str()),
        Ok(Err(ResolveError::File(_))) => Err("file_check_failed"),
        Err(_) => Err("lookup_failed"),
    }
}

/// The entry whose blob equals `key_blob`, byte for byte.
pub(crate) fn lookup<'k>(keys: &'k [AuthorizedKey], key_blob: &[u8]) -> Option<&'k AuthorizedKey> {
    keys.iter().find(|k| k.blob == key_blob)
}

/// One key line of an `authorized_keys`-format file: the wire blob, its
/// `SHA256:` fingerprint, and the key `parse` built from its bytes.
pub(crate) struct KeyLine<K> {
    pub(crate) blob: Vec<u8>,
    pub(crate) fingerprint: String,
    pub(crate) key: K,
}

/// Parses `authorized_keys` content of `ssh-ed25519` keys: the rules and
/// errors of [`AuthorizedKeys::load`].
fn parse_key_file(content: &str) -> Result<Vec<AuthorizedKey>, AuthError> {
    let lines = parse_key_lines(content, KEY_ALGORITHM, 64, |line_no, key_bytes| {
        let arr: [u8; 32] = key_bytes.try_into().map_err(|_| AuthError::MalformedLine {
            line: line_no,
            reason: format!(
                "expected 32-byte Ed25519 key, got {} bytes",
                key_bytes.len()
            ),
        })?;
        let verifying_key =
            VerifyingKey::from_bytes(&arr).map_err(|_| AuthError::MalformedLine {
                line: line_no,
                reason: "invalid Ed25519 key bytes".into(),
            })?;
        // A small-order key accepts forged signatures under the
        // non-strict check; `verify_auth_signature` already uses
        // `verify_strict`, and refusing the key here as well fails a
        // bad `authorized_keys` loudly instead of keeping it loaded.
        if verifying_key.is_weak() {
            return Err(AuthError::MalformedLine {
                line: line_no,
                reason: "small-order (weak) Ed25519 key".into(),
            });
        }
        Ok(verifying_key)
    })?;
    Ok(lines
        .into_iter()
        .map(|l| AuthorizedKey {
            blob: l.blob,
            fingerprint: l.fingerprint,
            verifying_key: l.key,
        })
        .collect())
}

/// Reads an `authorized_keys`-format file whole; a read failure is
/// [`AuthError::Io`].
pub(crate) fn read_key_file(path: &Path) -> Result<String, AuthError> {
    std::fs::read_to_string(path).map_err(|e| AuthError::Io(e.to_string()))
}

/// Parses `authorized_keys`-format content whose every key is of type
/// `algorithm`, at most `key_bound` bytes, and accepted by `parse`. The
/// line rules are shared by `authorized_keys` and `trusted_user_ca_keys`
/// (ADR-0050 §3): `#` comments and empty lines are skipped, an options
/// field fails the load (ADR-0040), and the file must hold a key.
pub(crate) fn parse_key_lines<K>(
    content: &str,
    algorithm: &'static str,
    key_bound: usize,
    parse: impl Fn(usize, &[u8]) -> Result<K, AuthError>,
) -> Result<Vec<KeyLine<K>>, AuthError> {
    let mut keys = Vec::new();
    for (line_no, raw_line) in content.lines().enumerate() {
        let line_no = line_no + 1; // 1-indexed for diagnostics
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // sshd(8) line format: `[options] keytype base64 [comment]`.
        // A first field not shaped like a key type is an options
        // field. No option is enforced, so the line is refused
        // rather than loaded without its restriction (ADR-0040).
        let first = trimmed.split_whitespace().next().unwrap_or("");
        if !looks_like_key_type(first) {
            return Err(AuthError::KeyOptions { line: line_no });
        }
        let mut tokens = trimmed.split_whitespace();
        let algo = tokens.next().ok_or_else(|| AuthError::MalformedLine {
            line: line_no,
            reason: "no key type found".into(),
        })?;
        if algo != algorithm {
            return Err(AuthError::UnsupportedKeyType {
                line: line_no,
                found: algo.into(),
                expected: algorithm,
            });
        }

        let b64 = tokens.next().ok_or_else(|| AuthError::MalformedLine {
            line: line_no,
            reason: "missing base64 key".into(),
        })?;

        // A public key: it moves out of the decoder's erasing buffer
        // without a copy.
        let blob = host_key::base64_decode(b64.as_bytes())
            .map(|mut b| std::mem::take(&mut *b))
            .ok_or_else(|| AuthError::MalformedLine {
                line: line_no,
                reason: "invalid base64".into(),
            })?;

        // Parse the wire-format blob: string(algorithm) + string(key).
        let mut r = Reader::new(&blob);
        let parsed_algo = r
            .string(KEY_ALGO_BOUND)
            .map_err(|_| AuthError::MalformedLine {
                line: line_no,
                reason: "blob truncated or oversized".into(),
            })?;
        if parsed_algo != algorithm.as_bytes() {
            return Err(AuthError::MalformedLine {
                line: line_no,
                reason: format!(
                    "blob algorithm is '{}', expected '{algorithm}'",
                    String::from_utf8_lossy(parsed_algo)
                ),
            });
        }
        let key_bytes = r.string(key_bound).map_err(|_| AuthError::MalformedLine {
            line: line_no,
            reason: "missing key bytes in blob".into(),
        })?;
        r.finish().map_err(|e| AuthError::MalformedLine {
            line: line_no,
            reason: format!("trailing data in blob: {e}"),
        })?;

        let key = parse(line_no, key_bytes)?;
        let fingerprint = host_key::fingerprint_sha256(&blob);

        keys.push(KeyLine {
            blob,
            fingerprint,
            key,
        });
    }

    if keys.is_empty() {
        return Err(AuthError::Empty);
    }

    Ok(keys)
}

/// What a successful `publickey` authentication hands the session: the
/// audit identity (RFC-0014 §6, ADR-0051) and the PTY permission
/// (ADR-0038 §3, ADR-0050 §6).
#[derive(Debug, Clone)]
pub(crate) struct Authenticated {
    /// `authenticated_identity`: the fingerprint of the key whose
    /// possession was proven, the certified key for a certificate.
    pub(crate) fingerprint: String,
    /// The ADR-0051 fields, on a certificate authentication only.
    pub(crate) certificate: Option<CertIdentity>,
    /// A bare key may allocate a PTY; a certificate only with
    /// `permit-pty`.
    pub(crate) pty_permitted: bool,
    /// Account mode: the record read once the credential verified
    /// (RFC-0019 §4). `None` in service-account mode.
    pub(crate) account: Option<AccountRecord>,
}

/// A key a `publickey` request may authenticate with, once its
/// signature verifies.
pub(crate) struct Candidate {
    pub(crate) verifying_key: VerifyingKey,
    pub(crate) authenticated: Authenticated,
}

/// Resolves the key a `publickey` request names: a bare `ssh-ed25519`
/// key listed in `authorized_keys`, or a certificate that a CA in
/// `trusted_user_ca_keys` signed for `user` (ADR-0050). `None` when
/// neither holds. A refused certificate leaves a diagnostic record with
/// its fixed reason and no certificate string (ADR-0050 §5).
pub(crate) fn resolve(
    key_algorithm: &str,
    key_blob: &[u8],
    user: &str,
    authorized_keys: &AuthorizedKeys,
    trusted_cas: Option<&TrustedUserCaKeys>,
) -> Option<Candidate> {
    if key_algorithm == KEY_ALGORITHM {
        let ak = authorized_keys.lookup(key_blob)?;
        return Some(Candidate {
            verifying_key: ak.verifying_key,
            authenticated: Authenticated {
                fingerprint: ak.fingerprint.clone(),
                certificate: None,
                pty_permitted: true,
                account: None,
            },
        });
    }
    let verified = trusted_cas.map_or(Err(cert::Refusal::UntrustedCa), |cas| {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs());
        cert::verify(key_blob, cas, user, now)
    });
    match verified {
        Ok(c) => Some(Candidate {
            verifying_key: c.key,
            authenticated: Authenticated {
                fingerprint: c.fingerprint,
                certificate: Some(c.identity),
                pty_permitted: c.permit_pty,
                account: None,
            },
        }),
        Err(refusal) => {
            info!(reason = refusal.as_str(), "certificate refused");
            None
        }
    }
}

/// Why an `SSH_MSG_USERAUTH_REQUEST` payload ends the connection before
/// its method is acted on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestError {
    /// The payload is not a `SSH_MSG_USERAUTH_REQUEST`.
    NotUserauthRequest,
    /// A field is truncated, over its bound or not UTF-8, the nested
    /// signature is not `ssh-ed25519`, or bytes trail the request.
    Malformed,
    /// The service is not `ssh-connection`.
    UnexpectedService,
}

/// A well-formed `SSH_MSG_USERAUTH_REQUEST` (RFC 4252 §5, §7).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UserauthRequest<'a> {
    /// A method other than `publickey`, or a `publickey` request for a
    /// key type other than `ssh-ed25519` and its certificate. It is
    /// refused, and the rest of the request is not read.
    Refused {
        /// The user name, which the connection binds (RFC-0019 §2).
        user: &'a str,
        /// The method name, for the `auth.failed` record.
        method: &'a str,
    },
    /// A `publickey` request: a probe when `signature` is `None`.
    PublicKey {
        /// The user name.
        user: &'a str,
        /// [`KEY_ALGORITHM`] or [`cert::CERT_ALGORITHM`].
        key_algorithm: &'a str,
        /// The key or certificate blob.
        key_blob: &'a [u8],
        /// The signature part of a signed request.
        signature: Option<Signed<'a>>,
    },
}

impl UserauthRequest<'_> {
    /// The user name the request names, whatever its method.
    pub(crate) const fn user(&self) -> &str {
        match self {
            Self::Refused { user, .. } | Self::PublicKey { user, .. } => user,
        }
    }
}

/// RFC-0019 §2: whether a request naming `user` may go on, on a
/// connection whose first request fixed `bound`. The first request fixes
/// it (`bound` is `None`), and every later one must name the same user.
pub(crate) fn same_user(bound: Option<&str>, user: &str) -> bool {
    bound.is_none_or(|bound| bound == user)
}

/// The signature part of a signed `publickey` request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Signed<'a> {
    /// The payload up to, but not including, the signature field: what
    /// [`auth_signed_data`] covers.
    pub(crate) data: &'a [u8],
    /// The raw Ed25519 signature, unwrapped from
    /// `string("ssh-ed25519") + string(signature)` (RFC 8709 §6).
    pub(crate) signature: &'a [u8],
}

/// Parses an `SSH_MSG_USERAUTH_REQUEST` payload, checking its fields in
/// wire order. A pure function, so it can be fuzzed (ADR-0060 §3).
///
/// # Errors
///
/// The [`RequestError`] of the first field that fails.
pub(crate) fn parse_userauth_request(payload: &[u8]) -> Result<UserauthRequest<'_>, RequestError> {
    let mut r = Reader::new(payload);
    if r.byte().unwrap_or(0) != SSH_MSG_USERAUTH_REQUEST {
        return Err(RequestError::NotUserauthRequest);
    }
    let user = utf8_field(&mut r, USER_NAME_BOUND)?;
    if utf8_field(&mut r, SERVICE_NAME_BOUND)? != "ssh-connection" {
        return Err(RequestError::UnexpectedService);
    }
    let method = utf8_field(&mut r, METHOD_NAME_BOUND)?;
    if method != AUTH_METHOD {
        return Ok(UserauthRequest::Refused { user, method });
    }
    let sig_present = r.boolean().map_err(|_| RequestError::Malformed)?;
    let key_algorithm = utf8_field(&mut r, KEY_ALGO_BOUND)?;
    if key_algorithm != KEY_ALGORITHM && key_algorithm != cert::CERT_ALGORITHM {
        return Ok(UserauthRequest::Refused { user, method });
    }
    let key_blob_bound = if key_algorithm == cert::CERT_ALGORITHM {
        cert::CERT_BLOB_BOUND
    } else {
        KEY_BLOB_BOUND
    };
    let key_blob = r
        .string(key_blob_bound)
        .map_err(|_| RequestError::Malformed)?;
    // Everything up to, but not including, the signature field.
    let data = &payload[..payload.len() - r.remaining()];

    let signature = if sig_present {
        let signature = r
            .string(SIGNATURE_BOUND)
            .map_err(|_| RequestError::Malformed)?;
        r.finish().map_err(|_| RequestError::Malformed)?;
        // The nested signature encoding (RFC 4252 §7, RFC 8709 §6):
        //   string("ssh-ed25519") + string(<64-byte raw signature>)
        let mut sig_reader = Reader::new(signature);
        let algorithm = sig_reader
            .string(KEY_ALGO_BOUND)
            .map_err(|_| RequestError::Malformed)?;
        if algorithm != KEY_ALGORITHM.as_bytes() {
            return Err(RequestError::Malformed);
        }
        let raw = sig_reader
            .string(SIGNATURE_BOUND)
            .map_err(|_| RequestError::Malformed)?;
        sig_reader.finish().map_err(|_| RequestError::Malformed)?;
        Some(Signed {
            data,
            signature: raw,
        })
    } else {
        r.finish().map_err(|_| RequestError::Malformed)?;
        None
    };
    Ok(UserauthRequest::PublicKey {
        user,
        key_algorithm,
        key_blob,
        signature,
    })
}

/// A UTF-8 string field of at most `bound` bytes.
fn utf8_field<'a>(r: &mut Reader<'a>, bound: usize) -> Result<&'a str, RequestError> {
    r.string(bound)
        .ok()
        .and_then(|s| std::str::from_utf8(s).ok())
        .ok_or(RequestError::Malformed)
}

/// Builds the data over which the `publickey` signature is computed
/// (RFC 4252 §7):
///
/// ```text
///   string   session_id
///   <payload of SSH_MSG_USERAUTH_REQUEST up to, but not including, the signature field>
/// ```
///
/// `payload_without_sig` is the raw wire bytes from byte 0
/// (`SSH_MSG_USERAUTH_REQUEST`) through the end of the `key_blob`
/// field, exactly as the peer sent them. The caller obtains this by
/// parsing the request with [`Reader`] and noting the offset before
/// reading the signature string.
#[must_use]
pub fn auth_signed_data(session_id: &[u8; 32], payload_without_sig: &[u8]) -> Zeroizing<Vec<u8>> {
    // Sized once, so that no reallocation frees an unerased copy of the
    // session identifier.
    let mut w = Writer::with_capacity(4 + session_id.len() + payload_without_sig.len());
    w.put_string(session_id);
    w.put_bytes(payload_without_sig);
    Zeroizing::new(w.into_bytes())
}

/// Verifies an Ed25519 signature over the `publickey` auth request.
///
/// Uses `verify_strict`, not `verify`: the non-strict check accepts
/// signatures under a small-order ("weak") public key that anyone can
/// forge, so a weak key in `authorized_keys` would let any peer
/// authenticate as that user. `verify_strict` rejects weak keys and a
/// non-canonical or small-order `R`.
///
/// # Errors
///
/// Returns `Err(())` when the signature is invalid (forged, tampered,
/// wrong key, non-canonical, or under a weak key).
#[must_use]
#[allow(clippy::double_must_use, clippy::result_unit_err)]
pub fn verify_auth_signature(
    session_id: &[u8; 32],
    payload_without_sig: &[u8],
    signature_bytes: &[u8],
    verifying_key: &VerifyingKey,
) -> Result<(), ()> {
    let signed = auth_signed_data(session_id, payload_without_sig);
    let sig = Signature::from_slice(signature_bytes).map_err(|_| ())?;
    verifying_key.verify_strict(&signed, &sig).map_err(|_| ())
}

/// Builds the `SSH_MSG_USERAUTH_FAILURE` payload naming the only
/// method we accept.
#[must_use]
pub fn build_failure_payload(partial_success: bool) -> Vec<u8> {
    let mut w = Writer::new();
    w.put_byte(SSH_MSG_USERAUTH_FAILURE);
    w.put_name_list(AUTH_METHOD);
    w.put_boolean(partial_success);
    w.into_bytes()
}

/// Builds the `SSH_MSG_USERAUTH_PK_OK` payload (RFC 4252 §7).
#[must_use]
pub fn build_pk_ok(key_algorithm: &str, key_blob: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.put_byte(SSH_MSG_USERAUTH_PK_OK);
    w.put_string(key_algorithm.as_bytes());
    w.put_string(key_blob);
    w.into_bytes()
}

/// Builds the `SSH_MSG_USERAUTH_SUCCESS` payload.
#[must_use]
pub fn build_success_payload() -> Vec<u8> {
    vec![SSH_MSG_USERAUTH_SUCCESS]
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    use ed25519_dalek::SigningKey;
    use ed25519_dalek::Verifier;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Writes a temporary `authorized_keys` file with the given content.
    fn temp_authorized_keys(content: &str) -> std::path::PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir();
        let path = dir.join(format!("quantumssh-test-ak-{n}.txt"));
        let mut f = std::fs::File::create(&path).expect("create temp file");
        f.write_all(content.as_bytes()).expect("write");
        path
    }

    #[test]
    fn parse_single_valid_key() {
        let signing = SigningKey::from_bytes(&[22u8; 32]);
        let verifying = signing.verifying_key();
        let blob = build_ed25519_blob(&verifying);
        let b64 = host_key::base64_encode_nopad(&blob);
        let path = temp_authorized_keys(&format!("ssh-ed25519 {b64} test@host\n"));

        let keys = AuthorizedKeys::load(&path).expect("load");
        assert_eq!(keys.keys.len(), 1);
        assert_eq!(keys.keys[0].blob, blob);
        assert!(keys.keys[0].fingerprint.starts_with("SHA256:"));
        assert!(!keys.keys[0].fingerprint.ends_with('='));
        assert!(keys.lookup(&blob).is_some());
    }

    #[test]
    fn ignore_comments_and_empty_lines() {
        let signing = SigningKey::from_bytes(&[33u8; 32]);
        let verifying = signing.verifying_key();
        let blob = build_ed25519_blob(&verifying);
        let b64 = host_key::base64_encode_nopad(&blob);
        let content =
            format!("# This is a comment\n\nssh-ed25519 {b64} test\n\n# Another comment\n");
        let path = temp_authorized_keys(&content);
        let keys = AuthorizedKeys::load(&path).expect("load");
        assert_eq!(keys.keys.len(), 1);
    }

    #[test]
    fn reject_restricted_key_line() {
        // #183: the restriction was dropped and the key loaded unrestricted.
        let signing = SigningKey::from_bytes(&[44u8; 32]);
        let b64 = host_key::base64_encode_nopad(&build_ed25519_blob(&signing.verifying_key()));
        let content = format!(
            "restrict,from=\"10.0.0.0/8\",command=\"/usr/local/bin/backup\" ssh-ed25519 {b64} backup@host\n"
        );
        let path = temp_authorized_keys(&content);
        let err = AuthorizedKeys::load(&path).unwrap_err();
        assert!(matches!(err, AuthError::KeyOptions { line: 1 }));
    }

    #[test]
    fn options_line_fails_the_whole_file() {
        // Refused at load, not skipped: valid lines do not carry the file.
        let s1 = SigningKey::from_bytes(&[50u8; 32]);
        let s2 = SigningKey::from_bytes(&[51u8; 32]);
        let b64_1 = host_key::base64_encode_nopad(&build_ed25519_blob(&s1.verifying_key()));
        let b64_2 = host_key::base64_encode_nopad(&build_ed25519_blob(&s2.verifying_key()));
        let path = temp_authorized_keys(&format!(
            "ssh-ed25519 {b64_1} user1\nno-pty ssh-ed25519 {b64_2} user2\n"
        ));
        let err = AuthorizedKeys::load(&path).unwrap_err();
        assert!(matches!(err, AuthError::KeyOptions { line: 2 }));
    }

    #[test]
    fn ecdsa_key_type_is_reported_as_unsupported() {
        // Previously "no key type found"; the key-type shapes sshd
        // recognises now produce the accurate diagnostic.
        let path = temp_authorized_keys("ecdsa-sha2-nistp256 AAAA test\n");
        let err = AuthorizedKeys::load(&path).unwrap_err();
        assert!(matches!(
            err,
            AuthError::UnsupportedKeyType { line: 1, ref found, expected: "ssh-ed25519" } if found == "ecdsa-sha2-nistp256"
        ));
    }

    #[test]
    fn multiple_keys() {
        let s1 = SigningKey::from_bytes(&[1u8; 32]);
        let s2 = SigningKey::from_bytes(&[2u8; 32]);
        let blob1 = build_ed25519_blob(&s1.verifying_key());
        let blob2 = build_ed25519_blob(&s2.verifying_key());
        let b64_1 = host_key::base64_encode_nopad(&blob1);
        let b64_2 = host_key::base64_encode_nopad(&blob2);
        let path = temp_authorized_keys(&format!(
            "ssh-ed25519 {b64_1} user1\nssh-ed25519 {b64_2} user2\n"
        ));
        let keys = AuthorizedKeys::load(&path).expect("load");
        assert_eq!(keys.keys.len(), 2);
        assert!(keys.lookup(&blob1).is_some());
        assert!(keys.lookup(&blob2).is_some());
        assert!(keys.lookup(b"nonexistent").is_none());
    }

    #[test]
    fn reject_rsa_key() {
        let path = temp_authorized_keys("ssh-rsa AAAA nonsense\n");
        let err = AuthorizedKeys::load(&path).unwrap_err();
        assert!(matches!(err, AuthError::UnsupportedKeyType { .. }));
    }

    #[test]
    fn reject_malformed_base64() {
        let path = temp_authorized_keys("ssh-ed25519 !!!invalid!!! comment\n");
        let err = AuthorizedKeys::load(&path).unwrap_err();
        assert!(matches!(err, AuthError::MalformedLine { .. }));
    }

    #[test]
    fn reject_invalid_blob_structure() {
        let path = temp_authorized_keys("ssh-ed25519 aGVsbG8= comment\n");
        let err = AuthorizedKeys::load(&path).unwrap_err();
        assert!(matches!(err, AuthError::MalformedLine { .. }));
    }

    #[test]
    fn reject_small_order_key() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let weak = VerifyingKey::from_bytes(&identity).expect("the identity point decodes");
        let b64 = host_key::base64_encode_nopad(&build_ed25519_blob(&weak));
        let path = temp_authorized_keys(&format!("ssh-ed25519 {b64} weak@host\n"));
        let err = AuthorizedKeys::load(&path).unwrap_err();
        assert!(matches!(err, AuthError::MalformedLine { line: 1, .. }));
    }

    #[test]
    fn reject_empty_file() {
        let path = temp_authorized_keys("# just a comment\n");
        let err = AuthorizedKeys::load(&path).unwrap_err();
        assert!(matches!(err, AuthError::Empty));
    }

    #[test]
    fn lookup_rejects_unknown_blob() {
        let signing = SigningKey::from_bytes(&[55u8; 32]);
        let blob = build_ed25519_blob(&signing.verifying_key());
        let b64 = host_key::base64_encode_nopad(&blob);
        let path = temp_authorized_keys(&format!("ssh-ed25519 {b64} x\n"));
        let keys = AuthorizedKeys::load(&path).expect("load");
        assert!(keys.lookup(b"not-a-real-blob").is_none());
    }

    #[test]
    fn debug_does_not_leak_key_material() {
        let signing = SigningKey::from_bytes(&[66u8; 32]);
        let blob = build_ed25519_blob(&signing.verifying_key());
        let b64 = host_key::base64_encode_nopad(&blob);
        let path = temp_authorized_keys(&format!("ssh-ed25519 {b64} x\n"));
        let keys = AuthorizedKeys::load(&path).expect("load");
        let debug = format!("{keys:?}");
        assert!(debug.contains("count"));
        assert!(!debug.contains("blob"));
        assert!(!debug.contains("verifying"));
    }

    /// The buffer is allocated once, at its final size: a reallocation
    /// would free a copy of the session identifier without erasing it.
    /// A short payload is where growing from empty overshoots.
    #[test]
    fn auth_signed_data_is_allocated_once_at_its_size() {
        let session_id = [0x5au8; 32];
        for len in [0, 1, 10, 35, 36, 37, 100, 4096] {
            let payload = vec![SSH_MSG_USERAUTH_REQUEST; len];
            let data = auth_signed_data(&session_id, &payload);
            assert_eq!(data.len(), 4 + 32 + len);
            assert_eq!(data.capacity(), data.len(), "payload of {len} bytes");
        }
    }

    #[test]
    fn auth_signed_data_matches_known_vector() {
        let session_id = [0xabu8; 32];
        let payload: &[u8] = &[
            SSH_MSG_USERAUTH_REQUEST,
            0x00,
            0x00,
            0x00,
            0x04,
            b't',
            b'e',
            b's',
            b't',
            0x00,
            0x00,
            0x00,
            0x0e,
            b's',
            b's',
            b'h',
            b'-',
            b'c',
            b'o',
            b'n',
            b'n',
            b'e',
            b'c',
            b't',
            b'i',
            b'o',
            b'n',
            0x00,
            0x00,
            0x00,
            0x09,
            b'p',
            b'u',
            b'b',
            b'l',
            b'i',
            b'c',
            b'k',
            b'e',
            b'y',
            0x01,
            0x00,
            0x00,
            0x00,
            0x0b,
            b's',
            b's',
            b'h',
            b'-',
            b'e',
            b'd',
            b'2',
            b'5',
            b'5',
            b'1',
            b'9',
            0x00,
            0x00,
            0x00,
            0x02,
            0xaa,
            0xbb,
        ];

        let signed = auth_signed_data(&session_id, payload);
        let mut r = Reader::new(&signed);
        let parsed_sid = r.string(32).expect("session_id string");
        assert_eq!(parsed_sid, session_id.as_slice());
        assert_eq!(r.remaining(), payload.len());
        assert_eq!(&signed[signed.len() - payload.len()..], payload);
    }

    #[test]
    fn signature_roundtrip() {
        let signing = SigningKey::from_bytes(&[77u8; 32]);
        let verifying = signing.verifying_key();
        let session_id = [0x13u8; 32];

        let payload: &[u8] = &[
            SSH_MSG_USERAUTH_REQUEST,
            0x00,
            0x00,
            0x00,
            0x04,
            b'u',
            b's',
            b'e',
            b'r',
            0x00,
            0x00,
            0x00,
            0x0e,
            b's',
            b's',
            b'h',
            b'-',
            b'c',
            b'o',
            b'n',
            b'n',
            b'e',
            b'c',
            b't',
            b'i',
            b'o',
            b'n',
            0x00,
            0x00,
            0x00,
            0x09,
            b'p',
            b'u',
            b'b',
            b'l',
            b'i',
            b'c',
            b'k',
            b'e',
            b'y',
            0x01,
            0x00,
            0x00,
            0x00,
            0x0b,
            b's',
            b's',
            b'h',
            b'-',
            b'e',
            b'd',
            b'2',
            b'5',
            b'5',
            b'1',
            b'9',
            0x00,
            0x00,
            0x00,
            0x02,
            0xcc,
            0xdd,
        ];

        let signed_data = auth_signed_data(&session_id, payload);
        let sig = signing.sign(&signed_data);

        let result =
            verify_auth_signature(&session_id, payload, sig.to_bytes().as_ref(), &verifying);
        assert!(result.is_ok());
    }

    #[test]
    fn invalid_signature_fails() {
        let signing = SigningKey::from_bytes(&[88u8; 32]);
        let other = SigningKey::from_bytes(&[99u8; 32]).verifying_key();
        let session_id = [0x42u8; 32];

        let payload: &[u8] = &[
            SSH_MSG_USERAUTH_REQUEST,
            0x00,
            0x00,
            0x00,
            0x04,
            b'u',
            b's',
            b'e',
            b'r',
            0x00,
            0x00,
            0x00,
            0x0e,
            b's',
            b's',
            b'h',
            b'-',
            b'c',
            b'o',
            b'n',
            b'n',
            b'e',
            b'c',
            b't',
            b'i',
            b'o',
            b'n',
            0x00,
            0x00,
            0x00,
            0x09,
            b'p',
            b'u',
            b'b',
            b'l',
            b'i',
            b'c',
            b'k',
            b'e',
            b'y',
            0x01,
            0x00,
            0x00,
            0x00,
            0x0b,
            b's',
            b's',
            b'h',
            b'-',
            b'e',
            b'd',
            b'2',
            b'5',
            b'5',
            b'1',
            b'9',
            0x00,
            0x00,
            0x00,
            0x02,
            0xcc,
            0xdd,
        ];

        let signed_data = auth_signed_data(&session_id, payload);
        let sig = signing.sign(&signed_data);

        let result = verify_auth_signature(&session_id, payload, sig.to_bytes().as_ref(), &other);
        assert!(result.is_err());
    }

    /// A small-order public key lets anyone forge a signature that the
    /// non-strict `verify` accepts for every message. With `A` the
    /// identity point, `R' = [S]B - [k]A = [S]B`, so `R = B` and `S = 1`
    /// verify whatever `k` (and hence the message) is. A key like this in
    /// `authorized_keys` must not authenticate anyone.
    #[test]
    fn small_order_key_forgery_is_rejected() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let weak = VerifyingKey::from_bytes(&identity).expect("the identity point decodes");
        assert!(weak.is_weak());

        // R = the compressed Ed25519 basepoint (0x58, then 0x66 x 31); S = 1.
        let mut forged = [0x66u8; 64];
        forged[0] = 0x58;
        forged[32..].fill(0);
        forged[32] = 1;

        let session_id = [0x42u8; 32];
        let payload = b"any SSH_MSG_USERAUTH_REQUEST payload";
        let signed = auth_signed_data(&session_id, payload);

        // The bug class this guards against: the non-strict check accepts it.
        assert!(
            weak.verify(&signed, &Signature::from_bytes(&forged))
                .is_ok()
        );
        assert!(verify_auth_signature(&session_id, payload, &forged, &weak).is_err());
    }

    #[test]
    fn build_failure_names_only_publickey() {
        let payload = build_failure_payload(false);
        let mut r = Reader::new(&payload);
        assert_eq!(r.byte().unwrap(), SSH_MSG_USERAUTH_FAILURE);
        let methods = r.name_list(64).unwrap();
        let names: Vec<&str> = methods.names().collect();
        assert_eq!(names.len(), 1);
        assert_eq!(names[0], "publickey");
        assert!(!r.boolean().unwrap());
    }

    #[test]
    fn build_pk_ok_roundtrips() {
        let algo = "ssh-ed25519";
        let key_bytes = [0xffu8; 32];
        let mut kb = Writer::new();
        kb.put_string(&key_bytes);
        let key_blob = kb.into_bytes();
        let payload = build_pk_ok(algo, &key_blob);
        let mut r = Reader::new(&payload);
        assert_eq!(r.byte().unwrap(), SSH_MSG_USERAUTH_PK_OK);
        assert_eq!(r.string(64).unwrap(), algo.as_bytes());
        assert_eq!(r.string(64).unwrap(), key_blob.as_slice());
    }

    // ---- helpers ----

    fn build_ed25519_blob(vk: &VerifyingKey) -> Vec<u8> {
        let mut w = Writer::new();
        w.put_string(b"ssh-ed25519");
        w.put_string(vk.as_bytes());
        w.into_bytes()
    }

    /// A `USERAUTH_REQUEST` up to its method name.
    fn request_head(service: &[u8], method: &[u8]) -> Writer {
        let mut w = Writer::new();
        w.put_byte(SSH_MSG_USERAUTH_REQUEST);
        w.put_string(b"alice");
        w.put_string(service);
        w.put_string(method);
        w
    }

    fn publickey_request(algorithm: &[u8], blob: &[u8], signature: Option<&[u8]>) -> Vec<u8> {
        let mut w = request_head(b"ssh-connection", AUTH_METHOD.as_bytes());
        w.put_boolean(signature.is_some());
        w.put_string(algorithm);
        w.put_string(blob);
        if let Some(signature) = signature {
            w.put_string(signature);
        }
        w.into_bytes()
    }

    fn ed25519_signature(raw: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.put_string(KEY_ALGORITHM.as_bytes());
        w.put_string(raw);
        w.into_bytes()
    }

    #[test]
    fn an_account_key_file_may_hold_no_key() {
        let empty = AuthorizedKeys::parse_account("# no keys\n\n").expect("empty is allowed");
        assert!(empty.is_empty());
        assert!(matches!(AuthorizedKeys::parse(""), Err(AuthError::Empty)));
        // Every other rule still holds: an options field fails the load.
        assert!(matches!(
            AuthorizedKeys::parse_account("no-pty ssh-ed25519 AAAA"),
            Err(AuthError::KeyOptions { .. })
        ));
    }

    #[test]
    fn the_first_request_fixes_the_user_name() {
        assert!(same_user(None, "alice"));
        assert!(same_user(Some("alice"), "alice"));
        assert!(!same_user(Some("alice"), "root"));
        assert!(!same_user(Some("alice"), "Alice"));
        assert!(!same_user(Some("alice"), ""));
    }

    #[test]
    fn userauth_parser_refuses_another_method_before_reading_the_rest() {
        let mut w = request_head(b"ssh-connection", b"password");
        w.put_bytes(b"not a well-formed remainder");
        assert_eq!(
            parse_userauth_request(&w.into_bytes()),
            Ok(UserauthRequest::Refused {
                user: "alice",
                method: "password"
            })
        );
    }

    #[test]
    fn userauth_parser_refuses_an_unsupported_key_type() {
        let payload = publickey_request(b"ssh-rsa", b"blob", None);
        assert_eq!(
            parse_userauth_request(&payload),
            Ok(UserauthRequest::Refused {
                user: "alice",
                method: AUTH_METHOD
            })
        );
    }

    #[test]
    fn userauth_parser_errors_in_wire_order() {
        assert_eq!(
            parse_userauth_request(&[]),
            Err(RequestError::NotUserauthRequest)
        );
        let wrong_service = request_head(b"ssh-userauth", AUTH_METHOD.as_bytes()).into_bytes();
        assert_eq!(
            parse_userauth_request(&wrong_service),
            Err(RequestError::UnexpectedService)
        );
        let mut probe = publickey_request(KEY_ALGORITHM.as_bytes(), b"blob", None);
        probe.push(0);
        assert_eq!(parse_userauth_request(&probe), Err(RequestError::Malformed));
        let wrong_nested = {
            let mut w = Writer::new();
            w.put_string(b"ssh-mldsa44-ed25519");
            w.put_string(&[0; 64]);
            w.into_bytes()
        };
        let signed = publickey_request(KEY_ALGORITHM.as_bytes(), b"blob", Some(&wrong_nested));
        assert_eq!(
            parse_userauth_request(&signed),
            Err(RequestError::Malformed)
        );
    }

    #[test]
    fn userauth_parser_splits_a_signed_request_at_the_signature() {
        let signature = ed25519_signature(&[7; 64]);
        let payload = publickey_request(KEY_ALGORITHM.as_bytes(), b"blob", Some(&signature));
        let unsigned_len = payload.len() - 4 - signature.len();
        assert_eq!(
            parse_userauth_request(&payload),
            Ok(UserauthRequest::PublicKey {
                user: "alice",
                key_algorithm: KEY_ALGORITHM,
                key_blob: b"blob",
                signature: Some(Signed {
                    data: &payload[..unsigned_len],
                    signature: &[7; 64],
                }),
            })
        );
    }

    /// An account key file holding the keys of `seeds`.
    fn account_keys(seeds: &[u8]) -> AuthorizedKeys {
        let mut content = String::new();
        for &seed in seeds {
            let b64 = host_key::base64_encode_nopad(&blob_of(seed));
            content.push_str("ssh-ed25519 ");
            content.push_str(&b64);
            content.push('\n');
        }
        AuthorizedKeys {
            keys: parse_key_file(&content).expect("parse"),
        }
    }

    fn blob_of(seed: u8) -> Vec<u8> {
        build_ed25519_blob(&SigningKey::from_bytes(&[seed; 32]).verifying_key())
    }

    fn resolves(accounts: &AccountKeys, user: &str, seed: u8) -> bool {
        resolve_account(KEY_ALGORITHM, &blob_of(seed), user, accounts, None).is_some()
    }

    #[test]
    fn a_bare_key_resolves_only_for_the_accounts_that_list_it() {
        let mut accounts = AccountKeys::default();
        accounts.insert("alice".into(), account_keys(&[1, 2]));
        accounts.insert("bob".into(), account_keys(&[2, 3]));
        accounts.insert("carol".into(), AuthorizedKeys::none());

        assert!(resolves(&accounts, "alice", 1));
        assert!(resolves(&accounts, "alice", 2));
        assert!(resolves(&accounts, "bob", 2));
        assert!(resolves(&accounts, "bob", 3));
        assert!(!resolves(&accounts, "alice", 3));
        assert!(!resolves(&accounts, "bob", 1));
        assert!(!resolves(&accounts, "carol", 1));
        assert!(!resolves(&accounts, "mallory", 1));
        assert!(!resolves(&accounts, "alice", 4));
    }

    /// The defect this index fixes: refusing a key the name does not list
    /// scanned the listed name's file key by key, so it took longer for a
    /// listed name the more keys its file held. The test probes with a key
    /// in no file and with one another account lists, the two branches of
    /// the index lookup. With 100,000 keys, the old scan made the refusals
    /// for `alice` thousands of times slower than those for an unlisted
    /// name, in the fastest of three runs: 230 to 280 ms against 7 to 8 µs
    /// in release, 0.9 s against 160 µs in debug, for a key in no file.
    /// Each name is timed three times and its fastest run kept, and the
    /// bound leaves room for scheduling noise.
    #[test]
    fn refusing_an_unlisted_key_does_not_scan_the_name_s_file() {
        const KEYS: usize = 100_000;
        const ROUNDS: u32 = 1_000;
        let verifying_key = SigningKey::from_bytes(&[7; 32]).verifying_key();
        let template = blob_of(7);
        let keys = (0..KEYS)
            .map(|i| {
                // Distinct blobs that differ from the probe only in their
                // last bytes, as real keys of one algorithm do.
                let mut blob = template.clone();
                let tail = blob.len() - 8;
                blob[tail..].copy_from_slice(&(i as u64).to_be_bytes());
                AuthorizedKey {
                    blob,
                    fingerprint: String::new(),
                    verifying_key,
                }
            })
            .collect();
        let mut accounts = AccountKeys::default();
        accounts.insert("alice".into(), AuthorizedKeys { keys });
        accounts.insert("bob".into(), account_keys(&[8]));
        let time = |user: &str, probe: &[u8]| {
            let start = std::time::Instant::now();
            for _ in 0..ROUNDS {
                assert!(
                    resolve_account(
                        KEY_ALGORITHM,
                        std::hint::black_box(probe),
                        user,
                        &accounts,
                        None
                    )
                    .is_none()
                );
            }
            start.elapsed()
        };
        let fastest =
            |user: &str, probe: &[u8]| (0..3).map(|_| time(user, probe)).min().expect("three runs");
        for (probe, which) in [(blob_of(9), "in no file"), (blob_of(8), "listed by bob")] {
            let listed = fastest("alice", &probe);
            let unlisted = fastest("mallory", &probe);
            assert!(
                listed < unlisted * 10 + std::time::Duration::from_millis(50),
                "refusals of a key {which} took {listed:?} for a listed name, \
                 {unlisted:?} for an unlisted one"
            );
        }
    }

    #[test]
    fn listing_a_name_again_replaces_its_keys() {
        let mut accounts = AccountKeys::default();
        accounts.insert("alice".into(), account_keys(&[1, 2]));
        accounts.insert("bob".into(), account_keys(&[2]));
        accounts.insert("alice".into(), account_keys(&[3]));

        assert!(!resolves(&accounts, "alice", 1));
        assert!(!resolves(&accounts, "alice", 2));
        assert!(resolves(&accounts, "alice", 3));
        assert!(resolves(&accounts, "bob", 2));
        assert!(!accounts.owners.contains_key(&blob_of(1)));
        assert_eq!(accounts.owners[&blob_of(2)], ["bob"]);
    }

    #[test]
    fn a_key_listed_twice_in_one_file_names_its_account_once() {
        let mut accounts = AccountKeys::default();
        accounts.insert("alice".into(), account_keys(&[1, 1]));
        assert_eq!(accounts.owners[&blob_of(1)], ["alice"]);
    }
}
