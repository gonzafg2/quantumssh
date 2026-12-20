//! Public-key authentication (RFC 4252 §7): the `ssh-userauth` service
//! implemented with exactly the `publickey` method, for composite
//! `ssh-mldsa44-ed25519` and Ed25519 user keys (ADR-0021, ADR-0024,
//! ADR-0100).
//!
//! The authentication loop is driven by the transport type-state machine
//! ([`crate::transport::Expect<UserAuth>`]). This module supplies the
//! parsing, verification, and `authorized_keys` loading.
//!
//! - **One method**: `publickey` (ADR-0021). Every other method is
//!   refused with `SSH_MSG_USERAUTH_FAILURE` naming only `publickey`.
//! - **Two key types**: `ssh-mldsa44-ed25519` and `ssh-ed25519`, each
//!   bare or certified by a trusted CA (`ssh-mldsa44-ed25519-cert`,
//!   `ssh-ed25519-cert-v01@openssh.com`; ADR-0050, ADR-0100,
//!   [`crate::cert`]). With `auth.refuse_ed25519_user_keys` set, only the
//!   composite (ADR-0102). A different key algorithm is refused with
//!   `SSH_MSG_USERAUTH_FAILURE`.
//! - **`authorized_keys`** is read once at startup (`std::fs`, per
//!   ADR-0022). A line carrying an options field is refused (ADR-0040):
//!   no option is enforced, so loading it would drop the restriction.
//!   `trusted_user_ca_keys` is read under the same rules (ADR-0050 §3).
//!   No two keys loaded at startup share a component key (ADR-0101,
//!   [`KeyReuse`]).

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use crate::account::{AccountRecord, ResolveError};
use crate::cert::{self, CertIdentity, TrustedUserCaKeys};
use crate::composite;
use crate::host_key::{self, HostKey};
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
/// The Ed25519 user-key algorithm (RFC 8709). The composite one is
/// [`composite::ALGORITHM`] (ADR-0100).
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
/// A bare composite key blob, exactly: `string "ssh-mldsa44-ed25519"`,
/// `string key` of 1,344 bytes (ADR-0100 §1, §2).
pub(crate) const COMPOSITE_KEY_BLOB_LEN: usize =
    4 + composite::ALGORITHM.len() + 4 + composite::PUBLIC_LEN;
/// A composite signature blob, exactly: `string "ssh-mldsa44-ed25519"`,
/// `string signature` of 2,484 bytes (ADR-0100 §1, §2).
pub(crate) const COMPOSITE_SIGNATURE_BLOB_LEN: usize =
    4 + composite::ALGORITHM.len() + 4 + composite::SIGNATURE_LEN;

/// What a `publickey` request may name (ADR-0100 §1): the algorithm,
/// the user-key algorithm whose signature it carries, and the bounds of
/// its blob and signature (§2).
struct RequestAlgorithm {
    name: &'static str,
    key: &'static str,
    blob_bound: usize,
    signature_bound: usize,
    raw_signature_bound: usize,
}

const REQUEST_ALGORITHMS: [RequestAlgorithm; 4] = [
    RequestAlgorithm {
        name: composite::ALGORITHM,
        key: composite::ALGORITHM,
        blob_bound: COMPOSITE_KEY_BLOB_LEN,
        signature_bound: COMPOSITE_SIGNATURE_BLOB_LEN,
        raw_signature_bound: composite::SIGNATURE_LEN,
    },
    RequestAlgorithm {
        name: cert::COMPOSITE_CERT_ALGORITHM,
        key: composite::ALGORITHM,
        blob_bound: cert::CERT_BLOB_BOUND,
        signature_bound: COMPOSITE_SIGNATURE_BLOB_LEN,
        raw_signature_bound: composite::SIGNATURE_LEN,
    },
    RequestAlgorithm {
        name: KEY_ALGORITHM,
        key: KEY_ALGORITHM,
        blob_bound: KEY_BLOB_BOUND,
        signature_bound: SIGNATURE_BOUND,
        raw_signature_bound: SIGNATURE_BOUND,
    },
    RequestAlgorithm {
        name: cert::CERT_ALGORITHM,
        key: KEY_ALGORITHM,
        blob_bound: cert::CERT_BLOB_BOUND,
        signature_bound: SIGNATURE_BOUND,
        raw_signature_bound: SIGNATURE_BOUND,
    },
];

/// The user-key types a key file may hold, for the error that names
/// another (ADR-0100 §5).
const USER_KEY_TYPES: &str = "ssh-mldsa44-ed25519 or ssh-ed25519";

/// `server-sig-algs` (RFC 8308 §3.1): the user-key signature algorithms.
///
/// Certificate types stay out of it (ADR-0050 §2, ADR-0100 §6); with
/// `auth.refuse_ed25519_user_keys` set, the composite alone (ADR-0102 §2).
#[must_use]
pub const fn server_sig_algs(refuse_ed25519: bool) -> &'static str {
    if refuse_ed25519 {
        composite::ALGORITHM
    } else {
        "ssh-mldsa44-ed25519,ssh-ed25519"
    }
}

/// Errors loading or parsing a key file in the `authorized_keys` format:
/// `authorized_keys` itself, or `trusted_user_ca_keys` (ADR-0050 §3).
/// The caller names the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// File cannot be read or is completely invalid.
    Io(String),
    /// A line does not contain a parsable key of its type, or the key
    /// (its Ed25519 half, for the composite) is small-order (weak) and
    /// would accept forged signatures.
    MalformedLine {
        /// 1-indexed line number.
        line: usize,
        /// What went wrong.
        reason: String,
    },
    /// The key type on the line is not one the file holds:
    /// `ssh-mldsa44-ed25519` or `ssh-ed25519` in `authorized_keys`
    /// (ADR-0100 §5), `ssh-mldsa44-ed25519` in `trusted_user_ca_keys`
    /// (ADR-0050 §4).
    UnsupportedKeyType {
        /// 1-indexed line number.
        line: usize,
        /// The algorithm name found.
        found: String,
        /// The algorithms the file holds.
        expected: &'static str,
    },
    /// An `ssh-ed25519` line in a user key file while
    /// `auth.refuse_ed25519_user_keys` is set (ADR-0102 §2).
    Ed25519Refused {
        /// 1-indexed line number.
        line: usize,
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
            Self::Ed25519Refused { line } => write!(
                f,
                "line {line}: ssh-ed25519 user keys are refused because auth.refuse_ed25519_user_keys is set (ADR-0102)"
            ),
            Self::KeyOptions { line } => write!(
                f,
                "line {line}: key options are not enforced, so the line is refused (ADR-0040)"
            ),
            Self::Empty => write!(f, "the file contains no keys"),
        }
    }
}

impl std::error::Error for AuthError {}

/// A user key, ready to check the signature of a `publickey` request:
/// Ed25519, or the composite `ssh-mldsa44-ed25519` (ADR-0100).
///
/// `Debug` names the algorithm and never the key (threat model §4.3).
#[derive(Clone)]
pub enum UserKey {
    /// `ssh-ed25519`.
    Ed25519(VerifyingKey),
    /// `ssh-mldsa44-ed25519`. Shared, not copied: its ML-DSA half holds
    /// the expanded matrix.
    Composite(Arc<composite::VerifyingKey>),
}

impl UserKey {
    /// The key's algorithm: the `user_key_algorithm` of `auth.succeeded`
    /// (ADR-0103).
    #[must_use]
    pub const fn algorithm(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => KEY_ALGORITHM,
            Self::Composite(_) => composite::ALGORITHM,
        }
    }
}

impl fmt::Debug for UserKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("UserKey").field(&self.algorithm()).finish()
    }
}

/// A single parsed entry from an `authorized_keys`-format file.
pub struct AuthorizedKey {
    /// Raw wire-format key blob (string algorithm + string key).
    pub blob: Vec<u8>,
    /// `SHA256:` + base64(SHA-256(blob)) — the `authenticated_identity`
    /// field in audit events (ADR-0024).
    pub fingerprint: String,
    /// The verified public key, ready to check signatures.
    pub key: UserKey,
    /// The 1-indexed line the key is on, for ADR-0101's message.
    pub line: usize,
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
    /// `ssh-mldsa44-ed25519` and `ssh-ed25519` keys are accepted, in any
    /// order (ADR-0100 §5); with `refuse_ed25519`, which is
    /// `auth.refuse_ed25519_user_keys`, only the composite (ADR-0102 §2).
    /// Lines starting with `#` and empty lines are ignored. A line with
    /// an options field before the key type fails the whole load
    /// (ADR-0040).
    ///
    /// # Errors
    ///
    /// [`AuthError::Io`] when the file cannot be read;
    /// [`AuthError::MalformedLine`] when a line's base64 blob cannot be
    /// decoded, its wire format is invalid, or its key is refused: of the
    /// wrong length, or small-order (weak), for the composite in its
    /// Ed25519 half;
    /// [`AuthError::UnsupportedKeyType`] when a key of another type is
    /// encountered;
    /// [`AuthError::Ed25519Refused`] when an `ssh-ed25519` key is
    /// encountered with `refuse_ed25519` set;
    /// [`AuthError::KeyOptions`] when a line carries an options field;
    /// [`AuthError::Empty`] when the file contains zero valid keys.
    #[must_use]
    #[allow(clippy::double_must_use)]
    pub fn load(path: &Path, refuse_ed25519: bool) -> Result<Self, AuthError> {
        Self::parse(&read_key_file(path)?, refuse_ed25519)
    }

    /// Parses `authorized_keys` content under the rules of
    /// [`Self::load`], without reading a file.
    ///
    pub(crate) fn parse(content: &str, refuse_ed25519: bool) -> Result<Self, AuthError> {
        parse_key_file(content, refuse_ed25519).map(|keys| Self { keys })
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
    pub fn load_account(path: &Path, refuse_ed25519: bool) -> Result<Self, AuthError> {
        Self::parse_account(&read_key_file(path)?, refuse_ed25519)
    }

    /// [`Self::load_account`] without reading a file.
    pub(crate) fn parse_account(content: &str, refuse_ed25519: bool) -> Result<Self, AuthError> {
        match Self::parse(content, refuse_ed25519) {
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

    /// How many `ssh-ed25519` keys the file holds: the number in the
    /// startup diagnostic of the window (ADR-0100 §5).
    #[must_use]
    pub fn ed25519_count(&self) -> usize {
        self.keys
            .iter()
            .filter(|k| matches!(k.key, UserKey::Ed25519(_)))
            .count()
    }
}

/// Where ADR-0101's check found a key: a line of a key file, or the host
/// key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    User,
    Ca,
    Host,
}

/// The key that first held a component.
struct Holder {
    blob: Vec<u8>,
    role: Role,
    place: String,
}

/// ADR-0101's check: no component key belongs to two different keys.
///
/// It runs once at startup over every key the server loads, in the order
/// the files load, the host key first. No key holds two roles either. A
/// user key listed in two key files is one key (RFC-0019 §5), and so is a
/// CA listed twice.
///
/// Each method returns the refusal's message: both places, as a file and
/// a line or `host key`, and the shared component, with no key material.
/// The binary reports it as `invalid_authorized_keys`.
pub struct KeyReuse {
    holders: HashMap<Vec<u8>, Holder>,
}

impl fmt::Debug for KeyReuse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyReuse")
            .field("components", &self.holders.len())
            .finish_non_exhaustive()
    }
}

impl KeyReuse {
    /// The check, holding the host key's components.
    #[must_use]
    pub fn new(host_key: &HostKey) -> Self {
        let mut reuse = Self {
            holders: HashMap::new(),
        };
        // The first key added: nothing is held yet, so nothing is reused.
        let _ = reuse.add(&host_key.public_key_blob(), Role::Host, "host key");
        reuse
    }

    /// Adds the keys of one user key file, named `file`.
    ///
    /// # Errors
    ///
    /// The refusal's message when a component is already held.
    pub fn user_keys(&mut self, file: &str, keys: &AuthorizedKeys) -> Result<(), String> {
        for key in &keys.keys {
            self.add(&key.blob, Role::User, &format!("{file}, line {}", key.line))?;
        }
        Ok(())
    }

    /// Adds the CA keys of `trusted_user_ca_keys`, named `file`.
    ///
    /// # Errors
    ///
    /// The refusal's message when a component is already held.
    pub fn ca_keys(&mut self, file: &str, cas: &TrustedUserCaKeys) -> Result<(), String> {
        for (blob, line) in cas.lines() {
            self.add(blob, Role::Ca, &format!("{file}, line {line}"))?;
        }
        Ok(())
    }

    fn add(&mut self, blob: &[u8], role: Role, place: &str) -> Result<(), String> {
        for (name, component) in components(blob) {
            match self.holders.get(component) {
                Some(first) if first.blob != blob || first.role != role => {
                    return Err(format!(
                        "{} and {place} share their {name} key; a component key is never reused (ADR-0101)",
                        first.place
                    ));
                }
                Some(_) => {}
                None => {
                    self.holders.insert(
                        component.to_vec(),
                        Holder {
                            blob: blob.to_vec(),
                            role,
                            place: place.to_string(),
                        },
                    );
                }
            }
        }
        Ok(())
    }
}

/// The component keys of a loaded key's blob: Ed25519's one, or the
/// composite's ML-DSA-44 and Ed25519 halves (ADR-0101 §1). The two kinds
/// differ in length, so their bytes cannot collide. A blob that is
/// neither, which no loader produces, has none.
fn components(blob: &[u8]) -> Vec<(&'static str, &[u8])> {
    let mut r = Reader::new(blob);
    let (Ok(algorithm), Ok(key)) = (r.string(KEY_ALGO_BOUND), r.string(composite::PUBLIC_LEN))
    else {
        return Vec::new();
    };
    if algorithm == KEY_ALGORITHM.as_bytes() && key.len() == 32 {
        vec![("Ed25519", key)]
    } else if algorithm == composite::ALGORITHM.as_bytes() && key.len() == composite::PUBLIC_LEN {
        let (mldsa, ed25519) = key.split_at(composite::MLDSA_PUBLIC_LEN);
        vec![("ML-DSA-44", mldsa), ("Ed25519", ed25519)]
    } else {
        Vec::new()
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
/// - a bare key, of either algorithm, is looked up by its blob among
///   every listed account's keys, and the name only among the accounts
///   that list that key. The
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
    if is_bare_key(key_algorithm)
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
/// `SHA256:` fingerprint, the key `parse` built from its bytes, and its
/// 1-indexed line number.
pub(crate) struct KeyLine<K> {
    pub(crate) blob: Vec<u8>,
    pub(crate) fingerprint: String,
    pub(crate) key: K,
    pub(crate) line: usize,
}

/// Whether `key_algorithm` names a bare user key, of either algorithm,
/// rather than a certificate.
fn is_bare_key(key_algorithm: &str) -> bool {
    key_algorithm == KEY_ALGORITHM || key_algorithm == composite::ALGORITHM
}

/// Parses the content of a user key file: the rules and errors of
/// [`AuthorizedKeys::load`].
fn parse_key_file(content: &str, refuse_ed25519: bool) -> Result<Vec<AuthorizedKey>, AuthError> {
    const COMPOSITE: (&str, usize) = (composite::ALGORITHM, composite::PUBLIC_LEN);
    const ED25519: (&str, usize) = (KEY_ALGORITHM, 64);
    let (accepted, expected): (&[_], _) = if refuse_ed25519 {
        (&[COMPOSITE], composite::ALGORITHM)
    } else {
        (&[COMPOSITE, ED25519], USER_KEY_TYPES)
    };
    let lines = parse_key_lines(
        content,
        accepted,
        expected,
        |line_no, algorithm, key_bytes| {
            if algorithm == composite::ALGORITHM {
                // `from_bytes` refuses a key of the wrong length, and an
                // Ed25519 half that is not a curve point or is weak.
                return composite::VerifyingKey::from_bytes(key_bytes)
                    .map(|key| UserKey::Composite(Arc::new(key)))
                    .ok_or_else(|| AuthError::MalformedLine {
                        line: line_no,
                        reason: "invalid ssh-mldsa44-ed25519 key bytes".into(),
                    });
            }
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
            Ok(UserKey::Ed25519(verifying_key))
        },
    )
    .map_err(|e| match e {
        AuthError::UnsupportedKeyType { line, found, .. }
            if refuse_ed25519 && found == KEY_ALGORITHM =>
        {
            AuthError::Ed25519Refused { line }
        }
        e => e,
    })?;
    Ok(lines
        .into_iter()
        .map(|l| AuthorizedKey {
            blob: l.blob,
            fingerprint: l.fingerprint,
            key: l.key,
            line: l.line,
        })
        .collect())
}

/// Reads an `authorized_keys`-format file whole; a read failure is
/// [`AuthError::Io`].
pub(crate) fn read_key_file(path: &Path) -> Result<String, AuthError> {
    std::fs::read_to_string(path).map_err(|e| AuthError::Io(e.to_string()))
}

/// Parses `authorized_keys`-format content whose every key is of one of
/// the `accepted` types, at most that type's bound in bytes, and accepted
/// by `parse`, which gets the line number, the type and the key bytes.
/// `expected` names the accepted types in the error for another. The line
/// rules are shared by `authorized_keys` and `trusted_user_ca_keys`
/// (ADR-0050 §3): `#` comments and empty lines are skipped, an options
/// field fails the load (ADR-0040), and the file must hold a key.
pub(crate) fn parse_key_lines<K>(
    content: &str,
    accepted: &[(&'static str, usize)],
    expected: &'static str,
    parse: impl Fn(usize, &'static str, &[u8]) -> Result<K, AuthError>,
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
        let Some(&(algorithm, key_bound)) = accepted.iter().find(|(a, _)| *a == algo) else {
            return Err(AuthError::UnsupportedKeyType {
                line: line_no,
                found: algo.into(),
                expected,
            });
        };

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

        let key = parse(line_no, algorithm, key_bytes)?;
        let fingerprint = host_key::fingerprint_sha256(&blob);

        keys.push(KeyLine {
            blob,
            fingerprint,
            key,
            line: line_no,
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
    /// `user_key_algorithm`: the algorithm of the key whose possession
    /// was proven, the certified key's for a certificate (ADR-0103).
    pub(crate) key_algorithm: &'static str,
}

/// A key a `publickey` request may authenticate with, once its
/// signature verifies.
pub(crate) struct Candidate {
    pub(crate) key: UserKey,
    pub(crate) authenticated: Authenticated,
}

/// Resolves the key a `publickey` request names: a bare key listed in
/// `authorized_keys`, `ssh-mldsa44-ed25519` or `ssh-ed25519`, or a
/// certificate that a CA in `trusted_user_ca_keys` signed for `user`
/// (ADR-0050, ADR-0100). `None` when neither holds. A bare key is never
/// decoded from the request: the server looks its blob up among the keys
/// it loaded at startup (ADR-0100 §3). A refused certificate leaves a
/// diagnostic record with its fixed reason and no certificate string
/// (ADR-0050 §5).
pub(crate) fn resolve(
    key_algorithm: &str,
    key_blob: &[u8],
    user: &str,
    authorized_keys: &AuthorizedKeys,
    trusted_cas: Option<&TrustedUserCaKeys>,
) -> Option<Candidate> {
    if is_bare_key(key_algorithm) {
        let ak = authorized_keys
            .lookup(key_blob)
            .filter(|ak| ak.key.algorithm() == key_algorithm)?;
        return Some(Candidate {
            key: ak.key.clone(),
            authenticated: Authenticated {
                fingerprint: ak.fingerprint.clone(),
                certificate: None,
                pty_permitted: true,
                account: None,
                key_algorithm: ak.key.algorithm(),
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
            authenticated: Authenticated {
                fingerprint: c.fingerprint,
                certificate: Some(c.identity),
                pty_permitted: c.permit_pty,
                account: None,
                key_algorithm: c.key.algorithm(),
            },
            key: c.key,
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
    /// A field is truncated, over its bound or not UTF-8, the blob's key
    /// type is not the request's algorithm, the nested signature is not
    /// of the key's algorithm, or bytes trail the request (ADR-0100 §1).
    Malformed,
    /// The service is not `ssh-connection`.
    UnexpectedService,
}

/// A well-formed `SSH_MSG_USERAUTH_REQUEST` (RFC 4252 §5, §7).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UserauthRequest<'a> {
    /// A method other than `publickey`, or a `publickey` request for a
    /// key type the server does not accept (ADR-0100 §1, ADR-0102 §2). It
    /// is refused, and the rest of the request is not read.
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
        /// [`composite::ALGORITHM`], [`cert::COMPOSITE_CERT_ALGORITHM`],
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
    /// The raw signature, unwrapped from `string(algorithm) +
    /// string(signature)` (RFC 8709 §6, ADR-0100 §1): Ed25519's, or the
    /// composite's.
    pub(crate) signature: &'a [u8],
}

/// Parses an `SSH_MSG_USERAUTH_REQUEST` payload, checking its fields in
/// wire order, each against its algorithm's bound (ADR-0100 §2). With
/// `refuse_ed25519`, which is `auth.refuse_ed25519_user_keys`, a request
/// for `ssh-ed25519` or its certificate is refused like any unsupported
/// key type (ADR-0102 §2). A pure function, so it can be fuzzed
/// (ADR-0060 §3).
///
/// # Errors
///
/// The [`RequestError`] of the first field that fails.
pub(crate) fn parse_userauth_request(
    payload: &[u8],
    refuse_ed25519: bool,
) -> Result<UserauthRequest<'_>, RequestError> {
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
    let Some(algorithm) = REQUEST_ALGORITHMS
        .iter()
        .find(|a| a.name == key_algorithm && !(refuse_ed25519 && a.key == KEY_ALGORITHM))
    else {
        return Ok(UserauthRequest::Refused { user, method });
    };
    let key_blob = r
        .string(algorithm.blob_bound)
        .map_err(|_| RequestError::Malformed)?;
    // The blob's key type must equal the request's algorithm (ADR-0050
    // §2, ADR-0100 §1).
    if Reader::new(key_blob).string(KEY_ALGO_BOUND) != Ok(algorithm.name.as_bytes()) {
        return Err(RequestError::Malformed);
    }
    // Everything up to, but not including, the signature field.
    let data = &payload[..payload.len() - r.remaining()];

    let signature = if sig_present {
        let signature = r
            .string(algorithm.signature_bound)
            .map_err(|_| RequestError::Malformed)?;
        r.finish().map_err(|_| RequestError::Malformed)?;
        // The nested signature encoding (RFC 4252 §7, RFC 8709 §6):
        //   string(<the key's algorithm>) + string(<raw signature>)
        let mut sig_reader = Reader::new(signature);
        let name = sig_reader
            .string(KEY_ALGO_BOUND)
            .map_err(|_| RequestError::Malformed)?;
        if name != algorithm.key.as_bytes() {
            return Err(RequestError::Malformed);
        }
        let raw = sig_reader
            .string(algorithm.raw_signature_bound)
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

/// Verifies the signature of a `publickey` auth request by `key`.
///
/// For Ed25519, `verify_strict`, not `verify`: the non-strict check
/// accepts signatures under a small-order ("weak") public key that anyone
/// can forge, so a weak key in `authorized_keys` would let any peer
/// authenticate as that user. `verify_strict` rejects weak keys and a
/// non-canonical or small-order `R`. For the composite,
/// [`composite::VerifyingKey::verify`]: both halves must verify, over the
/// same message representative, and its Ed25519 half is checked strictly
/// too (ADR-0100 §3).
///
/// # Errors
///
/// Returns `Err(())` when the signature is invalid (forged, tampered,
/// wrong key, of the wrong length, non-canonical, or under a weak key).
#[must_use]
#[allow(clippy::double_must_use, clippy::result_unit_err)]
pub fn verify_auth_signature(
    session_id: &[u8; 32],
    payload_without_sig: &[u8],
    signature_bytes: &[u8],
    key: &UserKey,
) -> Result<(), ()> {
    let signed = auth_signed_data(session_id, payload_without_sig);
    match key {
        UserKey::Ed25519(verifying_key) => {
            let sig = Signature::from_slice(signature_bytes).map_err(|_| ())?;
            verifying_key.verify_strict(&signed, &sig).map_err(|_| ())
        }
        UserKey::Composite(verifying_key) => verifying_key
            .verify(&signed, signature_bytes)
            .then_some(())
            .ok_or(()),
    }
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

        let keys = AuthorizedKeys::load(&path, false).expect("load");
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
        let keys = AuthorizedKeys::load(&path, false).expect("load");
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
        let err = AuthorizedKeys::load(&path, false).unwrap_err();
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
        let err = AuthorizedKeys::load(&path, false).unwrap_err();
        assert!(matches!(err, AuthError::KeyOptions { line: 2 }));
    }

    #[test]
    fn ecdsa_key_type_is_reported_as_unsupported() {
        // Previously "no key type found"; the key-type shapes sshd
        // recognises now produce the accurate diagnostic.
        let path = temp_authorized_keys("ecdsa-sha2-nistp256 AAAA test\n");
        let err = AuthorizedKeys::load(&path, false).unwrap_err();
        assert!(matches!(
            err,
            AuthError::UnsupportedKeyType { line: 1, ref found, expected: USER_KEY_TYPES } if found == "ecdsa-sha2-nistp256"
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
        let keys = AuthorizedKeys::load(&path, false).expect("load");
        assert_eq!(keys.keys.len(), 2);
        assert!(keys.lookup(&blob1).is_some());
        assert!(keys.lookup(&blob2).is_some());
        assert!(keys.lookup(b"nonexistent").is_none());
    }

    #[test]
    fn reject_rsa_key() {
        let path = temp_authorized_keys("ssh-rsa AAAA nonsense\n");
        let err = AuthorizedKeys::load(&path, false).unwrap_err();
        assert!(matches!(err, AuthError::UnsupportedKeyType { .. }));
    }

    #[test]
    fn reject_malformed_base64() {
        let path = temp_authorized_keys("ssh-ed25519 !!!invalid!!! comment\n");
        let err = AuthorizedKeys::load(&path, false).unwrap_err();
        assert!(matches!(err, AuthError::MalformedLine { .. }));
    }

    #[test]
    fn reject_invalid_blob_structure() {
        let path = temp_authorized_keys("ssh-ed25519 aGVsbG8= comment\n");
        let err = AuthorizedKeys::load(&path, false).unwrap_err();
        assert!(matches!(err, AuthError::MalformedLine { .. }));
    }

    #[test]
    fn reject_small_order_key() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let weak = VerifyingKey::from_bytes(&identity).expect("the identity point decodes");
        let b64 = host_key::base64_encode_nopad(&build_ed25519_blob(&weak));
        let path = temp_authorized_keys(&format!("ssh-ed25519 {b64} weak@host\n"));
        let err = AuthorizedKeys::load(&path, false).unwrap_err();
        assert!(matches!(err, AuthError::MalformedLine { line: 1, .. }));
    }

    #[test]
    fn reject_empty_file() {
        let path = temp_authorized_keys("# just a comment\n");
        let err = AuthorizedKeys::load(&path, false).unwrap_err();
        assert!(matches!(err, AuthError::Empty));
    }

    #[test]
    fn lookup_rejects_unknown_blob() {
        let signing = SigningKey::from_bytes(&[55u8; 32]);
        let blob = build_ed25519_blob(&signing.verifying_key());
        let b64 = host_key::base64_encode_nopad(&blob);
        let path = temp_authorized_keys(&format!("ssh-ed25519 {b64} x\n"));
        let keys = AuthorizedKeys::load(&path, false).expect("load");
        assert!(keys.lookup(b"not-a-real-blob").is_none());
    }

    #[test]
    fn debug_does_not_leak_key_material() {
        let signing = SigningKey::from_bytes(&[66u8; 32]);
        let blob = build_ed25519_blob(&signing.verifying_key());
        let b64 = host_key::base64_encode_nopad(&blob);
        let path = temp_authorized_keys(&format!("ssh-ed25519 {b64} x\n"));
        let keys = AuthorizedKeys::load(&path, false).expect("load");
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

        let result = verify_auth_signature(
            &session_id,
            payload,
            sig.to_bytes().as_ref(),
            &UserKey::Ed25519(verifying),
        );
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

        let result = verify_auth_signature(
            &session_id,
            payload,
            sig.to_bytes().as_ref(),
            &UserKey::Ed25519(other),
        );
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
        assert!(
            verify_auth_signature(&session_id, payload, &forged, &UserKey::Ed25519(weak)).is_err()
        );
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
        let empty =
            AuthorizedKeys::parse_account("# no keys\n\n", false).expect("empty is allowed");
        assert!(empty.is_empty());
        assert!(matches!(
            AuthorizedKeys::parse("", false),
            Err(AuthError::Empty)
        ));
        // Every other rule still holds: an options field fails the load.
        assert!(matches!(
            AuthorizedKeys::parse_account("no-pty ssh-ed25519 AAAA", false),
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
            parse_userauth_request(&w.into_bytes(), false),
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
            parse_userauth_request(&payload, false),
            Ok(UserauthRequest::Refused {
                user: "alice",
                method: AUTH_METHOD
            })
        );
    }

    #[test]
    fn userauth_parser_errors_in_wire_order() {
        assert_eq!(
            parse_userauth_request(&[], false),
            Err(RequestError::NotUserauthRequest)
        );
        let wrong_service = request_head(b"ssh-userauth", AUTH_METHOD.as_bytes()).into_bytes();
        assert_eq!(
            parse_userauth_request(&wrong_service, false),
            Err(RequestError::UnexpectedService)
        );
        let mut probe = publickey_request(KEY_ALGORITHM.as_bytes(), &blob_of(1), None);
        probe.push(0);
        assert_eq!(
            parse_userauth_request(&probe, false),
            Err(RequestError::Malformed)
        );
        let wrong_nested = {
            let mut w = Writer::new();
            w.put_string(b"ssh-mldsa44-ed25519");
            w.put_string(&[0; 64]);
            w.into_bytes()
        };
        let signed = publickey_request(KEY_ALGORITHM.as_bytes(), &blob_of(1), Some(&wrong_nested));
        assert_eq!(
            parse_userauth_request(&signed, false),
            Err(RequestError::Malformed)
        );
    }

    #[test]
    fn userauth_parser_splits_a_signed_request_at_the_signature() {
        let signature = ed25519_signature(&[7; 64]);
        let blob = blob_of(1);
        let payload = publickey_request(KEY_ALGORITHM.as_bytes(), &blob, Some(&signature));
        let unsigned_len = payload.len() - 4 - signature.len();
        assert_eq!(
            parse_userauth_request(&payload, false),
            Ok(UserauthRequest::PublicKey {
                user: "alice",
                key_algorithm: KEY_ALGORITHM,
                key_blob: &blob,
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
            keys: parse_key_file(&content, false).expect("parse"),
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
                    key: UserKey::Ed25519(verifying_key),
                    line: i + 1,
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

    // ---- composite user keys (ADR-0100 to ADR-0103) ----

    fn composite_key(seed: u8) -> composite::SigningKey {
        composite::SigningKey::from_seeds(&[seed; composite::SEEDS_LEN])
    }

    fn composite_blob(seed: u8) -> Vec<u8> {
        let mut w = Writer::new();
        w.put_string(composite::ALGORITHM.as_bytes());
        w.put_string(composite_key(seed).public_key());
        w.into_bytes()
    }

    fn composite_line(blob: &[u8]) -> String {
        format!(
            "ssh-mldsa44-ed25519 {} c\n",
            host_key::base64_encode_nopad(blob)
        )
    }

    fn ed25519_line(seed: u8) -> String {
        format!(
            "ssh-ed25519 {} e\n",
            host_key::base64_encode_nopad(&blob_of(seed))
        )
    }

    fn composite_signature(raw: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.put_string(composite::ALGORITHM.as_bytes());
        w.put_string(raw);
        w.into_bytes()
    }

    /// ADR-0100 §5: both types load from one file, in any order, each
    /// with its line, and the diagnostic counts the `ssh-ed25519` ones.
    #[test]
    fn a_key_file_holds_both_types() {
        let content = format!(
            "{}{}{}",
            ed25519_line(1),
            composite_line(&composite_blob(2)),
            ed25519_line(3)
        );
        let keys = AuthorizedKeys::parse(&content, false).expect("parse");
        assert_eq!(keys.keys.len(), 3);
        let composite = keys.lookup(&composite_blob(2)).expect("listed");
        assert_eq!(composite.key.algorithm(), composite::ALGORITHM);
        assert_eq!(composite.line, 2);
        assert_eq!(
            composite.fingerprint,
            host_key::fingerprint_sha256(&composite_blob(2))
        );
        assert_eq!(keys.lookup(&blob_of(3)).expect("listed").line, 3);
        assert_eq!(keys.ed25519_count(), 2);
        let only_composite =
            AuthorizedKeys::parse(&composite_line(&composite_blob(2)), false).expect("parse");
        assert_eq!(only_composite.ed25519_count(), 0);
    }

    /// ADR-0100 §5: a composite line `from_bytes` refuses fails the load:
    /// a key of the wrong length, or a weak Ed25519 half.
    #[test]
    fn a_refused_composite_line_fails_the_load() {
        let public = composite_key(2).public_key().to_vec();
        let mut weak = public.clone();
        let half = weak.len() - 32;
        weak[half..].fill(0);
        weak[half] = 1;
        for key in [&public[..public.len() - 1], &weak[..]] {
            let mut w = Writer::new();
            w.put_string(composite::ALGORITHM.as_bytes());
            w.put_string(key);
            let content = format!("{}{}", ed25519_line(1), composite_line(&w.into_bytes()));
            assert!(matches!(
                AuthorizedKeys::parse(&content, false),
                Err(AuthError::MalformedLine { line: 2, .. })
            ));
        }
        let mut w = Writer::new();
        w.put_string(composite::ALGORITHM.as_bytes());
        w.put_string(&[public.as_slice(), &[0]].concat());
        assert!(matches!(
            AuthorizedKeys::parse(&composite_line(&w.into_bytes()), false),
            Err(AuthError::MalformedLine { line: 1, .. })
        ));
    }

    /// ADR-0102 §2: with the switch, an `ssh-ed25519` line fails the load,
    /// naming its line and the switch, and a composite-only file loads.
    #[test]
    fn the_switch_refuses_an_ed25519_line() {
        let content = format!("{}{}", composite_line(&composite_blob(2)), ed25519_line(1));
        let err = AuthorizedKeys::parse(&content, true).unwrap_err();
        assert_eq!(err, AuthError::Ed25519Refused { line: 2 });
        assert!(
            err.to_string().contains("auth.refuse_ed25519_user_keys"),
            "{err}"
        );
        assert!(matches!(
            AuthorizedKeys::parse_account(&ed25519_line(1), true),
            Err(AuthError::Ed25519Refused { line: 1 })
        ));
        assert!(AuthorizedKeys::parse(&composite_line(&composite_blob(2)), true).is_ok());
        // Another type keeps its own error, naming the one type accepted.
        assert!(matches!(
            AuthorizedKeys::parse("ssh-rsa AAAA x\n", true),
            Err(AuthError::UnsupportedKeyType {
                expected: "ssh-mldsa44-ed25519",
                ..
            })
        ));
    }

    #[test]
    fn server_sig_algs_follows_the_switch() {
        assert_eq!(server_sig_algs(false), "ssh-mldsa44-ed25519,ssh-ed25519");
        assert_eq!(server_sig_algs(true), "ssh-mldsa44-ed25519");
    }

    /// ADR-0100 §1, §2: the composite request parses at its exact
    /// lengths, and every field over its bound is malformed. A shorter
    /// blob parses and then matches no listed key; a shorter signature
    /// parses and then fails `verify`'s length check.
    #[test]
    fn userauth_parser_bounds_the_composite_fields_exactly() {
        let blob = composite_blob(2);
        assert_eq!(blob.len(), 1371);
        let signature = composite_signature(&[7; composite::SIGNATURE_LEN]);
        assert_eq!(signature.len(), 2511);
        let alg = composite::ALGORITHM.as_bytes();
        assert!(matches!(
            parse_userauth_request(&publickey_request(alg, &blob, Some(&signature)), false),
            Ok(UserauthRequest::PublicKey {
                key_algorithm: composite::ALGORITHM,
                signature: Some(_),
                ..
            })
        ));
        let long_blob = [blob.as_slice(), &[0]].concat();
        assert_eq!(
            parse_userauth_request(&publickey_request(alg, &long_blob, None), false),
            Err(RequestError::Malformed)
        );
        assert!(
            parse_userauth_request(
                &publickey_request(alg, &blob[..blob.len() - 1], None),
                false
            )
            .is_ok()
        );
        let long_raw = composite_signature(&[7; composite::SIGNATURE_LEN + 1]);
        assert_eq!(
            parse_userauth_request(&publickey_request(alg, &blob, Some(&long_raw)), false),
            Err(RequestError::Malformed)
        );
        // One byte past the signature blob's bound, the raw signature in
        // bound: the outer field is what refuses it.
        let long_outer = [signature.as_slice(), &[0]].concat();
        assert_eq!(
            parse_userauth_request(&publickey_request(alg, &blob, Some(&long_outer)), false),
            Err(RequestError::Malformed)
        );
        let short_raw = composite_signature(&[7; composite::SIGNATURE_LEN - 1]);
        assert!(
            parse_userauth_request(&publickey_request(alg, &blob, Some(&short_raw)), false).is_ok()
        );
    }

    /// ADR-0100 §1: the blob's type must be the request's algorithm, and
    /// the signature's name the key's; a break is malformed.
    #[test]
    fn userauth_parser_requires_the_names_to_agree() {
        let alg = composite::ALGORITHM.as_bytes();
        for (algorithm, blob) in [
            (alg, blob_of(1)),
            (KEY_ALGORITHM.as_bytes(), composite_blob(2)),
            (cert::COMPOSITE_CERT_ALGORITHM.as_bytes(), composite_blob(2)),
            (cert::CERT_ALGORITHM.as_bytes(), blob_of(1)),
        ] {
            assert_eq!(
                parse_userauth_request(&publickey_request(algorithm, &blob, None), false),
                Err(RequestError::Malformed),
                "{}",
                String::from_utf8_lossy(algorithm)
            );
        }
        let ed25519_named = ed25519_signature(&[7; 64]);
        assert_eq!(
            parse_userauth_request(
                &publickey_request(alg, &composite_blob(2), Some(&ed25519_named)),
                false
            ),
            Err(RequestError::Malformed)
        );
        let composite_named = composite_signature(&[7; 64]);
        assert_eq!(
            parse_userauth_request(
                &publickey_request(
                    KEY_ALGORITHM.as_bytes(),
                    &blob_of(1),
                    Some(&composite_named)
                ),
                false
            ),
            Err(RequestError::Malformed)
        );
    }

    /// ADR-0102 §2: with the switch, a request for `ssh-ed25519` or its
    /// certificate is refused before the rest is read; the composite
    /// still parses.
    #[test]
    fn the_switch_refuses_ed25519_requests() {
        for algorithm in [KEY_ALGORITHM, cert::CERT_ALGORITHM] {
            let mut w = request_head(b"ssh-connection", AUTH_METHOD.as_bytes());
            w.put_boolean(false);
            w.put_string(algorithm.as_bytes());
            w.put_bytes(b"not a well-formed remainder");
            assert_eq!(
                parse_userauth_request(&w.into_bytes(), true),
                Ok(UserauthRequest::Refused {
                    user: "alice",
                    method: AUTH_METHOD
                })
            );
        }
        let composite =
            publickey_request(composite::ALGORITHM.as_bytes(), &composite_blob(2), None);
        assert!(matches!(
            parse_userauth_request(&composite, true),
            Ok(UserauthRequest::PublicKey { .. })
        ));
    }

    /// ADR-0100 §3: a listed composite key resolves to the key loaded at
    /// startup, and its signature verifies only when both halves do and
    /// it has its exact length.
    #[test]
    fn a_composite_key_resolves_and_verifies() {
        let keys = AuthorizedKeys::parse(
            &format!("{}{}", ed25519_line(1), composite_line(&composite_blob(2))),
            false,
        )
        .expect("parse");
        assert!(
            resolve(
                composite::ALGORITHM,
                &composite_blob(3),
                "alice",
                &keys,
                None
            )
            .is_none()
        );
        // A blob listed under the other algorithm's name does not resolve.
        assert!(resolve(KEY_ALGORITHM, &composite_blob(2), "alice", &keys, None).is_none());
        let candidate = resolve(
            composite::ALGORITHM,
            &composite_blob(2),
            "alice",
            &keys,
            None,
        )
        .expect("listed");
        assert_eq!(candidate.authenticated.key_algorithm, composite::ALGORITHM);
        let ed25519 = resolve(KEY_ALGORITHM, &blob_of(1), "alice", &keys, None).expect("listed");
        assert_eq!(ed25519.authenticated.key_algorithm, KEY_ALGORITHM);

        let session_id = [0x13u8; 32];
        let payload = publickey_request(composite::ALGORITHM.as_bytes(), &composite_blob(2), None);
        let signature = composite_key(2)
            .sign(&auth_signed_data(&session_id, &payload))
            .expect("sign");
        assert_eq!(
            verify_auth_signature(&session_id, &payload, &signature, &candidate.key),
            Ok(())
        );
        let ml_dsa_half = 100;
        let ed25519_half = signature.len() - 1;
        for at in [ml_dsa_half, ed25519_half] {
            let mut tampered = signature.clone();
            tampered[at] ^= 1;
            assert!(
                verify_auth_signature(&session_id, &payload, &tampered, &candidate.key).is_err()
            );
        }
        assert!(
            verify_auth_signature(
                &session_id,
                &payload,
                &signature[..signature.len() - 1],
                &candidate.key
            )
            .is_err()
        );
        // Another key's signature, or one over another session.
        let other = composite_key(3)
            .sign(&auth_signed_data(&session_id, &payload))
            .expect("sign");
        assert!(verify_auth_signature(&session_id, &payload, &other, &candidate.key).is_err());
        assert!(verify_auth_signature(&[0; 32], &payload, &signature, &candidate.key).is_err());
    }

    /// ADR-0100 §3: in account mode a bare composite key the name does
    /// not list is refused before any account is read, as Ed25519 is.
    #[test]
    fn a_bare_composite_key_resolves_only_for_the_accounts_that_list_it() {
        let mut accounts = AccountKeys::default();
        accounts.insert(
            "alice".into(),
            AuthorizedKeys::parse_account(&composite_line(&composite_blob(2)), false)
                .expect("parse"),
        );
        accounts.insert("bob".into(), account_keys(&[3]));
        let resolves = |user: &str, seed: u8| {
            resolve_account(
                composite::ALGORITHM,
                &composite_blob(seed),
                user,
                &accounts,
                None,
            )
            .is_some()
        };
        assert!(resolves("alice", 2));
        assert!(!resolves("bob", 2));
        assert!(!resolves("mallory", 2));
        assert!(!resolves("alice", 4));
    }

    #[test]
    fn user_key_debug_names_only_the_algorithm() {
        let keys =
            AuthorizedKeys::parse(&composite_line(&composite_blob(2)), false).expect("parse");
        let debug = format!("{:?}", keys.keys[0].key);
        assert_eq!(debug, r#"UserKey("ssh-mldsa44-ed25519")"#);
    }

    const HOST_SEEDS: [u8; 64] = [9; 64];

    /// The composite key with `mldsa`'s ML-DSA-44 half and `ed25519`'s
    /// Ed25519 key as its Ed25519 half.
    fn composite_of(mldsa: &composite::SigningKey, ed25519: &[u8]) -> Vec<u8> {
        let mut public = mldsa.public_key().to_vec();
        let half = public.len() - 32;
        public[half..].copy_from_slice(ed25519);
        let mut w = Writer::new();
        w.put_string(composite::ALGORITHM.as_bytes());
        w.put_string(&public);
        w.into_bytes()
    }

    fn ed25519_public(seed: u8) -> [u8; 32] {
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
    }

    /// The host key's halves: its ML-DSA-44 key, then its Ed25519 key.
    fn host_halves() -> (composite::SigningKey, [u8; 32]) {
        let host = composite::SigningKey::from_seeds(&HOST_SEEDS);
        let ed25519: [u8; 32] = host.public_key()[composite::MLDSA_PUBLIC_LEN..]
            .try_into()
            .expect("32 bytes");
        (host, ed25519)
    }

    /// Runs ADR-0101's check over the user key `files`, then the CA file
    /// `cas` when given, and returns the refusal. Every refusal is checked
    /// for the absence of key material: no base64 of any key involved,
    /// no fingerprint.
    fn refusal(files: &[(&str, String)], cas: Option<&str>) -> Option<String> {
        let mut reuse = KeyReuse::new(&HostKey::from_seeds(&HOST_SEEDS));
        let mut lines: Vec<&str> = files.iter().map(|(_, c)| c.as_str()).collect();
        let result = files
            .iter()
            .try_for_each(|(file, content)| {
                reuse.user_keys(file, &AuthorizedKeys::parse(content, false).expect("parse"))
            })
            .and_then(|()| {
                cas.map_or(Ok(()), |content| {
                    reuse.ca_keys(
                        "/etc/ca",
                        &TrustedUserCaKeys::parse(content).expect("parse"),
                    )
                })
            });
        let err = result.err()?;
        lines.extend(cas);
        let host_line = composite_line(&HostKey::from_seeds(&HOST_SEEDS).public_key_blob());
        lines.push(&host_line);
        for line in lines.iter().flat_map(|c| c.lines()) {
            let b64 = line.split(' ').nth(1).expect("base64 field");
            for chunk in b64.as_bytes().chunks(16) {
                let chunk = std::str::from_utf8(chunk).expect("ascii");
                assert!(!err.contains(chunk), "{err}");
            }
        }
        assert!(!err.contains("SHA256:"), "{err}");
        Some(err)
    }

    /// ADR-0101 §1, §2: two different user keys sharing a component are
    /// refused, naming both places and the component.
    #[test]
    fn two_user_keys_sharing_a_component_are_refused() {
        let same_ed25519 = composite_of(&composite_key(2), &ed25519_public(1));
        let shared_line = composite_line(&same_ed25519);

        // An Ed25519 key and a composite one, in one file.
        let err = refusal(
            &[("/k/alice", format!("{}{shared_line}", ed25519_line(1)))],
            None,
        )
        .expect("refused");
        assert_eq!(
            err,
            "/k/alice, line 1 and /k/alice, line 2 share their Ed25519 key; a component key is never reused (ADR-0101)"
        );
        // And in two accounts' files.
        let err = refusal(
            &[
                ("/k/alice", ed25519_line(1)),
                ("/k/bob", format!("{}{shared_line}", ed25519_line(5))),
            ],
            None,
        )
        .expect("refused");
        assert!(
            err.starts_with("/k/alice, line 1 and /k/bob, line 2 share their Ed25519 key"),
            "{err}"
        );

        // Two composite keys that share the Ed25519 half.
        let other_mldsa = composite_line(&composite_of(&composite_key(3), &ed25519_public(1)));
        let err =
            refusal(&[("/k/alice", format!("{shared_line}{other_mldsa}"))], None).expect("refused");
        assert!(
            err.ends_with("share their Ed25519 key; a component key is never reused (ADR-0101)"),
            "{err}"
        );

        // Two composite keys that share the ML-DSA-44 half.
        let err = refusal(
            &[(
                "/k/alice",
                format!("{}{shared_line}", composite_line(&composite_blob(2))),
            )],
            None,
        )
        .expect("refused");
        assert!(
            err.contains("line 1 and /k/alice, line 2 share their ML-DSA-44 key"),
            "{err}"
        );
    }

    /// ADR-0101 §1: a user key identical to the host key or to a CA key
    /// is refused, though its blob is the same, and so is a composite
    /// user key that shares a half with either.
    #[test]
    fn a_user_key_in_another_role_is_refused() {
        let (host_mldsa, host_ed25519) = host_halves();
        let host_blob = HostKey::from_seeds(&HOST_SEEDS).public_key_blob();
        for (user, component) in [
            (composite_line(&host_blob), "ML-DSA-44"),
            (
                composite_line(&composite_of(&host_mldsa, &ed25519_public(1))),
                "ML-DSA-44",
            ),
            (
                composite_line(&composite_of(&composite_key(2), &host_ed25519)),
                "Ed25519",
            ),
        ] {
            let err = refusal(&[("/k/alice", user)], None).expect("refused");
            assert_eq!(
                err,
                format!(
                    "host key and /k/alice, line 1 share their {component} key; a component key is never reused (ADR-0101)"
                )
            );
        }

        let ca = composite_line(&composite_blob(4));
        let ca_mldsa_shared = composite_line(&composite_of(&composite_key(4), &ed25519_public(1)));
        let ca_ed25519 = composite_key(4).public_key()[composite::MLDSA_PUBLIC_LEN..].to_vec();
        let ca_ed25519_shared = composite_line(&composite_of(&composite_key(5), &ca_ed25519));
        for (user, component) in [
            (ca.clone(), "ML-DSA-44"),
            (ca_mldsa_shared, "ML-DSA-44"),
            (ca_ed25519_shared, "Ed25519"),
        ] {
            let err = refusal(&[("/k/alice", user)], Some(&ca)).expect("refused");
            assert_eq!(
                err,
                format!(
                    "/k/alice, line 1 and /etc/ca, line 1 share their {component} key; a component key is never reused (ADR-0101)"
                )
            );
        }

        // A CA whose Ed25519 half is a user's Ed25519 key.
        let ca_over_user = composite_line(&composite_of(&composite_key(4), &ed25519_public(1)));
        let err = refusal(&[("/k/alice", ed25519_line(1))], Some(&ca_over_user)).expect("refused");
        assert!(err.contains("share their Ed25519 key"), "{err}");

        // A CA that is the host key.
        let err = refusal(&[], Some(&composite_line(&host_blob))).expect("refused");
        assert_eq!(
            err,
            "host key and /etc/ca, line 1 share their ML-DSA-44 key; a component key is never reused (ADR-0101)"
        );
    }

    /// ADR-0101 §1: one key listed twice is one key: the same Ed25519 or
    /// composite key in two accounts' files, or twice in one, and a CA
    /// listed twice.
    #[test]
    fn one_key_listed_twice_is_not_reuse() {
        let both = format!("{}{}", ed25519_line(1), composite_line(&composite_blob(2)));
        let ca = composite_line(&composite_blob(4));
        assert_eq!(
            refusal(
                &[
                    ("/k/alice", both.clone()),
                    ("/k/bob", both.clone()),
                    ("/k/carol", format!("{both}{both}")),
                ],
                Some(&format!("{ca}{ca}")),
            ),
            None
        );
    }
}
