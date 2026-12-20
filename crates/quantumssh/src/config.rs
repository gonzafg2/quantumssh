//! Configuration loading (RFC-0010, ADR-0029): TOML schema v1 and the
//! `StrictModes` startup checks.
//!
//! The file is operator-trusted, read once in the synchronous startup
//! path (ADR-0022), never on the pre-auth surface. Everything here
//! fails closed: unknown keys and sections are `deny_unknown_fields`
//! errors from the deserializer — the attribute sits on the root
//! struct too, because only root coverage rejects an unknown *section*
//! (a premature `[limits]` must refuse to start, not be ignored) — a
//! `schema_version` the binary does not know refuses to start, and a
//! trusted file that fails a permission predicate is never read.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use quantumssh_core::account::directory_violation;
use serde::Deserialize;

/// Startup configuration failures, classified by the ADR-0029 values.
/// The `server.config_error` event carries [`ConfigError::class`] and
/// [`ConfigError::detail`] as separate fields (RFC-0014 §3); `Display`
/// renders `class: detail` for people.
#[derive(Debug)]
pub enum ConfigError {
    /// A check or read could not run at all: missing file, unreadable
    /// path component, dangling symlink (`file_unavailable`).
    FileUnavailable(String),
    /// The TOML failed against schema v1: unknown key or section, type
    /// mismatch, missing `schema_version` (`schema_error`).
    SchemaError(String),
    /// `schema_version` outside the accepted set (`version_unsupported`).
    VersionUnsupported(String),
    /// A `StrictModes` predicate failed (`insecure_permissions`).
    InsecurePermissions(String),
    /// An account-mode rule beyond the deserializer failed
    /// (`account_mode`, ADR-0070 §3).
    AccountMode(String),
}

impl ConfigError {
    /// The `server.config_error` `class` (RFC-0014 §4).
    pub const fn class(&self) -> &'static str {
        match self {
            Self::FileUnavailable(_) => "file_unavailable",
            Self::SchemaError(_) => "schema_error",
            Self::VersionUnsupported(_) => "version_unsupported",
            Self::InsecurePermissions(_) => "insecure_permissions",
            Self::AccountMode(_) => "account_mode",
        }
    }

    /// The `server.config_error` `error`: the detail, naming the file
    /// and the predicate (RFC-0010).
    pub fn detail(&self) -> &str {
        match self {
            Self::FileUnavailable(d)
            | Self::SchemaError(d)
            | Self::VersionUnsupported(d)
            | Self::InsecurePermissions(d)
            | Self::AccountMode(d) => d,
        }
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FileUnavailable(d) => write!(f, "file_unavailable: {d}"),
            Self::SchemaError(d) => write!(f, "schema_error: {d}"),
            Self::VersionUnsupported(d) => write!(f, "version_unsupported: {d}"),
            Self::InsecurePermissions(d) => write!(f, "insecure_permissions: {d}"),
            Self::AccountMode(d) => write!(f, "account_mode: {d}"),
        }
    }
}

/// Log output format (ADR-0024). Defined here so `[logging] format`
/// deserializes straight into it: an invalid value is a `schema_error`
/// from the deserializer, carrying line/column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Structured JSON — the shipping default when stderr is not a TTY.
    Json,
    /// Human-readable — the interactive-development default.
    Human,
}

/// Schema v1 root (ADR-0029).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    /// Mandatory from v1 (RFC-0010): the compatibility gate.
    pub schema_version: u32,
    /// `[server]` — listener and handshake budget.
    #[serde(default)]
    pub server: ServerSection,
    /// `[auth]` — the trust files.
    #[serde(default)]
    pub auth: AuthSection,
    /// `[logging]` — output format.
    #[serde(default)]
    pub logging: LoggingSection,
    /// `[limits]` — admission control (ADR-0028).
    #[serde(default)]
    pub limits: LimitsSection,
    /// `[[account]]` — the listed accounts; their presence selects account
    /// mode (RFC-0019 §1, ADR-0070).
    pub account: Option<Vec<AccountEntry>>,
}

/// One `[[account]]` entry (ADR-0070 §1).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountEntry {
    /// The account's name, under ADR-0070 §2's rule.
    pub name: String,
    /// The account's key file; may hold no key (RFC-0019 §5).
    pub authorized_keys: Option<String>,
}

impl ConfigFile {
    /// ADR-0070 §3's account-mode rules that need only the file. The
    /// rules that read `/etc/passwd`, the platform or the starting UID run
    /// where those are known.
    ///
    /// # Errors
    ///
    /// [`ConfigError::AccountMode`] naming the entry and the rule.
    pub fn check_accounts(&self) -> Result<(), ConfigError> {
        let Some(accounts) = &self.account else {
            return Ok(());
        };
        if accounts.is_empty() {
            return Err(ConfigError::AccountMode(
                "account: an empty list selects no account; remove it for service-account mode"
                    .to_string(),
            ));
        }
        for (i, entry) in accounts.iter().enumerate() {
            let here = format!("account #{} ({:?})", i + 1, entry.name);
            if !quantumssh_core::account::valid_name(&entry.name) {
                return Err(ConfigError::AccountMode(format!(
                    "{here}: not a valid account name (RFC-0019 §3)"
                )));
            }
            if let Some(first) = accounts[..i].iter().position(|e| e.name == entry.name) {
                return Err(ConfigError::AccountMode(format!(
                    "{here}: listed twice, first as account #{}",
                    first + 1
                )));
            }
            if entry.authorized_keys.is_none() && self.auth.trusted_user_ca_keys.is_none() {
                return Err(ConfigError::AccountMode(format!(
                    "{here}: no authorized_keys and no trusted_user_ca_keys, so nothing could log in to it"
                )));
            }
        }
        if self.auth.authorized_keys.is_some() {
            return Err(ConfigError::AccountMode(
                "auth.authorized_keys: not allowed in account mode; each [[account]] names its own key file"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// `[server]`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    /// Address to bind.
    pub listen: Option<SocketAddr>,
    /// Ed25519 host key path (openssh-key-v1, unencrypted).
    pub host_key: Option<String>,
    /// Handshake budget in integer seconds (ADR-0029: no
    /// duration-string grammar).
    pub handshake_timeout: Option<u64>,
    /// Graceful-shutdown drain deadline in integer seconds
    /// (ADR-0028; default 30).
    pub drain_timeout: Option<u64>,
}

/// `[auth]`.
// The field names are the file's keys (RFC-0010, ADR-0102 §1).
#[allow(clippy::struct_field_names)]
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSection {
    /// `authorized_keys` path.
    pub authorized_keys: Option<String>,
    /// CA keys for user certificates (ADR-0050 §3); unset accepts no
    /// certificate. File-only: no flag sets it (RFC-0010).
    pub trusted_user_ca_keys: Option<String>,
    /// Refuse `ssh-ed25519` user keys and certificates (ADR-0102); unset
    /// is `false`. File-only: no flag sets it (RFC-0010).
    pub refuse_ed25519_user_keys: Option<bool>,
}

/// `[logging]`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingSection {
    /// `"json"` or `"human"`.
    pub format: Option<LogFormat>,
}

/// `[limits]` — the ADR-0028 admission caps and per-source rate limit.
/// Key names match the structured `limit` field on
/// `connection.refused`, so the event points at the knob.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSection {
    /// Global concurrent-connection cap (default 256).
    pub max_connections: Option<usize>,
    /// Total half-open (pre-auth) cap (default 100).
    pub max_half_open: Option<usize>,
    /// Per-source half-open cap (default 10; IPv4 per address, IPv6
    /// per /64).
    pub max_per_source: Option<usize>,
    /// Per-source token-bucket refill, tokens per second (default 1).
    pub accept_rate: Option<u32>,
    /// Per-source token-bucket burst capacity (default 10).
    pub accept_burst: Option<u32>,
}

/// The `schema_version` values this binary understands (ADR-0029: the
/// set widens only with a documented compatibility rule).
const SUPPORTED_SCHEMA_VERSIONS: [u32; 1] = [1];

/// One line: the deserializer's message and, when it has a span, the
/// 1-based line and column of the span's start. `toml`'s `Display` adds a
/// multi-line excerpt of the file, which is left out (ADR-0044 §3).
fn schema_detail(e: &toml::de::Error, text: &str) -> String {
    let message = e.message().trim_end().replace('\n', " ");
    let Some(start) = e.span().map(|s| s.start.min(text.len())) else {
        return message;
    };
    let before = text.get(..start).unwrap_or(text);
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
    format!("{message} at line {line} column {column}")
}

/// Parses schema v1, fail-closed. `origin` names the source in errors.
pub fn parse(text: &str, origin: &str) -> Result<ConfigFile, ConfigError> {
    let file: ConfigFile = toml::from_str(text)
        .map_err(|e| ConfigError::SchemaError(format!("{origin}: {}", schema_detail(&e, text))))?;
    if !SUPPORTED_SCHEMA_VERSIONS.contains(&file.schema_version) {
        // "Newer" only when it is: a version below or between the
        // supported ones is not one to upgrade for (RFC-0016 §5).
        let why = if SUPPORTED_SCHEMA_VERSIONS
            .iter()
            .all(|&v| file.schema_version > v)
        {
            "is newer than this binary understands"
        } else {
            "is not a version this binary understands"
        };
        let supported = SUPPORTED_SCHEMA_VERSIONS.map(|v| v.to_string()).join(", ");
        return Err(ConfigError::VersionUnsupported(format!(
            "{origin}: schema_version {} {why} (supported: {supported})",
            file.schema_version
        )));
    }
    // The RFC-0016 §1 ranges, fail-closed. At least 1: a zero cap refuses
    // everything, a zero rate never refills, a zero deadline cannot bound
    // anything. At most 2^63 - 1, TOML's largest integer: `toml` reads a
    // larger one into a `u64` or `usize` field, which the format does not
    // allow. The `u32` keys stop below that in the deserializer.
    let widen = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    let max = i64::MAX.unsigned_abs();
    let integers = [
        (file.server.handshake_timeout, "server.handshake_timeout"),
        (file.server.drain_timeout, "server.drain_timeout"),
        (
            file.limits.max_connections.map(widen),
            "limits.max_connections",
        ),
        (file.limits.max_half_open.map(widen), "limits.max_half_open"),
        (
            file.limits.max_per_source.map(widen),
            "limits.max_per_source",
        ),
        (file.limits.accept_rate.map(u64::from), "limits.accept_rate"),
        (
            file.limits.accept_burst.map(u64::from),
            "limits.accept_burst",
        ),
    ];
    for (value, key) in integers {
        match value {
            Some(0) => {
                return Err(ConfigError::SchemaError(format!(
                    "{origin}: {key} must be at least 1"
                )));
            }
            Some(v) if v > max => {
                return Err(ConfigError::SchemaError(format!(
                    "{origin}: {key} must be at most {max}"
                )));
            }
            _ => {}
        }
    }
    Ok(file)
}

/// Reads and parses the config file. The `StrictModes` check on the file
/// itself ([`check_trusted_file`]) must run before this.
pub fn load(path: &Path) -> Result<ConfigFile, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        ConfigError::FileUnavailable(format!("{}: cannot read: {e}", path.display()))
    })?;
    parse(&text, &path.display().to_string())
}

/// How a trusted file is checked (ADR-0029): every trusted input gets
/// the integrity predicates; a `Secret` (the private host key) must
/// additionally not be group/world-readable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedClass {
    /// Config file, `authorized_keys`, `trusted_user_ca_keys`: integrity
    /// only.
    Input,
    /// The private host key: integrity plus confidentiality.
    Secret,
}

/// Group- or world-writable bits.
const WRITE_OTHERS: u32 = 0o022;
/// Group- or world-readable bits.
const READ_OTHERS: u32 = 0o044;

/// The file-level predicates, pure so they are exhaustively testable.
/// Returns the offending predicate, or `None` when the file passes.
fn file_violation(mode: u32, owner: u32, process_uid: u32, class: TrustedClass) -> Option<String> {
    if mode & WRITE_OTHERS != 0 {
        return Some(format!("group/world-writable (mode {:04o})", mode & 0o7777));
    }
    if owner != 0 && owner != process_uid {
        return Some(format!(
            "owned by uid {owner}, not root or the process uid {process_uid}"
        ));
    }
    if class == TrustedClass::Secret && mode & READ_OTHERS != 0 {
        return Some(format!(
            "group/world-readable private key (mode {:04o})",
            mode & 0o7777
        ));
    }
    None
}

/// The mode predicates [`file_violation`] applies to a private key,
/// without the ownership one: `keygen` checks the private file it creates
/// with them, and does not know which uid the server will run as
/// (ADR-0091). Owner 0 passes the ownership predicate.
pub fn secret_mode_violation(mode: u32) -> Option<String> {
    file_violation(mode, 0, 0, TrustedClass::Secret)
}

/// What the `StrictModes` check and `keygen` say of a file or directory on
/// a volume that ignores ownership (ADR-0095).
pub const IGNORES_OWNERSHIP: &str =
    "on a volume that ignores ownership (MNT_IGNORE_OWNERSHIP), which does not enforce owners";

/// `MNT_IGNORE_OWNERSHIP` in macOS's `<sys/mount.h>`: "VFS will ignore
/// ownership information on filesystem objects". rustix does not export it.
#[cfg(target_os = "macos")]
const MNT_IGNORE_OWNERSHIP: u32 = 0x0020_0000;

/// The volume predicate (ADR-0095), pure so it is testable: whether a
/// volume's `statfs` flags say it ignores ownership. On such a volume
/// `stat` reports to any user but root the caller, or the user who
/// attached the disk image, as every file's owner, not the owner stored
/// on the volume (hdiutil(1), "PERMISSIONS VS. OWNERS"), so the owner
/// predicates cannot tell who else can read or change a file there.
#[cfg(target_os = "macos")]
pub const fn ignores_ownership(flags: u32) -> bool {
    flags & MNT_IGNORE_OWNERSHIP != 0
}

/// [`ignores_ownership`] for the volume that holds `path`.
#[cfg(target_os = "macos")]
fn volume_ignores_ownership(path: &Path) -> Result<bool, ConfigError> {
    rustix::fs::statfs(path)
        .map(|st| ignores_ownership(st.f_flags))
        .map_err(|e| {
            ConfigError::FileUnavailable(format!("{}: cannot statfs: {e}", path.display()))
        })
}

/// The full `StrictModes` check (ADR-0029): canonicalise first — a
/// lexical walk over a symlink's ancestors would check the wrong
/// directories — then apply the file predicates to the canonical file
/// and check every directory on the way, as resolved and as given
/// (ADR-0092). Returns the canonical path so the caller reads the file
/// that was checked, not the pre-resolution name (a symlink retargeted
/// after the check would otherwise redirect the read). Stat-based and
/// best-effort against the residual stat-to-open race, matching OpenSSH
/// `secure_filename()`.
pub fn check_trusted_file(path: &Path, class: TrustedClass) -> Result<PathBuf, ConfigError> {
    let canon = std::fs::canonicalize(path).map_err(|e| {
        ConfigError::FileUnavailable(format!("{}: cannot canonicalise: {e}", path.display()))
    })?;
    let process_uid = rustix::process::geteuid().as_raw();
    let st = stat_or_unavailable(&canon)?;
    // A secret is read into a buffer sized from its length, so that the
    // read frees no unerased copy; only a regular file's length says how
    // much there is to read (ADR-0093).
    if class == TrustedClass::Secret
        && rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile
    {
        return Err(ConfigError::InsecurePermissions(format!(
            "{}: not a regular file",
            canon.display()
        )));
    }
    if let Some(violation) = file_violation(mode_of(&st), st.st_uid, process_uid, class) {
        return Err(ConfigError::InsecurePermissions(format!(
            "{}: {violation}",
            canon.display()
        )));
    }
    // On a volume that ignores ownership, the owner the predicates above
    // read is not enforced (ADR-0095).
    #[cfg(target_os = "macos")]
    if volume_ignores_ownership(&canon)? {
        return Err(ConfigError::InsecurePermissions(format!(
            "{}: {IGNORES_OWNERSHIP}",
            canon.display()
        )));
    }
    check_directories(path, &canon, process_uid)?;
    Ok(canon)
}

/// Applies [`directory_violation`] for `uid`, and on macOS the volume
/// predicate (ADR-0095), to every ancestor of the
/// canonical path `canon` (ADR-0029, ADR-0092 §1), then to every
/// directory that resolving `given` goes through ([`lookup_dirs`],
/// ADR-0092 §2). Also `keygen`'s check of the directories above the one
/// it writes into (ADR-0058 §3).
pub fn check_directories(given: &Path, canon: &Path, uid: u32) -> Result<(), ConfigError> {
    let check = |path: &Path, dir: &Path| {
        let st = stat_or_unavailable(dir)?;
        let refused = |violation: &str| {
            Err(ConfigError::InsecurePermissions(format!(
                "{}: ancestor directory {} is {violation}",
                path.display(),
                dir.display()
            )))
        };
        if let Some(violation) = directory_violation(mode_of(&st), st.st_uid, uid) {
            return refused(&violation);
        }
        #[cfg(target_os = "macos")]
        if volume_ignores_ownership(dir)? {
            return refused(IGNORES_OWNERSHIP);
        }
        Ok(())
    };
    for dir in canon.ancestors().skip(1) {
        check(canon, dir)?;
    }
    let mut dirs = Vec::new();
    lookup_dirs(given, &mut 0, &mut dirs)?;
    dirs.iter().try_for_each(|dir| check(given, dir))
}

/// The most symlinks [`lookup_dirs`] follows: Linux's `MAXSYMLINKS`.
const MAX_SYMLINKS: u32 = 40;

/// Pushes onto `dirs` every directory that resolving `path` goes through
/// (ADR-0092 §2): the directory holding each prefix of `path`, made
/// absolute without resolving symlinks, and, for each prefix that is a
/// symlink, the same for its target, read from the symlink's own
/// directory. A directory is named as the walk reaches it, possibly
/// through a symlink, which `stat` follows to the directory itself.
fn lookup_dirs(path: &Path, links: &mut u32, dirs: &mut Vec<PathBuf>) -> Result<(), ConfigError> {
    let failed = |at: &Path, what: &str, e: std::io::Error| {
        ConfigError::FileUnavailable(format!("{}: cannot {what}: {e}", at.display()))
    };
    let absolute = std::path::absolute(path).map_err(|e| failed(path, "make absolute", e))?;
    for prefix in absolute.ancestors() {
        let Some(dir) = prefix.parent() else {
            continue;
        };
        dirs.push(dir.to_path_buf());
        let meta = std::fs::symlink_metadata(prefix).map_err(|e| failed(prefix, "stat", e))?;
        if !meta.is_symlink() {
            continue;
        }
        *links += 1;
        if *links > MAX_SYMLINKS {
            return Err(ConfigError::FileUnavailable(format!(
                "{}: more than {MAX_SYMLINKS} symlinks",
                path.display()
            )));
        }
        let target = std::fs::read_link(prefix).map_err(|e| failed(prefix, "read link", e))?;
        let from = std::fs::canonicalize(dir).map_err(|e| failed(dir, "canonicalise", e))?;
        lookup_dirs(&from.join(target), links, dirs)?;
    }
    Ok(())
}

fn stat_or_unavailable(path: &Path) -> Result<rustix::fs::Stat, ConfigError> {
    rustix::fs::stat(path)
        .map_err(|e| ConfigError::FileUnavailable(format!("{}: cannot stat: {e}", path.display())))
}

pub fn mode_of(st: &rustix::fs::Stat) -> u32 {
    // `st_mode` is u16 on the libc (macOS) backend and u32 on
    // linux_raw; the conversion is identity on the latter.
    #[allow(clippy::useless_conversion)]
    u32::from(st.st_mode)
}

#[cfg(test)]
pub mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use super::*;

    // ---- schema ----

    fn rules_of(body: &str) -> Result<(), ConfigError> {
        parse(&format!("schema_version = 1\n{body}"), "test").and_then(|f| f.check_accounts())
    }

    fn mode_error(body: &str) -> String {
        let Err(ConfigError::AccountMode(d)) = rules_of(body) else {
            panic!("{body}: not refused as account_mode");
        };
        d
    }

    #[test]
    fn the_account_grammar_parses() {
        let file = parse(
            "schema_version = 1\n[[account]]\nname = \"alice\"\nauthorized_keys = \"/k/alice\"\n[[account]]\nname = \"deploy\"\nauthorized_keys = \"/k/deploy\"\n",
            "test",
        )
        .unwrap();
        assert!(file.account.is_some());
        let names: Vec<&str> = file
            .account
            .as_ref()
            .unwrap()
            .iter()
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(names, ["alice", "deploy"]);
        assert!(file.check_accounts().is_ok());
        assert!(
            parse(
                "schema_version = 1
",
                "test"
            )
            .unwrap()
            .account
            .is_none()
        );
    }

    #[test]
    fn deserializer_errors_stay_schema_errors() {
        for body in [
            "[[account]]\nname = \"alice\"\nshell = \"/bin/sh\"",
            "[[account]]\nauthorized_keys = \"/k\"",
            "[[account]]\nname = 5",
            "account = \"alice\"",
        ] {
            assert!(
                matches!(rules_of(body), Err(ConfigError::SchemaError(_))),
                "{body}"
            );
        }
    }

    /// ADR-0102 §1: a boolean, and any other type is a schema error.
    #[test]
    fn refuse_ed25519_user_keys_is_a_boolean() {
        for body in [
            "[auth]\nrefuse_ed25519_user_keys = \"true\"",
            "[auth]\nrefuse_ed25519_user_keys = 1",
        ] {
            assert!(
                matches!(rules_of(body), Err(ConfigError::SchemaError(_))),
                "{body}"
            );
        }
        assert!(rules_of("[auth]\nrefuse_ed25519_user_keys = false").is_ok());
    }

    #[test]
    fn account_mode_rules_name_the_entry() {
        assert_eq!(
            mode_error("account = []"),
            "account: an empty list selects no account; remove it for service-account mode"
        );
        assert_eq!(
            mode_error("[[account]]\nname = \"Al ice\"\nauthorized_keys = \"/k\""),
            "account #1 (\"Al ice\"): not a valid account name (RFC-0019 §3)"
        );
        assert_eq!(
            mode_error(
                "[[account]]\nname = \"alice\"\nauthorized_keys = \"/k\"\n[[account]]\nname = \"bob\"\nauthorized_keys = \"/k\"\n[[account]]\nname = \"alice\"\nauthorized_keys = \"/k\""
            ),
            "account #3 (\"alice\"): listed twice, first as account #1"
        );
        assert_eq!(
            mode_error("[[account]]\nname = \"deploy\""),
            "account #1 (\"deploy\"): no authorized_keys and no trusted_user_ca_keys, so nothing could log in to it"
        );
        assert!(
            rules_of("[auth]\ntrusted_user_ca_keys = \"/ca\"\n[[account]]\nname = \"deploy\"")
                .is_ok()
        );
        assert_eq!(
            mode_error(
                "[auth]\nauthorized_keys = \"/ak\"\n[[account]]\nname = \"alice\"\nauthorized_keys = \"/k\""
            ),
            "auth.authorized_keys: not allowed in account mode; each [[account]] names its own key file"
        );
        assert_eq!(
            ConfigError::AccountMode(String::new()).class(),
            "account_mode"
        );
    }

    #[test]
    fn parses_full_valid_config() {
        let file = parse(
            r#"
schema_version = 1
[server]
listen = "0.0.0.0:2222"
host_key = "/etc/quantumssh/hostkey"
handshake_timeout = 10
[auth]
authorized_keys = "/etc/quantumssh/authorized_keys"
trusted_user_ca_keys = "/etc/quantumssh/trusted_user_ca_keys"
refuse_ed25519_user_keys = true
[logging]
format = "human"
"#,
            "test",
        )
        .expect("valid config");
        assert_eq!(file.schema_version, 1);
        assert_eq!(file.auth.refuse_ed25519_user_keys, Some(true));
        assert_eq!(
            file.auth.trusted_user_ca_keys.as_deref(),
            Some("/etc/quantumssh/trusted_user_ca_keys")
        );
        assert_eq!(file.server.listen, Some("0.0.0.0:2222".parse().unwrap()));
        assert_eq!(file.server.handshake_timeout, Some(10));
        assert_eq!(file.logging.format, Some(LogFormat::Human));
    }

    #[test]
    fn minimal_config_defaults_every_section() {
        let file = parse("schema_version = 1", "test").expect("minimal config");
        assert!(file.server.listen.is_none());
        assert!(file.auth.authorized_keys.is_none());
        assert!(file.auth.trusted_user_ca_keys.is_none());
        assert!(file.auth.refuse_ed25519_user_keys.is_none());
        assert!(file.logging.format.is_none());
    }

    #[test]
    fn unknown_root_section_is_schema_error() {
        // The fail-closed guarantee for deferred sections (ADR-0029):
        // a premature [session] refuses to start, never boots ignored.
        // ([limits] graduated with the ADR-0028 implementation.)
        let err = parse("schema_version = 1\n[session]\naccept_env = []", "test").unwrap_err();
        assert!(matches!(err, ConfigError::SchemaError(_)), "{err}");
    }

    #[test]
    fn limits_section_parses_with_partial_keys() {
        let file = parse(
            "schema_version = 1\n[limits]\nmax_per_source = 4\naccept_burst = 20",
            "test",
        )
        .expect("limits config");
        assert_eq!(file.limits.max_per_source, Some(4));
        assert_eq!(file.limits.accept_burst, Some(20));
        assert!(file.limits.max_connections.is_none());
    }

    #[test]
    fn zero_limit_keys_are_schema_errors() {
        for snippet in [
            "[limits]\nmax_connections = 0",
            "[limits]\nmax_half_open = 0",
            "[limits]\nmax_per_source = 0",
            "[limits]\naccept_rate = 0",
            "[limits]\naccept_burst = 0",
            "[server]\ndrain_timeout = 0",
        ] {
            let err = parse(&format!("schema_version = 1\n{snippet}"), "test").unwrap_err();
            assert!(
                matches!(err, ConfigError::SchemaError(_)),
                "{snippet}: {err}"
            );
        }
    }

    #[test]
    fn unknown_key_in_section_is_schema_error() {
        let err = parse("schema_version = 1\n[server]\nport = 22", "test").unwrap_err();
        assert!(matches!(err, ConfigError::SchemaError(_)), "{err}");
    }

    /// One line, naming the origin, line and column, with no excerpt of
    /// the file (ADR-0044 §3).
    #[test]
    fn schema_error_is_one_line_with_line_and_column() {
        let err = parse("schema_version = 1\n[server]\nport = 22\n", "test").unwrap_err();
        let ConfigError::SchemaError(detail) = &err else {
            panic!("{err}");
        };
        assert!(!detail.contains('\n'), "{detail}");
        assert!(detail.starts_with("test: "), "{detail}");
        assert!(detail.ends_with(" at line 3 column 1"), "{detail}");
    }

    /// The parser's recursion limit stays in force: `toml`'s `unbounded`
    /// feature is off (ADR-0044 §1).
    #[test]
    fn deep_nesting_is_a_schema_error() {
        let text = format!("a = {}1{}", "[".repeat(1000), "]".repeat(1000));
        let err = parse(&text, "test").unwrap_err();
        assert!(matches!(err, ConfigError::SchemaError(_)), "{err}");
    }

    #[test]
    fn type_mismatch_is_schema_error() {
        let err = parse(
            "schema_version = 1\n[server]\nhandshake_timeout = \"30s\"",
            "test",
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::SchemaError(_)), "{err}");
    }

    #[test]
    fn missing_schema_version_is_schema_error() {
        let err = parse("[server]\nhandshake_timeout = 30", "test").unwrap_err();
        assert!(matches!(err, ConfigError::SchemaError(_)), "{err}");
    }

    #[test]
    fn newer_schema_version_refuses_to_start() {
        let err = parse("schema_version = 2", "test").unwrap_err();
        assert!(matches!(err, ConfigError::VersionUnsupported(_)), "{err}");
        assert_eq!(
            err.detail(),
            "test: schema_version 2 is newer than this binary understands (supported: 1)"
        );
    }

    #[test]
    fn an_older_unknown_schema_version_is_not_called_newer() {
        let err = parse("schema_version = 0", "test").unwrap_err();
        assert!(matches!(err, ConfigError::VersionUnsupported(_)), "{err}");
        assert_eq!(
            err.detail(),
            "test: schema_version 0 is not a version this binary understands (supported: 1)"
        );
    }

    /// The RFC-0016 §1 key set: a file setting every version-1 key
    /// parses, so renaming or removing one fails here.
    #[test]
    fn every_version_1_key_parses() {
        let file = parse(
            r#"
schema_version = 1
[server]
listen = "[::1]:2222"
host_key = "/etc/quantumssh/hostkey"
handshake_timeout = 10
drain_timeout = 20
[auth]
authorized_keys = "/etc/quantumssh/authorized_keys"
trusted_user_ca_keys = "/etc/quantumssh/trusted_user_ca_keys"
[logging]
format = "json"
[limits]
max_connections = 1
max_half_open = 2
max_per_source = 3
accept_rate = 4
accept_burst = 5
"#,
            "test",
        )
        .expect("every version-1 key");
        assert_eq!(file.server.listen, Some("[::1]:2222".parse().unwrap()));
        assert_eq!(
            file.server.host_key.as_deref(),
            Some("/etc/quantumssh/hostkey")
        );
        assert_eq!(file.server.handshake_timeout, Some(10));
        assert_eq!(file.server.drain_timeout, Some(20));
        assert_eq!(
            file.auth.authorized_keys.as_deref(),
            Some("/etc/quantumssh/authorized_keys")
        );
        assert_eq!(
            file.auth.trusted_user_ca_keys.as_deref(),
            Some("/etc/quantumssh/trusted_user_ca_keys")
        );
        assert_eq!(file.logging.format, Some(LogFormat::Json));
        assert_eq!(file.limits.max_connections, Some(1));
        assert_eq!(file.limits.max_half_open, Some(2));
        assert_eq!(file.limits.max_per_source, Some(3));
        assert_eq!(file.limits.accept_rate, Some(4));
        assert_eq!(file.limits.accept_burst, Some(5));
    }

    /// RFC-0016 §1's ranges: each integer key takes 1 and its maximum,
    /// and refuses 0, a negative value and one past the maximum.
    #[test]
    fn version_1_ranges_take_their_ends_and_refuse_past_them() {
        // TOML integers are 64-bit signed, so no key exceeds i64::MAX.
        let i64_max = i128::from(i64::MAX);
        let usize_max = i128::try_from(usize::MAX).map_or(i64_max, |m| m.min(i64_max));
        let u32_max = i128::from(u32::MAX);
        for (section, key, max) in [
            ("server", "handshake_timeout", i64_max),
            ("server", "drain_timeout", i64_max),
            ("limits", "max_connections", usize_max),
            ("limits", "max_half_open", usize_max),
            ("limits", "max_per_source", usize_max),
            ("limits", "accept_rate", u32_max),
            ("limits", "accept_burst", u32_max),
        ] {
            let text = |value: i128| format!("schema_version = 1\n[{section}]\n{key} = {value}");
            for value in [1, max] {
                if let Err(err) = parse(&text(value), "test") {
                    panic!("{section}.{key} = {value}: {err}");
                }
            }
            for value in [0, -1, max + 1] {
                let err = parse(&text(value), "test").unwrap_err();
                assert!(
                    matches!(err, ConfigError::SchemaError(_)),
                    "{section}.{key} = {value}: {err}"
                );
            }
        }
    }

    #[test]
    fn zero_handshake_timeout_is_schema_error() {
        let err = parse(
            "schema_version = 1\n[server]\nhandshake_timeout = 0",
            "test",
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::SchemaError(_)), "{err}");
    }

    #[test]
    fn invalid_log_format_is_schema_error() {
        let err = parse("schema_version = 1\n[logging]\nformat = \"xml\"", "test").unwrap_err();
        assert!(matches!(err, ConfigError::SchemaError(_)), "{err}");
    }

    #[test]
    fn invalid_listen_address_is_schema_error() {
        let err = parse("schema_version = 1\n[server]\nlisten = \"nope\"", "test").unwrap_err();
        assert!(matches!(err, ConfigError::SchemaError(_)), "{err}");
    }

    // ---- pure predicates ----

    const UID: u32 = 1000;

    #[test]
    fn input_owner_modes_pass() {
        for mode in [0o600, 0o644, 0o640, 0o400] {
            assert_eq!(file_violation(mode, UID, UID, TrustedClass::Input), None);
        }
    }

    #[test]
    fn root_owned_input_passes() {
        assert_eq!(file_violation(0o644, 0, UID, TrustedClass::Input), None);
    }

    #[test]
    fn group_or_world_writable_file_fails() {
        for mode in [0o620, 0o602, 0o666, 0o622] {
            assert!(file_violation(mode, UID, UID, TrustedClass::Input).is_some());
        }
    }

    #[test]
    fn foreign_owner_fails() {
        assert!(file_violation(0o600, UID + 1, UID, TrustedClass::Input).is_some());
    }

    #[test]
    fn secret_readable_by_group_or_world_fails() {
        for mode in [0o640, 0o604, 0o644] {
            assert!(file_violation(mode, UID, UID, TrustedClass::Secret).is_some());
            // The same modes are fine for a non-secret trusted input.
            assert_eq!(file_violation(mode, UID, UID, TrustedClass::Input), None);
        }
    }

    #[test]
    fn secret_0600_passes() {
        assert_eq!(file_violation(0o600, UID, UID, TrustedClass::Secret), None);
    }

    #[test]
    fn keygen_refuses_the_modes_the_server_refuses_for_a_private_key() {
        for mode in [0o755, 0o644, 0o640, 0o604, 0o620, 0o602, 0o777] {
            assert_eq!(
                secret_mode_violation(mode),
                file_violation(mode, UID, UID, TrustedClass::Secret),
                "{mode:04o}"
            );
            assert!(secret_mode_violation(mode).is_some(), "{mode:04o}");
        }
        for mode in [0o600, 0o400, 0o700] {
            assert_eq!(secret_mode_violation(mode), None, "{mode:04o}");
        }
    }

    /// ADR-0095: the `MNT_IGNORE_OWNERSHIP` bit, alone or with others,
    /// refuses a volume, and no other bit does.
    #[cfg(target_os = "macos")]
    #[test]
    fn only_the_ignore_ownership_flag_refuses_a_volume() {
        for bit in 0..u32::BITS {
            let flag = 1 << bit;
            assert_eq!(ignores_ownership(flag), flag == 0x0020_0000, "{flag:#010x}");
        }
        assert!(ignores_ownership(u32::MAX));
        assert!(!ignores_ownership(!MNT_IGNORE_OWNERSHIP));
        assert!(!ignores_ownership(0));
    }

    // ---- end-to-end walk over the real filesystem ----
    //
    // Trees live under the workspace `target/` (the checkout's ancestor
    // chain must itself pass the walk — the same assumption the interop
    // harness makes), one unique root per test to survive parallel runs.
    // A tree is named by its canonical path: the walk also checks the
    // directories of the path as given (ADR-0092), and `crates/` on the
    // way through `..` is not the tree's to pass.

    pub fn tree(name: &str) -> PathBuf {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/strictmodes-tests")
            .join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create test tree");
        set_mode(&root, 0o700);
        std::fs::canonicalize(&root).expect("canonicalize test tree")
    }

    pub fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .expect("set test mode");
    }

    fn write_file(dir: &Path, name: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, "test").expect("write test file");
        set_mode(&path, mode);
        path
    }

    #[test]
    fn e2e_secret_0600_in_0700_dir_passes() {
        let root = tree("ok");
        let key = write_file(&root, "hostkey", 0o600);
        check_trusted_file(&key, TrustedClass::Secret).expect("0600 secret must pass");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn e2e_world_readable_secret_is_insecure_permissions() {
        let root = tree("readable");
        let key = write_file(&root, "hostkey", 0o644);
        let err = check_trusted_file(&key, TrustedClass::Secret).unwrap_err();
        assert!(matches!(err, ConfigError::InsecurePermissions(_)), "{err}");
        assert!(err.to_string().contains("readable"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn e2e_group_writable_parent_is_insecure_permissions() {
        let root = tree("parent");
        let sub = root.join("sub");
        std::fs::create_dir(&sub).expect("create subdir");
        set_mode(&sub, 0o770);
        let file = write_file(&sub, "authorized_keys", 0o600);
        let err = check_trusted_file(&file, TrustedClass::Input).unwrap_err();
        assert!(matches!(err, ConfigError::InsecurePermissions(_)), "{err}");
        assert!(err.to_string().contains("ancestor"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn e2e_symlink_is_checked_against_the_target_chain() {
        // The canonicalisation requirement: a clean-looking symlink to a
        // file inside a group-writable directory must fail on the
        // target's ancestry, not pass on the symlink's.
        let root = tree("symlink");
        let clean = root.join("clean");
        let dirty = root.join("dirty");
        std::fs::create_dir(&clean).expect("create clean dir");
        std::fs::create_dir(&dirty).expect("create dirty dir");
        set_mode(&clean, 0o700);
        set_mode(&dirty, 0o770);
        let target = write_file(&dirty, "authorized_keys", 0o600);
        let link = clean.join("authorized_keys");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");
        let err = check_trusted_file(&link, TrustedClass::Input).unwrap_err();
        assert!(matches!(err, ConfigError::InsecurePermissions(_)), "{err}");
        assert!(err.to_string().contains("dirty"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn e2e_non_regular_secret_is_insecure_permissions() {
        let root = tree("fifo");
        let fifo = root.join("hostkey");
        let made = std::process::Command::new("mkfifo")
            .arg("-m")
            .arg("0600")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(made.success(), "mkfifo failed");
        let err = check_trusted_file(&fifo, TrustedClass::Secret).unwrap_err();
        assert!(matches!(err, ConfigError::InsecurePermissions(_)), "{err}");
        assert!(err.to_string().contains("not a regular file"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn e2e_ancestor_owned_by_another_user_is_insecure_permissions() {
        // ADR-0092 §1: the owner of a directory can rename and replace
        // its entries whatever their owner and mode. Only root can give a
        // directory to another user.
        if !rustix::process::geteuid().is_root() {
            return;
        }
        let root = tree("owner");
        let sub = root.join("sub");
        std::fs::create_dir(&sub).expect("create subdir");
        set_mode(&sub, 0o755);
        let file = write_file(&sub, "authorized_keys", 0o644);
        std::os::unix::fs::chown(&sub, Some(UID), None).expect("chown subdir");
        let err = check_trusted_file(&file, TrustedClass::Input).unwrap_err();
        assert!(matches!(err, ConfigError::InsecurePermissions(_)), "{err}");
        assert!(err.to_string().contains("owned by uid 1000"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn e2e_the_directory_holding_a_symlink_is_checked() {
        // ADR-0092 §2: the directory that holds a symlink on the way is
        // checked, though it is no ancestor of the canonical path, also
        // when the symlink is reached through another one.
        let root = tree("held");
        let real = root.join("real");
        let dirty = root.join("dirty");
        let clean = root.join("clean");
        for (dir, mode) in [(&real, 0o700), (&dirty, 0o770), (&clean, 0o700)] {
            std::fs::create_dir(dir).expect("create dir");
            set_mode(dir, mode);
        }
        write_file(&real, "authorized_keys", 0o600);
        let link = |target: &str, dir: &Path| {
            std::os::unix::fs::symlink(target, dir.join("authorized_keys")).expect("symlink");
        };
        link("../real/authorized_keys", &dirty);
        link("../dirty/authorized_keys", &clean);
        for given in [dirty.join("authorized_keys"), clean.join("authorized_keys")] {
            let err = check_trusted_file(&given, TrustedClass::Input).unwrap_err();
            assert!(
                matches!(err, ConfigError::InsecurePermissions(_)),
                "{}: {err}",
                given.display()
            );
            assert!(
                err.to_string().contains("dirty"),
                "{}: {err}",
                given.display()
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn e2e_missing_file_is_file_unavailable() {
        let root = tree("missing");
        let err = check_trusted_file(&root.join("nope"), TrustedClass::Input).unwrap_err();
        assert!(matches!(err, ConfigError::FileUnavailable(_)), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
