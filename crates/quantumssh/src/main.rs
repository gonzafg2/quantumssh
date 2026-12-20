//! `QuantumSSH` server binary — a thin entrypoint (ADR-0017): parse the
//! CLI, load the optional TOML config (RFC-0010 / ADR-0029), construct
//! the log subscriber (ADR-0024), build the Tokio runtime (ADR-0022),
//! and hand off to `quantumssh_core`, telling systemd when the server
//! is ready and when it starts stopping (ADR-0043).

use std::io::{IsTerminal, Read};
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use std::sync::Arc;

use quantumssh_core::admission::Limits;
use quantumssh_core::auth::{AuthError, AuthorizedKeys, Credentials, KeyReuse};
use quantumssh_core::cert::TrustedUserCaKeys;
use quantumssh_core::host_key::HostKey;
use quantumssh_core::server::{Config, Server};
use quantumssh_core::transport::RekeyThresholds;
use tokio::sync::broadcast;
use tokio::time::Instant;
use tracing::{error, info, warn};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
mod account_mode;
mod config;
mod keygen;
mod log_fields;
mod log_json;
mod notify;
use config::{ConfigFile, LogFormat, TrustedClass};
use log_fields::EscapingFields;
use log_json::{AUDIT_TARGET, ConnectionPeer, JsonV1};

const DEFAULT_LISTEN: &str = "127.0.0.1:2222";
const DEFAULT_HANDSHAKE_TIMEOUT_SECS: u64 = 30;
/// ADR-0028: graceful-shutdown drain deadline default.
const DEFAULT_DRAIN_TIMEOUT_SECS: u64 = 30;
/// ADR-0028 sized the blocking pool from the connection cap for the four
/// `spawn_blocking` tasks each exec held. ADR-0038 moved those onto
/// `tokio::process`, so the channel layer no longer uses the pool; the
/// bound stays as an upper limit, since tokio starts blocking threads on
/// demand.
const BLOCKING_THREADS_PER_CONNECTION: usize = 4;

const USAGE: &str = "\
quantumssh — memory-safe, post-quantum-first SSH server (alpha)

USAGE:
    quantumssh [OPTIONS]

SUBCOMMANDS:
    keygen <PATH>                 Write a new ssh-mldsa44-ed25519 host key (RFC-0018)

OPTIONS:
    --config <PATH>               TOML configuration file (RFC-0010,
                                  schema v1). Optional; flags override
                                  its values (CLI > config > default)
    --listen <ADDR>               Address to bind (default: 127.0.0.1:2222)
    --host-key <PATH>             ssh-mldsa44-ed25519 host key file
                                  (openssh-key-v1, unencrypted;
                                  quantumssh keygen, or ssh-keygen -t
                                  mldsa44-ed25519 from OpenSSH 10.6 or
                                  later). Required (flag or
                                  [server].host_key).
    --authorized-keys <PATH>      authorized_keys file (one
                                  ssh-mldsa44-ed25519 or ssh-ed25519
                                  key per line). Required (flag or
                                  [auth].authorized_keys).
    --handshake-timeout <SECS>    Budget from TCP accept to handshake
                                  completion (default: 30; ADR-0022)
    --log-format <FORMAT>         'json' or 'human' (default: json when
                                  stderr is not a TTY, human when it is)
    --require-account-mode        Refuse a configuration that lists no
                                  [[account]] (the account-mode unit
                                  passes it; ADR-0066 §1)
    --help                        Print this help
    --version                     Print version
";

/// Parsed command line. Every value an operator can also set in the
/// config file is an `Option` here — `None` means "not given on the
/// CLI", which the precedence merge ([`resolve`]) needs to tell a
/// default apart from an explicit flag (ADR-0029).
#[derive(Debug, Default)]
struct Cli {
    config_path: Option<String>,
    listen: Option<SocketAddr>,
    host_key_path: Option<String>,
    authorized_keys_path: Option<String>,
    handshake_timeout: Option<Duration>,
    log_format: Option<LogFormat>,
    /// ADR-0066 §1: refuse a configuration without accounts.
    require_account_mode: bool,
}

enum CliOutcome {
    Run(Cli),
    /// `quantumssh keygen <PATH>` (ADR-0058 §1): never combined with
    /// server flags.
    Keygen(PathBuf),
    Exit(ExitCode),
}

const KEYGEN_USAGE: &str = "usage: quantumssh keygen <PATH>";

fn parse_cli(args: &[String]) -> Result<CliOutcome, String> {
    // The subcommand only as the first argument, followed by exactly one
    // path that is not a flag (ADR-0058 §1).
    if args.first().map(String::as_str) == Some("keygen") {
        return match &args[1..] {
            [path] if !path.starts_with('-') => Ok(CliOutcome::Keygen(PathBuf::from(path))),
            _ => Err(KEYGEN_USAGE.into()),
        };
    }
    let mut cli = Cli::default();

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" => {
                let value = it.next().ok_or("--config requires a path")?;
                cli.config_path = Some(value.clone());
            }
            "--listen" => {
                let value = it.next().ok_or("--listen requires an address")?;
                cli.listen = Some(
                    value
                        .parse()
                        .map_err(|e| format!("invalid --listen address '{value}': {e}"))?,
                );
            }
            "--host-key" => {
                let value = it.next().ok_or("--host-key requires a path")?;
                cli.host_key_path = Some(value.clone());
            }
            "--authorized-keys" => {
                let value = it.next().ok_or("--authorized-keys requires a path")?;
                cli.authorized_keys_path = Some(value.clone());
            }
            "--handshake-timeout" => {
                let value = it.next().ok_or("--handshake-timeout requires seconds")?;
                let secs: u64 = value
                    .parse()
                    .map_err(|e| format!("invalid --handshake-timeout '{value}': {e}"))?;
                if secs == 0 {
                    return Err("--handshake-timeout must be at least 1 second".into());
                }
                cli.handshake_timeout = Some(Duration::from_secs(secs));
            }
            "--log-format" => {
                let value = it.next().ok_or("--log-format requires 'json' or 'human'")?;
                cli.log_format = Some(match value.as_str() {
                    "json" => LogFormat::Json,
                    "human" => LogFormat::Human,
                    other => return Err(format!("invalid --log-format '{other}'")),
                });
            }
            "--require-account-mode" => cli.require_account_mode = true,
            "--help" => {
                print!("{USAGE}");
                return Ok(CliOutcome::Exit(ExitCode::SUCCESS));
            }
            "--version" => {
                println!("quantumssh {}", env!("CARGO_PKG_VERSION"));
                return Ok(CliOutcome::Exit(ExitCode::SUCCESS));
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    Ok(CliOutcome::Run(cli))
}

/// The fully-resolved configuration after the `CLI > config > default`
/// merge (ADR-0029).
#[derive(Debug)]
struct Resolved {
    listen: SocketAddr,
    host_key_path: Option<String>,
    authorized_keys_path: Option<String>,
    /// ADR-0050 §3 — config-file-only.
    trusted_user_ca_keys_path: Option<String>,
    /// ADR-0102 — config-file-only.
    refuse_ed25519_user_keys: bool,
    handshake_timeout: Duration,
    log_format: LogFormat,
    /// ADR-0028 admission knobs — config-file-only (RFC-0010:
    /// everything new lives only in the file).
    limits: Limits,
    /// ADR-0028 drain deadline — config-file-only.
    drain_timeout: Duration,
    /// Keys, as TOML paths, where an explicit flag overrode a set config
    /// value: each becomes a `server.config_override` event (RFC-0014 §3).
    overrides: Vec<&'static str>,
    /// `[[account]]`: `Some` selects account mode (RFC-0019 §1).
    accounts: Option<Vec<config::AccountEntry>>,
    /// `--authorized-keys` was given, which account mode refuses.
    authorized_keys_flag: bool,
    /// `--require-account-mode` (ADR-0066 §1).
    require_account_mode: bool,
    /// `--config`, which account mode needs for its file checks.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    config_path: Option<String>,
}

/// One key's merge: flag wins, then config, then default; a flag
/// shadowing a set config value is recorded for the startup log.
fn pick<T>(
    cli: Option<T>,
    file: Option<T>,
    default: T,
    key: &'static str,
    overrides: &mut Vec<&'static str>,
) -> T {
    if cli.is_some() && file.is_some() {
        overrides.push(key);
    }
    cli.or(file).unwrap_or(default)
}

/// [`pick`] for values with no default (the required paths).
fn pick_opt<T>(
    cli: Option<T>,
    file: Option<T>,
    key: &'static str,
    overrides: &mut Vec<&'static str>,
) -> Option<T> {
    if cli.is_some() && file.is_some() {
        overrides.push(key);
    }
    cli.or(file)
}

fn resolve(
    cli: Cli,
    file: Option<&ConfigFile>,
    default_listen: SocketAddr,
    tty_default: LogFormat,
) -> Resolved {
    let server = file.map(|f| &f.server);
    let authorized_keys_flag = cli.authorized_keys_path.is_some();
    let require_account_mode = cli.require_account_mode;
    let config_path = cli.config_path.clone();
    let mut overrides = Vec::new();
    let listen = pick(
        cli.listen,
        server.and_then(|s| s.listen),
        default_listen,
        "server.listen",
        &mut overrides,
    );
    let host_key_path = pick_opt(
        cli.host_key_path,
        server.and_then(|s| s.host_key.clone()),
        "server.host_key",
        &mut overrides,
    );
    let authorized_keys_path = pick_opt(
        cli.authorized_keys_path,
        file.and_then(|f| f.auth.authorized_keys.clone()),
        "auth.authorized_keys",
        &mut overrides,
    );
    let handshake_timeout = pick(
        cli.handshake_timeout,
        server
            .and_then(|s| s.handshake_timeout)
            .map(Duration::from_secs),
        Duration::from_secs(DEFAULT_HANDSHAKE_TIMEOUT_SECS),
        "server.handshake_timeout",
        &mut overrides,
    );
    let log_format = pick(
        cli.log_format,
        file.and_then(|f| f.logging.format),
        tty_default,
        "logging.format",
        &mut overrides,
    );
    let defaults = Limits::default();
    let limits_section = file.map(|f| &f.limits);
    let get = |value: fn(&config::LimitsSection) -> Option<usize>, default: usize| {
        limits_section.and_then(value).unwrap_or(default)
    };
    let get32 = |value: fn(&config::LimitsSection) -> Option<u32>, default: u32| {
        limits_section.and_then(value).unwrap_or(default)
    };
    let limits = Limits {
        max_connections: get(|l| l.max_connections, defaults.max_connections),
        max_half_open: get(|l| l.max_half_open, defaults.max_half_open),
        max_per_source: get(|l| l.max_per_source, defaults.max_per_source),
        accept_rate: get32(|l| l.accept_rate, defaults.accept_rate),
        accept_burst: get32(|l| l.accept_burst, defaults.accept_burst),
    };
    let drain_timeout = Duration::from_secs(
        server
            .and_then(|s| s.drain_timeout)
            .unwrap_or(DEFAULT_DRAIN_TIMEOUT_SECS),
    );
    Resolved {
        listen,
        host_key_path,
        authorized_keys_path,
        trusted_user_ca_keys_path: file.and_then(|f| f.auth.trusted_user_ca_keys.clone()),
        refuse_ed25519_user_keys: file
            .and_then(|f| f.auth.refuse_ed25519_user_keys)
            .unwrap_or(false),
        handshake_timeout,
        log_format,
        limits,
        drain_timeout,
        overrides,
        accounts: file.and_then(|f| f.account.clone()),
        authorized_keys_flag,
        require_account_mode,
        config_path,
    }
}

/// One formatting layer (JSON or human) writing to `writer` (stderr in
/// the binary).
fn fmt_layer<S, W>(format: LogFormat, writer: W) -> Box<dyn Layer<S> + Send + Sync>
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let base = tracing_subscriber::fmt::layer().with_writer(writer);
    match format {
        // RFC-0014's schema-version-1 line, which also escapes every
        // control character (§5.4.3).
        LogFormat::Json => base.event_format(JsonV1).boxed(),
        // The ADR-0024 field formatter: control bytes in field values
        // rendered as visible `\xNN`, never live (§5.4.3).
        LogFormat::Human => base.fmt_fields(EscapingFields).boxed(),
    }
}

/// Installs the global subscriber: the ADR-0024 two-layer design.
///
/// All output goes to stderr — the sink threat-model §2.7 names;
/// stdout is reserved and unused by logging.
///
/// - **General tier**: governed by `RUST_LOG` (`EnvFilter`), with the
///   `audit` target excluded — the audit layer owns it.
/// - **Audit tier**: a separate layer whose filter is compiled in and
///   never consults the environment, so no `RUST_LOG` directive can
///   suppress the §2.7-mandated trail. The first audit events land in
///   the auth milestone; the layer is in place from the first crate so
///   the guarantee exists before its first consumer.
fn init_logging(format: LogFormat) {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    subscriber(format, env_filter, std::io::stderr).init();
}

/// The two-layer subscriber [`init_logging`] installs, writing to
/// `writer`.
///
/// The audit layer admits every span, not only `audit` events: a layer
/// that filters a span out never sees it, so its events would lose the
/// `connection` span and the `peer_addr` ADR-0024 says they inherit.
fn subscriber<W>(
    format: LogFormat,
    env_filter: EnvFilter,
    writer: W,
) -> impl tracing::Subscriber + Send + Sync
where
    W: for<'w> MakeWriter<'w> + Clone + Send + Sync + 'static,
{
    let general = fmt_layer(format, writer.clone())
        .with_filter(tracing_subscriber::filter::filter_fn(|meta| {
            meta.target() != AUDIT_TARGET
        }))
        .with_filter(env_filter);

    let audit =
        fmt_layer(format, writer).with_filter(tracing_subscriber::filter::filter_fn(|meta| {
            meta.is_span() || meta.target() == AUDIT_TARGET
        }));

    // `ConnectionPeer` is unfiltered, so it records every `connection`
    // span's `peer_addr` for the JSON envelope (RFC-0014 §2).
    tracing_subscriber::registry()
        .with(ConnectionPeer)
        .with(general)
        .with(audit)
}

/// Emits `server.config_error` (RFC-0014 §3): the failure's `class`, the
/// detail for people in `error`, and the configuration file in use.
fn config_error(class: &str, error: &str, config_file: &str) {
    error!(
        target: AUDIT_TARGET,
        class,
        error,
        config_file,
        "server.config_error"
    );
}

/// Loads and checks the optional config file — `StrictModes` on the
/// file itself first, per RFC-0010. Also returns the `config_file` the
/// audit events name: the canonical path once `StrictModes` resolved it,
/// the path as given when that failed, or `""` without `--config`
/// (RFC-0014 §4).
fn load_config_file(cli: &Cli) -> (String, Result<Option<ConfigFile>, config::ConfigError>) {
    let Some(p) = cli.config_path.as_deref() else {
        return (String::new(), Ok(None));
    };
    // Read the canonical path the check returns — the checked file is
    // the read file, even if the given name is a symlink.
    match config::check_trusted_file(Path::new(p), TrustedClass::Input) {
        Err(e) => (p.to_owned(), Err(e)),
        Ok(canon) => (canon.display().to_string(), config::load(&canon).map(Some)),
    }
}

/// `StrictModes` (ADR-0029 — the host key is a secret *and* a trusted
/// input), then read once at startup with `std::fs` (ADR-0022's
/// deliberate non-async file I/O). Logs and returns `None` on failure.
fn load_host_key(path: &str, config_file: &str) -> Option<Arc<HostKey>> {
    // Read the canonical path the check returns — the checked file is
    // the read file, even if the given name is a symlink.
    let canon = match config::check_trusted_file(Path::new(path), TrustedClass::Secret) {
        Ok(canon) => canon,
        Err(e) => {
            config_error(e.class(), e.detail(), config_file);
            return None;
        }
    };
    let pem = match read_host_key(&canon) {
        Ok(pem) => pem,
        Err(e) => {
            config_error(
                "file_unavailable",
                &format!("cannot read host key {}: {e}", canon.display()),
                config_file,
            );
            return None;
        }
    };
    match HostKey::from_openssh_pem(&pem) {
        Ok(k) => Some(Arc::new(k)),
        Err(e) => {
            config_error(
                "invalid_host_key",
                &format!("cannot load host key {}: {e}", canon.display()),
                config_file,
            );
            None
        }
    }
}

/// Reads the host key, which holds the private seed, into one buffer that
/// the read never grows, since growing it would free an unerased copy
/// (threat model §4.3, ADR-0093). The buffer is sized from the open file's
/// length, plus one byte to see the file grow. It is erased on drop on
/// every error return; on success its bytes move, without a copy, into the
/// returned `Zeroizing<String>`, which erases them on drop.
fn read_host_key(path: &Path) -> std::io::Result<Zeroizing<String>> {
    let mut file = std::fs::File::open(path)?;
    let len = usize::try_from(file.metadata()?.len()).map_err(std::io::Error::other)?;
    let mut buf = Zeroizing::new(vec![0u8; len + 1]);
    file.read_exact(&mut buf[..len])?;
    if file.read(&mut buf[len..])? != 0 {
        return Err(std::io::Error::other("the file grew while it was read"));
    }
    buf.truncate(len);
    // The bytes move into the String without a copy, or are erased if
    // they are not UTF-8.
    String::from_utf8(std::mem::take(&mut *buf))
        .map(Zeroizing::new)
        .map_err(|e| {
            drop(Zeroizing::new(e.into_bytes()));
            std::io::Error::new(std::io::ErrorKind::InvalidData, "not valid UTF-8")
        })
}

/// `StrictModes`, then read once at startup (ADR-0022): `authorized_keys`
/// or `trusted_user_ca_keys` (`name`), whose load failure is the
/// `invalid_<name>` class. Logs and returns `None` on failure.
fn load_key_file<T>(
    path: &str,
    name: &str,
    load: impl FnOnce(&Path) -> Result<T, AuthError>,
    config_file: &str,
) -> Option<Arc<T>> {
    // Same canonical-read rule as the host key.
    let canon = match config::check_trusted_file(Path::new(path), TrustedClass::Input) {
        Ok(canon) => canon,
        Err(e) => {
            config_error(e.class(), e.detail(), config_file);
            return None;
        }
    };
    match load(&canon) {
        Ok(k) => Some(Arc::new(k)),
        Err(e) => {
            config_error(
                &format!("invalid_{name}"),
                &format!("cannot load {name} {}: {e}", canon.display()),
                config_file,
            );
            None
        }
    }
}

/// ADR-0100 §5: during the window, a diagnostic for each key file that
/// still holds `ssh-ed25519` keys, with their number. Diagnostics are
/// outside RFC-0014's contract.
fn note_ed25519_keys(file: &str, keys: &AuthorizedKeys) {
    let count = keys.ed25519_count();
    if count > 0 {
        warn!(
            file,
            ed25519_keys = count,
            "key file holds ssh-ed25519 user keys"
        );
    }
}

fn main() -> ExitCode {
    // First, before CLI parsing, configuration, logging or the runtime:
    // PTY and SFTP children, and account mode's session helper, re-execute
    // this binary in a helper mode, which never returns (ADR-0038 §5,
    // ADR-0041 §2, ADR-0065 §1).
    #[cfg(target_os = "linux")]
    quantumssh_core::session_helper::run_if_requested();
    quantumssh_core::pty::run_helper_if_requested();
    quantumssh_core::sftp::run_server_if_requested();
    // Only Linux has account mode, and so the launcher's argument.
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // ADR-0066 §2: the network server under account mode's launcher. Its
    // first steps run here, before any thread exists.
    #[cfg(target_os = "linux")]
    let under_launcher =
        if args.first().map(String::as_str) == Some(quantumssh_core::launcher::SERVER_ARG) {
            args.remove(0);
            match account_mode::server_preflight() {
                Ok(listener) => Some(listener),
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            None
        };
    #[cfg(not(target_os = "linux"))]
    let under_launcher: Option<std::net::TcpListener> = None;
    let cli = match parse_cli(&args) {
        Ok(CliOutcome::Run(cli)) => cli,
        // Before any configuration, logging or runtime (ADR-0058 §1).
        Ok(CliOutcome::Keygen(path)) => return keygen::main(&path),
        Ok(CliOutcome::Exit(code)) => return code,
        Err(message) => {
            eprintln!("error: {message}\n\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    let default_listen: SocketAddr = match DEFAULT_LISTEN.parse() {
        Ok(addr) => addr,
        Err(e) => {
            eprintln!("error: internal default listen address invalid: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tty_default = if std::io::stderr().is_terminal() {
        LogFormat::Human
    } else {
        LogFormat::Json
    };

    // The config file loads before the subscriber exists — its own
    // `[logging] format` may decide the format — so on failure the
    // subscriber is initialised with the CLI-or-TTY format first: a
    // config failure must reach `server.config_error`, not stderr
    // prose (RFC-0010 §Failure modes).
    let (config_file, loaded) = load_config_file(&cli);
    let resolved = match loaded {
        Err(e) => {
            init_logging(cli.log_format.unwrap_or(tty_default));
            config_error(e.class(), e.detail(), &config_file);
            return ExitCode::FAILURE;
        }
        Ok(file) => {
            // ADR-0070 §3: the account-mode rules that need only the file.
            if let Some(Err(e)) = file.as_ref().map(config::ConfigFile::check_accounts) {
                init_logging(cli.log_format.unwrap_or(tty_default));
                config_error(e.class(), e.detail(), &config_file);
                return ExitCode::FAILURE;
            }
            resolve(cli, file.as_ref(), default_listen, tty_default)
        }
    };
    init_logging(resolved.log_format);
    for &key in &resolved.overrides {
        info!(target: AUDIT_TARGET, key, "server.config_override");
    }
    if let Err(e) = check_mode(&resolved, under_launcher.is_some()) {
        config_error("account_mode", &e, &config_file);
        return ExitCode::FAILURE;
    }
    // Account mode, started as root: this process is the launcher
    // (ADR-0066 §1).
    #[cfg(target_os = "linux")]
    if resolved.accounts.is_some() && under_launcher.is_none() {
        return launcher_main(&resolved, &config_file);
    }

    // The binary constructs the runtime (ADR-0022), sized per
    // ADR-0028: blocking threads scale with the connection cap.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(
            BLOCKING_THREADS_PER_CONNECTION
                .saturating_mul(resolved.limits.max_connections)
                .max(1),
        )
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            config_error(
                "runtime_failed",
                &format!("cannot build the runtime: {e}"),
                &config_file,
            );
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(run(resolved, config_file, under_launcher))
}

/// ADR-0066 §1's mode table and ADR-0070 §3's rules that need the flags,
/// the platform or the starting UID.
fn check_mode(resolved: &Resolved, under_launcher: bool) -> Result<(), String> {
    match &resolved.accounts {
        None if resolved.require_account_mode => {
            Err("--require-account-mode: the configuration lists no account".to_string())
        }
        None if under_launcher => {
            Err("the network server was started without an account-mode configuration".to_string())
        }
        Some(_) if resolved.authorized_keys_flag => Err(
            "--authorized-keys: not allowed in account mode; each [[account]] names its own key file"
                .to_string(),
        ),
        Some(_) if !cfg!(target_os = "linux") => {
            Err("account mode exists on Linux only".to_string())
        }
        Some(_) if !under_launcher && !rustix::process::geteuid().is_root() => {
            Err("account mode must start as root".to_string())
        }
        None | Some(_) => Ok(()),
    }
}

/// The launcher (ADR-0066): its checks as root, the listening socket, then
/// the runtime that starts the server and every session.
#[cfg(target_os = "linux")]
fn launcher_main(resolved: &Resolved, config_file: &str) -> ExitCode {
    use quantumssh_core::launcher::runtime::{self, Notice};
    let entries = resolved.accounts.as_deref().unwrap_or_default();
    let Some(config_path) = resolved.config_path.as_deref() else {
        config_error(
            "account_mode",
            "account mode needs its configuration file (--config)",
            config_file,
        );
        return ExitCode::FAILURE;
    };
    let checked = match account_mode::check_as_root(
        std::path::Path::new(config_path),
        resolved.trusted_user_ca_keys_path.as_deref(),
        entries,
    ) {
        Ok(checked) => checked,
        Err(e) => {
            config_error(e.class(), e.detail(), config_file);
            return ExitCode::FAILURE;
        }
    };
    let listener = match std::net::TcpListener::bind(resolved.listen) {
        Ok(listener) => listener,
        Err(e) => {
            config_error(
                "bind_failed",
                &format!("cannot bind {}: {e}", resolved.listen),
                config_file,
            );
            return ExitCode::FAILURE;
        }
    };
    let options = runtime::Options {
        server_args: std::env::args_os().skip(1).collect(),
        service_uid: checked.service.0,
        service_gid: checked.service.1,
        accounts: checked.accounts,
        max_sessions: resolved.limits.max_connections,
        drain: resolved.drain_timeout,
        notify: Box::new(|notice| match notice {
            Notice::Ready => notify::notify(notify::READY),
            Notice::Stopping(drain) => notify::notify(&notify::stopping(drain)),
        }),
    };
    if runtime::run(listener, options) == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// This binary, re-executed for PTY and SFTP children (ADR-0038 §5,
/// ADR-0041 §2). On Linux `/proc/self/exe` names the running image even if
/// the file on disk was replaced; elsewhere the path the process was
/// started from. `None` (no current executable) refuses `pty-req` and
/// `subsystem`.
fn helper() -> Option<PathBuf> {
    if cfg!(target_os = "linux") {
        Some(PathBuf::from("/proc/self/exe"))
    } else {
        std::env::current_exe().ok()
    }
}

/// The SIGTERM/SIGINT listener (ADR-0028): the first signal broadcasts
/// the drain deadline; a second broadcasts an immediate one, skipping
/// what remains of the drain. The handlers are installed before this
/// returns, so a stop request that follows `READY=1` always drains
/// (ADR-0043); the first signal also tells systemd the drain started.
fn spawn_signal_listener(tx: broadcast::Sender<Instant>, drain: Duration) {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        tracing::warn!("cannot install SIGTERM/SIGINT handlers; graceful shutdown unavailable");
        return;
    };
    drop(tokio::spawn(async move {
        tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
        info!(
            drain_seconds = drain.as_secs(),
            "shutdown signal received; draining"
        );
        notify::notify(&notify::stopping(drain));
        let _ = tx.send(drain_deadline(Instant::now(), drain));
        tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
        info!("second shutdown signal received; aborting the drain");
        let _ = tx.send(Instant::now());
    }));
}

/// tokio's own stand-in for a deadline that never comes: 30 years.
const FAR_FUTURE: Duration = Duration::from_hours(24 * 365 * 30);

/// When a drain that starts at `now` ends. `drain_timeout` takes up to
/// 2^63 - 1 seconds (ADR-0028), past what `Instant` holds, so a drain
/// that long ends at [`FAR_FUTURE`] instead of overflowing.
fn drain_deadline(now: Instant, drain: Duration) -> Instant {
    now.checked_add(drain).unwrap_or_else(|| now + FAR_FUTURE)
}

#[allow(clippy::too_many_lines)]
async fn run(
    resolved: Resolved,
    config_file: String,
    under_launcher: Option<std::net::TcpListener>,
) -> ExitCode {
    let Some(host_key_path) = resolved.host_key_path else {
        config_error(
            "missing_setting",
            "host key is required (--host-key or [server].host_key)",
            &config_file,
        );
        return ExitCode::FAILURE;
    };
    let Some(host_key) = load_host_key(&host_key_path, &config_file) else {
        return ExitCode::FAILURE;
    };
    let refuse_ed25519 = resolved.refuse_ed25519_user_keys;
    // ADR-0101: every key loaded at startup, in load order.
    let mut reuse = KeyReuse::new(&host_key);
    let credentials = if let Some(entries) = &resolved.accounts {
        #[cfg(target_os = "linux")]
        match account_mode::credentials(
            entries,
            resolved.trusted_user_ca_keys_path.is_some(),
            refuse_ed25519,
            &mut reuse,
        ) {
            Ok(mode) => Credentials::Accounts(Arc::new(mode)),
            Err((class, detail)) => {
                config_error(class, &detail, &config_file);
                return ExitCode::FAILURE;
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = entries;
            config_error(
                "account_mode",
                "account mode exists on Linux only",
                &config_file,
            );
            return ExitCode::FAILURE;
        }
    } else {
        let Some(authorized_keys_path) = resolved.authorized_keys_path else {
            config_error(
                "missing_setting",
                "authorized_keys is required (--authorized-keys or [auth].authorized_keys)",
                &config_file,
            );
            return ExitCode::FAILURE;
        };
        let Some(authorized_keys) = load_key_file(
            &authorized_keys_path,
            "authorized_keys",
            |path| AuthorizedKeys::load(path, refuse_ed25519),
            &config_file,
        ) else {
            return ExitCode::FAILURE;
        };
        note_ed25519_keys(&authorized_keys_path, &authorized_keys);
        if let Err(detail) = reuse.user_keys(&authorized_keys_path, &authorized_keys) {
            config_error("invalid_authorized_keys", &detail, &config_file);
            return ExitCode::FAILURE;
        }
        Credentials::Service(authorized_keys)
    };
    let trusted_user_ca_keys = match resolved.trusted_user_ca_keys_path {
        None => None,
        Some(path) => {
            let Some(cas) = load_key_file(
                &path,
                "trusted_user_ca_keys",
                TrustedUserCaKeys::load,
                &config_file,
            ) else {
                return ExitCode::FAILURE;
            };
            if let Err(detail) = reuse.ca_keys(&path, &cas) {
                config_error("invalid_authorized_keys", &detail, &config_file);
                return ExitCode::FAILURE;
            }
            Some(cas)
        }
    };

    // Account mode: the launcher's socket is stdin (ADR-0066 §2), and one
    // task owns it (ADR-0063 §2).
    let (launcher, launcher_fault) = match &under_launcher {
        Some(_) => {
            let socket = std::io::stdin().as_fd().try_clone_to_owned();
            match socket.and_then(quantumssh_core::launcher::client::Client::spawn) {
                Ok((client, fault)) => (Some(client), Some(fault)),
                Err(e) => {
                    config_error(
                        "runtime_failed",
                        &format!("cannot reach the launcher: {e}"),
                        &config_file,
                    );
                    return ExitCode::FAILURE;
                }
            }
        }
        None => (None, None),
    };
    let identity_mode = if resolved.accounts.is_some() {
        "account"
    } else {
        "service_account"
    };
    let config = Config {
        listen: resolved.listen,
        handshake_timeout: resolved.handshake_timeout,
        host_key,
        credentials,
        trusted_user_ca_keys,
        refuse_ed25519_user_keys: refuse_ed25519,
        // ADR-0026 BSI defaults (1 GiB / 1 h); the re-key completion budget
        // mirrors the handshake budget.
        rekey: RekeyThresholds::bsi_defaults(resolved.handshake_timeout),
        limits: resolved.limits,
        helper: helper(),
        launcher: launcher.clone(),
    };
    let bound = match under_launcher {
        Some(listener) => Server::from_std(listener, &config),
        None => Server::bind(&config).await,
    }
    .and_then(|server| server.local_addr().map(|addr| (server, addr)));
    let (server, listen_addr) = match bound {
        Ok(bound) => bound,
        Err(e) => {
            config_error(
                "bind_failed",
                &format!("cannot bind {}: {e}", resolved.listen),
                &config_file,
            );
            return ExitCode::FAILURE;
        }
    };
    info!(
        target: AUDIT_TARGET,
        listen_addr = %listen_addr,
        host_key_fingerprint = %config.host_key.fingerprint_sha256(),
        config_file = config_file.as_str(),
        identity_mode,
        "server.started"
    );

    // Graceful shutdown (ADR-0028): the signal listener drives the
    // broadcast the accept loop and every connection subscribe to.
    // Exit code is 0 on both the drained and the aborted path — the
    // shutdown completed as commanded.
    // The loop's receiver is the channel's first: it exists before the
    // listener can send, so no signal is lost before `serve` runs.
    let (shutdown_tx, loop_rx) = broadcast::channel(4);
    spawn_signal_listener(shutdown_tx.clone(), resolved.drain_timeout);
    // ADR-0043: under systemd, startup is finished — the port accepts
    // and a stop request drains. Under the launcher, the launcher is the
    // one that tells systemd (ADR-0066 §3).
    match &launcher {
        Some(client) => client.ready(),
        None => notify::notify(notify::READY),
    }
    let outcome = match launcher_fault {
        // ADR-0066 §5: without the launcher, no session can start or end,
        // so the server stops at once.
        Some(fault) => tokio::select! {
            result = server.serve(shutdown_tx, loop_rx) => result,
            fault = fault => {
                let detail = fault.map_or_else(|e| e.to_string(), |f| f.to_string());
                config_error("listener_failed", &detail, &config_file);
                return ExitCode::FAILURE;
            }
        },
        None => server.serve(shutdown_tx, loop_rx).await,
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            config_error(
                "listener_failed",
                &format!("accept loop failed: {e}"),
                &config_file,
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    }

    fn run(list: &[&str]) -> Cli {
        match parse_cli(&args(list)).expect("parse") {
            CliOutcome::Run(cli) => cli,
            CliOutcome::Keygen(_) | CliOutcome::Exit(_) => panic!("expected Run"),
        }
    }

    #[test]
    fn bare_invocation_sets_nothing() {
        let cli = run(&[]);
        assert!(cli.config_path.is_none());
        assert!(cli.listen.is_none());
        assert!(cli.log_format.is_none());
        assert!(cli.handshake_timeout.is_none());
    }

    #[test]
    fn config_flag_is_parsed() {
        let cli = run(&["--config", "/etc/quantumssh/config.toml"]);
        assert_eq!(
            cli.config_path.as_deref(),
            Some("/etc/quantumssh/config.toml")
        );
    }

    #[test]
    fn zero_handshake_timeout_flag_rejected() {
        assert!(parse_cli(&args(&["--handshake-timeout", "0"])).is_err());
    }

    #[test]
    fn the_longest_drain_ends_in_the_far_future() {
        let now = Instant::now();
        let thirty = Duration::from_secs(30);
        assert_eq!(drain_deadline(now, thirty), now + thirty);
        let longest = Duration::from_secs(i64::MAX.unsigned_abs());
        assert_eq!(drain_deadline(now, longest), now + FAR_FUTURE);
    }

    fn file(text: &str) -> ConfigFile {
        config::parse(text, "test").expect("test config")
    }

    const DEFAULT_ADDR: &str = "127.0.0.1:2222";

    #[test]
    fn resolve_defaults_when_nothing_is_set() {
        let r = resolve(
            Cli::default(),
            None,
            DEFAULT_ADDR.parse().unwrap(),
            LogFormat::Json,
        );
        assert_eq!(r.listen, DEFAULT_ADDR.parse().unwrap());
        assert_eq!(r.handshake_timeout, Duration::from_secs(30));
        assert_eq!(r.log_format, LogFormat::Json);
        assert!(r.host_key_path.is_none());
        assert_eq!(r.overrides, Vec::<&str>::new());
    }

    #[test]
    fn resolve_config_beats_default() {
        let f = file(
            "schema_version = 1\n[server]\nlisten = \"0.0.0.0:22\"\nhandshake_timeout = 5\n[logging]\nformat = \"human\"",
        );
        let r = resolve(
            Cli::default(),
            Some(&f),
            DEFAULT_ADDR.parse().unwrap(),
            LogFormat::Json,
        );
        assert_eq!(r.listen, "0.0.0.0:22".parse().unwrap());
        assert_eq!(r.handshake_timeout, Duration::from_secs(5));
        assert_eq!(r.log_format, LogFormat::Human);
        assert_eq!(r.overrides, Vec::<&str>::new());
    }

    #[test]
    fn resolve_cli_beats_config_and_records_the_override() {
        let f =
            file("schema_version = 1\n[server]\nlisten = \"0.0.0.0:22\"\nhost_key = \"/cfg/key\"");
        let cli = Cli {
            listen: Some("127.0.0.1:2200".parse().unwrap()),
            host_key_path: Some("/cli/key".to_string()),
            ..Cli::default()
        };
        let r = resolve(
            cli,
            Some(&f),
            DEFAULT_ADDR.parse().unwrap(),
            LogFormat::Json,
        );
        assert_eq!(r.listen, "127.0.0.1:2200".parse().unwrap());
        assert_eq!(r.host_key_path.as_deref(), Some("/cli/key"));
        assert_eq!(r.overrides, vec!["server.listen", "server.host_key"]);
    }

    #[test]
    fn resolve_paths_fall_through_to_config() {
        let f = file("schema_version = 1\n[auth]\nauthorized_keys = \"/cfg/ak\"");
        let r = resolve(
            Cli::default(),
            Some(&f),
            DEFAULT_ADDR.parse().unwrap(),
            LogFormat::Json,
        );
        assert_eq!(r.authorized_keys_path.as_deref(), Some("/cfg/ak"));
        assert_eq!(r.overrides, Vec::<&str>::new());
    }

    /// An in-memory log sink for [`subscriber`].
    #[derive(Clone, Default)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The JSON lines that `emit` produces through the binary's two-layer
    /// subscriber, under the `RUST_LOG`-style filter `directives`.
    fn json_lines(directives: &str, emit: impl FnOnce()) -> Vec<String> {
        let sink = Sink::default();
        let writer = {
            let sink = sink.clone();
            move || sink.clone()
        };
        let subscriber = subscriber(LogFormat::Json, EnvFilter::new(directives), writer);
        tracing::subscriber::with_default(subscriber, emit);
        let bytes = sink.0.lock().expect("sink").clone();
        String::from_utf8(bytes)
            .expect("utf-8")
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// ADR-0100 §5: the diagnostic names the file and counts its
    /// `ssh-ed25519` keys, and a file without one leaves none.
    #[test]
    fn the_startup_diagnostic_counts_a_file_s_ed25519_keys() {
        const ED25519: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIgx3tfM3IhZf20AEk/QIpQ+oLzvZVrZvIEFxpAdfXCE a\n";
        const ED25519_2: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea b\n";
        let composite = format!(
            "ssh-mldsa44-ed25519 {} c\n",
            quantumssh_core::host_key::base64_encode_nopad(
                &HostKey::from_seeds(&[5; 64]).public_key_blob()
            )
        );
        let load = |name: &str, content: &str| {
            let path = std::env::temp_dir().join(format!(
                "quantumssh-test-diagnostic-{name}-{}",
                std::process::id()
            ));
            std::fs::write(&path, content).expect("write the key file");
            let keys = AuthorizedKeys::load(&path, false).expect("load");
            let _ = std::fs::remove_file(&path);
            keys
        };
        let mixed = load("mixed", &format!("{ED25519}{composite}{ED25519_2}"));
        let lines = json_lines("info", || note_ed25519_keys("/k/alice", &mixed));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(r#""level":"WARN""#), "{}", lines[0]);
        assert!(lines[0].contains(r#""file":"/k/alice""#), "{}", lines[0]);
        assert!(lines[0].contains(r#""ed25519_keys":2"#), "{}", lines[0]);

        let composite_only = load("composite", &composite);
        let lines = json_lines("info", || note_ed25519_keys("/k/bob", &composite_only));
        assert_eq!(lines, Vec::<String>::new());
    }

    /// ADR-0024: every event inherits `peer_addr` from its `connection`
    /// span, audit events included, and no `RUST_LOG` directive removes
    /// them. Before, the audit layer filtered the span out with
    /// everything not targeted `audit`, so its events carried no
    /// `peer_addr`.
    #[test]
    fn audit_events_carry_the_connection_span() {
        for directives in ["info", "off"] {
            let lines = json_lines(directives, || {
                let span = tracing::info_span!("connection", peer_addr = "192.0.2.7:50022");
                let _entered = span.enter();
                tracing::info!(
                    target: "audit",
                    authenticated_identity = "SHA256:test",
                    auth_method = "publickey",
                    "auth.succeeded"
                );
            });
            let audit = lines
                .iter()
                .find(|l| l.contains("auth.succeeded"))
                .unwrap_or_else(|| panic!("no audit line under {directives:?}: {lines:?}"));
            assert!(
                audit.contains(r#""peer_addr":"192.0.2.7:50022""#),
                "audit line without peer_addr under {directives:?}: {audit}"
            );
        }
    }
}
