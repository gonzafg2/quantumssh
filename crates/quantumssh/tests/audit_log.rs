//! RFC-0014 end to end: the real binary, with `RUST_LOG=off`, writes the
//! schema-version-1 line for every catalogue event a configured `exec`
//! session produces, each with exactly its §3 key set.

#[path = "../../quantumssh-core/tests/support/mod.rs"]
mod support;

use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use quantumssh_core::host_key::HostKey;
use sha2::Digest as _;
use support::*;

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A private directory under `target/`: `StrictModes` refuses files below
/// a world-writable ancestor such as `/tmp`. Canonical, because the walk
/// also checks the directories of the path as given (ADR-0092).
fn tree(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/audit-log-tests")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("create test tree");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    std::fs::canonicalize(&root).expect("canonicalize")
}

fn write_private(path: &Path, contents: &str) {
    std::fs::write(path, contents).expect("write");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// The server's stderr lines, read on a thread so a test can wait for
/// one with a deadline.
fn stderr_lines(child: &mut Child) -> mpsc::Receiver<String> {
    let stderr = child.stderr.take().expect("stderr");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

/// Collects lines until one names `event`, which it returns as well.
fn until(rx: &mpsc::Receiver<String>, seen: &mut Vec<String>, event: &str) -> String {
    let needle = format!(r#""event":"{event}""#);
    loop {
        let line = rx
            .recv_timeout(Duration::from_secs(20))
            .unwrap_or_else(|_| panic!("no {event} line; so far: {seen:#?}"));
        seen.push(line.clone());
        if line.contains(&needle) {
            return line;
        }
    }
}

/// The top-level keys of one JSON object line, in order.
fn keys(line: &str) -> Vec<String> {
    let (mut keys, mut depth, mut in_string, mut escaped) = (Vec::new(), 0, false, false);
    let (mut current, mut last_string) = (String::new(), None);
    for c in line.chars() {
        if in_string {
            match c {
                _ if escaped => {
                    escaped = false;
                    current.push(c);
                }
                '\\' => escaped = true,
                '"' => {
                    in_string = false;
                    last_string = Some(std::mem::take(&mut current));
                }
                _ => current.push(c),
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '{' | '[' => depth += 1,
            '}' | ']' => depth -= 1,
            ':' if depth == 1 => keys.extend(last_string.take()),
            ',' => last_string = None,
            _ => {}
        }
    }
    keys
}

/// The line for `event` among `lines`, after checking that its keys are
/// the envelope, then `event`, then `rest` (RFC-0014 §2, §3).
fn line_of<'a>(lines: &'a [String], event: &str, rest: &[&str]) -> &'a str {
    let line = lines
        .iter()
        .find(|l| l.contains(&format!(r#""event":"{event}""#)))
        .unwrap_or_else(|| panic!("no {event} line in {lines:#?}"));
    let mut want = vec!["schema_version", "timestamp", "level", "event"];
    want.extend(rest);
    assert_eq!(keys(line), want, "{line}");
    assert!(line.starts_with(r#"{"schema_version":1,"#), "{line}");
    line
}

fn value<'a>(line: &'a str, key: &str) -> &'a str {
    line.split(&format!(r#""{key}":""#))
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("no string {key} in {line}"))
}

/// A composite host key file in `root`, and an `authorized_keys` there
/// listing `client`. The file is written in `ssh-keygen`'s layout: the
/// CI runners' OpenSSH predates `ssh-keygen -t mldsa44-ed25519` (10.6),
/// and the interop gate loads one `ssh-keygen` made.
fn host_key_and_authorized_keys(root: &Path, client: &SigningKey) -> (PathBuf, HostKey, PathBuf) {
    let host_key_path = root.join("hostkey");
    write_private(&host_key_path, &CompositeKey::openssh_pem(&[33u8; 64]));
    let host_key = HostKey::from_openssh_pem(&std::fs::read_to_string(&host_key_path).unwrap())
        .expect("host key");
    let authorized_keys = root.join("authorized_keys");
    let client_line =
        std::fs::read_to_string(temp_authorized_keys(client)).expect("client key line");
    write_private(&authorized_keys, &client_line);
    (host_key_path, host_key, authorized_keys)
}

#[tokio::test]
async fn an_exec_session_writes_every_catalogue_line_whatever_rust_log_says() {
    let root = tree("session");
    let (host_key_path, host_key, authorized_keys) =
        host_key_and_authorized_keys(&root, &SigningKey::from_bytes(&[77u8; 32]));
    // The flag overrides the file's `listen`: one `server.config_override`.
    let config = root.join("config.toml");
    write_private(
        &config,
        "schema_version = 1\n\n[server]\nlisten = \"127.0.0.1:0\"\n",
    );

    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_quantumssh"))
            .arg("--config")
            .arg(&config)
            .args(["--listen", "127.0.0.1:0", "--log-format", "json"])
            .arg("--host-key")
            .arg(&host_key_path)
            .arg("--authorized-keys")
            .arg(&authorized_keys)
            .env("RUST_LOG", "off")
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the server"),
    );
    let rx = stderr_lines(&mut server.0);
    let mut seen = Vec::new();
    let started = until(&rx, &mut seen, "server.started");
    let addr = value(&started, "listen_addr").parse().expect("listen_addr");

    let (mut stream, mut client) = authenticate(addr, &host_key).await;
    client.write_sealed(&mut stream, &channel_open(0)).await;
    let chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_exec(chan, b"echo hi"))
        .await;
    let (_out, _err, exit) = collect_session(&mut client, &mut stream, chan).await;
    assert_eq!(exit, Some(0));
    drop(stream);
    until(&rx, &mut seen, "connection.closed");

    let canonical = std::fs::canonicalize(&config).unwrap();
    let override_line = line_of(&seen, "server.config_override", &["key"]);
    assert_eq!(value(override_line, "key"), "server.listen");
    let started = line_of(
        &seen,
        "server.started",
        // RFC-0019 §6: `identity_mode` on every start, in both modes.
        &[
            "listen_addr",
            "host_key_fingerprint",
            "config_file",
            "identity_mode",
        ],
    );
    assert_eq!(value(started, "config_file"), canonical.to_str().unwrap());
    assert_eq!(
        value(started, "host_key_fingerprint"),
        host_key.fingerprint_sha256()
    );
    let peer = ["peer_addr"];
    line_of(&seen, "connection.accepted", &peer);
    line_of(
        &seen,
        "kex.completed",
        &["peer_addr", "kex_algorithm", "host_key_algorithm"],
    );
    let succeeded = line_of(
        &seen,
        "auth.succeeded",
        &[
            "peer_addr",
            "authenticated_identity",
            "auth_method",
            "user_key_algorithm",
        ],
    );
    // ADR-0103: the algorithm of the key that signed.
    assert_eq!(value(succeeded, "user_key_algorithm"), "ssh-ed25519");
    let session = [
        "peer_addr",
        "authenticated_identity",
        "executing_uid",
        "command",
        "request_type",
        "pty",
    ];
    line_of(&seen, "exec.started", &session);
    let finished = [
        &session[..],
        &["exit_status", "bytes_received", "bytes_sent"],
    ]
    .concat();
    line_of(&seen, "exec.finished", &finished);
    line_of(&seen, "connection.closed", &["peer_addr", "reason"]);
    // `RUST_LOG=off` leaves diagnostics out and every catalogue line in.
    assert!(seen.iter().all(|l| l.contains(r#""event":""#)), "{seen:#?}");
}

#[tokio::test]
async fn a_certificate_session_adds_the_four_cert_fields() {
    // ADR-0051 end to end: `[auth] trusted_user_ca_keys` (ADR-0050 §3),
    // then the conditional fields on `auth.succeeded` and both `exec.*`.
    let root = tree("certificate");
    let (host_key_path, host_key, authorized_keys) =
        host_key_and_authorized_keys(&root, &SigningKey::from_bytes(&[77u8; 32]));
    let ca_keys = root.join("trusted_user_ca_keys");
    let ca_line = std::fs::read_to_string(temp_ca_keys(&test_ca())).expect("CA line");
    write_private(&ca_keys, &ca_line);
    let config = root.join("config.toml");
    write_private(
        &config,
        &format!(
            "schema_version = 1\n\n[auth]\ntrusted_user_ca_keys = \"{}\"\n",
            ca_keys.display()
        ),
    );

    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_quantumssh"))
            .arg("--config")
            .arg(&config)
            .args(["--listen", "127.0.0.1:0", "--log-format", "json"])
            .arg("--host-key")
            .arg(&host_key_path)
            .arg("--authorized-keys")
            .arg(&authorized_keys)
            .env("RUST_LOG", "off")
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the server"),
    );
    let rx = stderr_lines(&mut server.0);
    let mut seen = Vec::new();
    let started = until(&rx, &mut seen, "server.started");
    let addr = value(&started, "listen_addr").parse().expect("listen_addr");

    let cert_blob = user_cert(&test_ca(), &[b"testuser"], u64::MAX, true);
    let (mut stream, mut client) = authenticate_with_cert(addr, &host_key, &cert_blob).await;
    client.write_sealed(&mut stream, &channel_open(0)).await;
    let chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_exec(chan, b"true"))
        .await;
    let (_out, _err, exit) = collect_session(&mut client, &mut stream, chan).await;
    assert_eq!(exit, Some(0));
    drop(stream);
    until(&rx, &mut seen, "connection.closed");

    let cert = [
        "cert_key_id",
        "cert_serial",
        "cert_ca_fingerprint",
        "cert_principal",
    ];
    let succeeded = line_of(
        &seen,
        "auth.succeeded",
        &[
            &[
                "peer_addr",
                "authenticated_identity",
                "auth_method",
                "user_key_algorithm",
            ][..],
            &cert,
        ]
        .concat(),
    );
    // ADR-0103: the certified key's algorithm, not the certificate's type.
    assert_eq!(value(succeeded, "user_key_algorithm"), "ssh-ed25519");
    let fingerprint = |blob: &[u8]| {
        let digest = sha2::Sha256::digest(blob);
        format!(
            "SHA256:{}",
            quantumssh_core::host_key::base64_encode_nopad(&digest)
        )
    };
    // RFC-0014 §6: the identity stays the certified key's fingerprint.
    assert_eq!(
        value(succeeded, "authenticated_identity"),
        fingerprint(&auth_test_blob(&cert_user_key().verifying_key()))
    );
    let session = [
        "peer_addr",
        "authenticated_identity",
        "executing_uid",
        "command",
        "request_type",
        "pty",
    ];
    let started = line_of(&seen, "exec.started", &[&session[..], &cert].concat());
    for line in [succeeded, started] {
        assert_eq!(value(line, "cert_key_id"), "testuser@ci");
        assert_eq!(value(line, "cert_serial"), "7");
        assert_eq!(
            value(line, "cert_ca_fingerprint"),
            fingerprint(&test_ca().public_key_blob())
        );
        assert_eq!(value(line, "cert_principal"), "testuser");
    }
    let finished = [
        &session[..],
        &["exit_status", "bytes_received", "bytes_sent"],
        &cert,
    ]
    .concat();
    line_of(&seen, "exec.finished", &finished);
}

#[test]
fn a_missing_config_file_is_one_config_error_line() {
    let root = tree("missing");
    let missing = root.join("absent.toml");
    let output = Command::new(env!("CARGO_BIN_EXE_quantumssh"))
        .arg("--config")
        .arg(&missing)
        .args(["--log-format", "json"])
        .env("RUST_LOG", "off")
        .output()
        .expect("run the server");
    assert!(!output.status.success());
    let lines: Vec<String> = String::from_utf8(output.stderr)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(lines.len(), 1, "{lines:#?}");
    let line = line_of(
        &lines,
        "server.config_error",
        &["class", "error", "config_file"],
    );
    assert!(line.contains(r#""level":"ERROR""#), "{line}");
    assert_eq!(value(line, "class"), "file_unavailable");
    // StrictModes failed, so the path is the one given.
    assert_eq!(value(line, "config_file"), missing.to_str().unwrap());
}

/// The `server.config_error` line of a server started with `config`, the
/// host key and `authorized_keys`, which must fail to start.
fn startup_error(config: &Path, host_key_path: &Path, authorized_keys: &Path) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_quantumssh"))
        .arg("--config")
        .arg(config)
        .args(["--listen", "127.0.0.1:0", "--log-format", "json"])
        .arg("--host-key")
        .arg(host_key_path)
        .arg("--authorized-keys")
        .arg(authorized_keys)
        .env("RUST_LOG", "off")
        .output()
        .expect("run the server");
    assert!(!output.status.success());
    let lines: Vec<String> = String::from_utf8(output.stderr)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    line_of(
        &lines,
        "server.config_error",
        &["class", "error", "config_file"],
    )
    .to_string()
}

#[test]
fn a_user_key_sharing_a_component_with_the_host_key_stops_the_server() {
    // ADR-0101 §2: both places and the component, under
    // `invalid_authorized_keys`.
    let root = tree("key-reuse");
    let (host_key_path, host_key, authorized_keys) =
        host_key_and_authorized_keys(&root, &SigningKey::from_bytes(&[77u8; 32]));
    let host_line = format!(
        "ssh-mldsa44-ed25519 {} reused\n",
        quantumssh_core::host_key::base64_encode_nopad(&host_key.public_key_blob())
    );
    write_private(&authorized_keys, &host_line);
    let config = root.join("config.toml");
    write_private(&config, "schema_version = 1\n");
    let line = startup_error(&config, &host_key_path, &authorized_keys);
    assert_eq!(value(&line, "class"), "invalid_authorized_keys");
    let expected = format!(
        "host key and {}, line 1 share their ML-DSA-44 key",
        authorized_keys.display()
    );
    assert!(line.contains(&expected), "{line}");
}

#[test]
fn the_switch_stops_the_server_on_an_ed25519_line() {
    // ADR-0102 §2: the file and the line, and that the switch is set.
    let root = tree("refuse-ed25519");
    let (host_key_path, _host_key, authorized_keys) =
        host_key_and_authorized_keys(&root, &SigningKey::from_bytes(&[77u8; 32]));
    let config = root.join("config.toml");
    write_private(
        &config,
        "schema_version = 1\n\n[auth]\nrefuse_ed25519_user_keys = true\n",
    );
    let line = startup_error(&config, &host_key_path, &authorized_keys);
    assert_eq!(value(&line, "class"), "invalid_authorized_keys");
    assert!(
        line.contains(
            "line 1: ssh-ed25519 user keys are refused because auth.refuse_ed25519_user_keys is set"
        ),
        "{line}"
    );
}

#[test]
fn a_cert_authority_line_in_trusted_user_ca_keys_stops_the_server() {
    // ADR-0050 §3: the CA file follows the `authorized_keys` rules, so an
    // options field (ADR-0040) is `invalid_trusted_user_ca_keys`.
    let root = tree("ca-options");
    let (host_key_path, _host_key, authorized_keys) =
        host_key_and_authorized_keys(&root, &SigningKey::from_bytes(&[77u8; 32]));
    let ca_keys = root.join("trusted_user_ca_keys");
    let ca_line = std::fs::read_to_string(temp_ca_keys(&test_ca())).expect("CA line");
    write_private(&ca_keys, &format!("cert-authority {ca_line}"));
    let config = root.join("config.toml");
    write_private(
        &config,
        &format!(
            "schema_version = 1\n\n[auth]\ntrusted_user_ca_keys = \"{}\"\n",
            ca_keys.display()
        ),
    );
    let output = Command::new(env!("CARGO_BIN_EXE_quantumssh"))
        .arg("--config")
        .arg(&config)
        .args(["--listen", "127.0.0.1:0", "--log-format", "json"])
        .arg("--host-key")
        .arg(&host_key_path)
        .arg("--authorized-keys")
        .arg(&authorized_keys)
        .env("RUST_LOG", "off")
        .output()
        .expect("run the server");
    assert!(!output.status.success());
    let lines: Vec<String> = String::from_utf8(output.stderr)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    let line = line_of(
        &lines,
        "server.config_error",
        &["class", "error", "config_file"],
    );
    assert_eq!(value(line, "class"), "invalid_trusted_user_ca_keys");
    assert!(
        line.contains("line 1: key options are not enforced"),
        "{line}"
    );
}
