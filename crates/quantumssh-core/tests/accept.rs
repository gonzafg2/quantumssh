//! Integration tests for the Phase 1 contract: the full post-quantum
//! handshake (M2–M3), publickey authentication (M4), and the channel
//! layer with single-command `exec` (M5).
//! — version exchange, ADR-0021 KEXINIT negotiation, the hybrid
//! `mlkem768x25519-sha256` exchange with a verified host-key
//! signature, NEWKEYS, AEAD transport, service request, the
//! `ssh-userauth` publickey loop, and the one `session` channel /
//! `exec` flow (open → exec → data → exit-status → close, ADR-0023).
//! Also retains M3-level denial and rejection paths.

mod support;

use support::*;

use ed25519_dalek::SigningKey;
use quantumssh_core::admission::Limits;
use quantumssh_core::auth;
use quantumssh_core::cert;
use quantumssh_core::kex;
use quantumssh_core::transport::RekeyThresholds;
use quantumssh_core::wire::{Reader, Writer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Duration, timeout};

#[tokio::test]
async fn full_handshake_then_encrypted_ext_info_and_service_denial_chacha20() {
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let mut stream = connect(addr).await;
    let (mut client, _session_id, _server_id) = establish(
        &mut stream,
        &host_key,
        OPENSSH_KEX_EXT_INFO,
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
        "chacha20-poly1305@openssh.com",
    )
    .await;

    // ext-info-c was offered: the server's first encrypted packet
    // must be EXT_INFO with server-sig-algs naming both user-key
    // algorithms (RFC 8308; ADR-0021, ADR-0100 §6).
    let ext_info = client.read_sealed(&mut stream).await;
    let mut r = Reader::new(&ext_info);
    assert_eq!(r.byte().unwrap(), kex::SSH_MSG_EXT_INFO);
    assert_eq!(r.uint32().unwrap(), 1, "exactly one extension");
    assert_eq!(r.string(64).unwrap(), b"server-sig-algs");
    assert_eq!(r.string(64).unwrap(), b"ssh-mldsa44-ed25519,ssh-ed25519");
    r.finish().unwrap();

    // Service denied for an unsupported service.
    client
        .write_sealed(&mut stream, &unsupported_service_request())
        .await;
    let denial = client.read_sealed(&mut stream).await;
    assert_service_denied(&denial);
}

#[tokio::test]
async fn full_handshake_with_aes256_gcm_and_no_ext_info() {
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let mut stream = connect(addr).await;
    // Client prefers AES-GCM and does not offer ext-info-c: no
    // EXT_INFO may arrive, and the GCM path must carry the exchange.
    let (mut client, _session_id, _server_id) = establish(
        &mut stream,
        &host_key,
        OPENSSH_KEX_PLAIN,
        "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com",
        "aes256-gcm@openssh.com",
    )
    .await;

    client
        .write_sealed(&mut stream, &unsupported_service_request())
        .await;
    let denial = client.read_sealed(&mut stream).await;
    assert_service_denied(&denial);
}

#[tokio::test]
async fn tampered_encrypted_packet_drops_the_connection() {
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let mut stream = connect(addr).await;
    let (mut client, _session_id, _server_id) = establish(
        &mut stream,
        &host_key,
        OPENSSH_KEX_PLAIN,
        "chacha20-poly1305@openssh.com",
        "chacha20-poly1305@openssh.com",
    )
    .await;

    // Seal a legitimate service request, then flip one ciphertext bit.
    let mut packet = client
        .tx
        .seal(client.seq_tx, &service_request_payload())
        .expect("seal");
    let mid = packet.len() / 2;
    packet[mid] ^= 0x01;
    stream.write_all(&packet).await.expect("write tampered");

    // Fail closed: the server terminates without yielding anything an
    // unauthenticated peer could use (a DISCONNECT may or may not
    // make it out before the reset; the connection must die).
    let mut data = Vec::new();
    let outcome = timeout(TEST_BUDGET, stream.read_to_end(&mut data))
        .await
        .expect("server must drop the connection within the budget");
    match outcome {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(e) => panic!("unexpected read error: {e}"),
    }
}

#[tokio::test]
async fn non_hybrid_client_is_disconnected_with_code_3() {
    let (addr, _) = start_server(Duration::from_secs(30)).await;
    let mut stream = connect(addr).await;
    read_server_id(&mut stream).await;
    stream.write_all(CLIENT_ID).await.unwrap();
    stream.write_all(b"\r\n").await.unwrap();
    let _i_s = read_packet(&mut stream).await;

    // Classical-only KEXINIT (the ADR-0020 negative interop case).
    let mut w = Writer::new();
    w.put_byte(kex::SSH_MSG_KEXINIT);
    w.put_bytes(&[7u8; 16]);
    w.put_name_list("curve25519-sha256,kex-strict-c-v00@openssh.com");
    w.put_name_list("ssh-mldsa44-ed25519");
    w.put_name_list("chacha20-poly1305@openssh.com");
    w.put_name_list("chacha20-poly1305@openssh.com");
    w.put_name_list("hmac-sha2-256");
    w.put_name_list("hmac-sha2-256");
    w.put_name_list("none");
    w.put_name_list("none");
    w.put_name_list("");
    w.put_name_list("");
    w.put_boolean(false);
    w.put_uint32(0);
    write_packet(&mut stream, &w.into_bytes()).await;

    expect_disconnect(&mut stream, kex::DISCONNECT_KEY_EXCHANGE_FAILED).await;
}

/// ADR-0047: a client limited to `ssh-ed25519` host keys gets no
/// fallback.
#[tokio::test]
async fn an_ed25519_only_client_is_disconnected_with_code_3() {
    let (addr, _) = start_server(Duration::from_secs(30)).await;
    let mut stream = connect(addr).await;
    read_server_id(&mut stream).await;
    stream.write_all(CLIENT_ID).await.unwrap();
    stream.write_all(b"\r\n").await.unwrap();
    let _i_s = read_packet(&mut stream).await;

    let mut w = Writer::new();
    w.put_byte(kex::SSH_MSG_KEXINIT);
    w.put_bytes(&[7u8; 16]);
    w.put_name_list("mlkem768x25519-sha256,kex-strict-c-v00@openssh.com");
    w.put_name_list("ssh-ed25519");
    w.put_name_list("chacha20-poly1305@openssh.com");
    w.put_name_list("chacha20-poly1305@openssh.com");
    w.put_name_list("hmac-sha2-256");
    w.put_name_list("hmac-sha2-256");
    w.put_name_list("none");
    w.put_name_list("none");
    w.put_name_list("");
    w.put_name_list("");
    w.put_boolean(false);
    w.put_uint32(0);
    write_packet(&mut stream, &w.into_bytes()).await;

    expect_disconnect(&mut stream, kex::DISCONNECT_KEY_EXCHANGE_FAILED).await;
}

#[tokio::test]
async fn missing_strict_kex_is_disconnected_with_code_3() {
    let (addr, _) = start_server(Duration::from_secs(30)).await;
    let mut stream = connect(addr).await;
    read_server_id(&mut stream).await;
    stream.write_all(CLIENT_ID).await.unwrap();
    stream.write_all(b"\r\n").await.unwrap();
    let _i_s = read_packet(&mut stream).await;

    let mut w = Writer::new();
    w.put_byte(kex::SSH_MSG_KEXINIT);
    w.put_bytes(&[7u8; 16]);
    w.put_name_list("mlkem768x25519-sha256"); // no kex-strict-c
    w.put_name_list("ssh-mldsa44-ed25519");
    w.put_name_list("chacha20-poly1305@openssh.com");
    w.put_name_list("chacha20-poly1305@openssh.com");
    w.put_name_list("hmac-sha2-256");
    w.put_name_list("hmac-sha2-256");
    w.put_name_list("none");
    w.put_name_list("none");
    w.put_name_list("");
    w.put_name_list("");
    w.put_boolean(false);
    w.put_uint32(0);
    write_packet(&mut stream, &w.into_bytes()).await;

    expect_disconnect(&mut stream, kex::DISCONNECT_KEY_EXCHANGE_FAILED).await;
}

#[tokio::test]
async fn ignore_message_before_kexinit_is_terminated() {
    // Strict-kex: the first packet must be KEXINIT; SSH_MSG_IGNORE
    // (2) — the Terrapin injection primitive — terminates.
    let (addr, _) = start_server(Duration::from_secs(30)).await;
    let mut stream = connect(addr).await;
    read_server_id(&mut stream).await;
    stream.write_all(CLIENT_ID).await.unwrap();
    stream.write_all(b"\r\n").await.unwrap();
    let _i_s = read_packet(&mut stream).await;

    write_packet(&mut stream, &[2u8, 0, 0, 0, 0]).await; // SSH_MSG_IGNORE
    expect_disconnect(&mut stream, kex::DISCONNECT_PROTOCOL_ERROR).await;
}

#[tokio::test]
async fn slow_handshake_is_closed_at_the_budget() {
    // Threat model §5.1.3: a silent client is cut at the deadline.
    let (addr, _) = start_server(Duration::from_millis(200)).await;
    let mut stream = connect(addr).await;
    let _ = read_server_id(&mut stream).await;
    // Send nothing further; the server must close within its budget.
    let mut buf = [0u8; 256];
    loop {
        match timeout(TEST_BUDGET, stream.read(&mut buf))
            .await
            .expect("server closes within budget")
        {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break,
            Err(e) => panic!("unexpected read error: {e}"),
        }
    }
}

#[tokio::test]
async fn malformed_identification_is_rejected() {
    let (addr, _) = start_server(Duration::from_secs(30)).await;
    let mut stream = connect(addr).await;
    stream.write_all(b"HTTP/1.1 GET /\r\n").await.unwrap();
    // Server sends its banner then closes without a KEXINIT exchange.
    let _ = read_server_id(&mut stream).await;
    let mut data = Vec::new();
    let n = timeout(TEST_BUDGET, stream.read_to_end(&mut data))
        .await
        .expect("close within budget")
        .unwrap_or(0);
    assert_eq!(n, 0, "no packets after a rejected identification");
}

#[tokio::test]
async fn channel_open_session_then_exec_echo() {
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_exec(server_chan, b"echo hello"))
        .await;

    let (stdout, _stderr, exit) = collect_session(&mut client, &mut stream, server_chan).await;
    assert_eq!(stdout, b"hello\n");
    assert_eq!(exit, Some(0));
    client
        .write_sealed(&mut stream, &channel_one_field(CH_CLOSE, server_chan))
        .await;
}

/// RFC-0002: the command runs in the service account's `$HOME`, not in
/// the directory the server was started from (the test's crate
/// directory here, `/` under systemd).
#[tokio::test]
async fn exec_runs_in_the_home_directory() {
    let home = std::env::var_os("HOME").expect("HOME is set for the test");
    let expected = std::fs::canonicalize(&home).expect("HOME exists");
    assert_ne!(
        std::env::current_dir().expect("cwd"),
        expected,
        "the test needs a working directory other than HOME"
    );
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_exec(server_chan, b"pwd -P"))
        .await;

    let (stdout, _stderr, exit) = collect_session(&mut client, &mut stream, server_chan).await;
    assert_eq!(exit, Some(0));
    let pwd = String::from_utf8(stdout).expect("utf-8");
    assert_eq!(std::path::Path::new(pwd.trim_end()), expected);
}

#[tokio::test]
async fn exec_cat_echoes_stdin() {
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_exec(server_chan, b"cat"))
        .await;
    client
        .write_sealed(&mut stream, &channel_data(server_chan, b"ping"))
        .await;
    client
        .write_sealed(&mut stream, &channel_one_field(CH_EOF, server_chan))
        .await;

    let (stdout, _stderr, exit) = collect_session(&mut client, &mut stream, server_chan).await;
    assert_eq!(stdout, b"ping");
    assert_eq!(exit, Some(0));
    client
        .write_sealed(&mut stream, &channel_one_field(CH_CLOSE, server_chan))
        .await;
}

#[tokio::test]
async fn signal_death_sends_exit_signal_instead_of_exit_status() {
    // ADR-0038 §8: a death by a listed signal is reported by name.
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_exec(server_chan, b"kill -TERM $$"))
        .await;

    let mut requests = Vec::new();
    loop {
        let pkt = client.read_sealed(&mut stream).await;
        let mut r = Reader::new(&pkt);
        match r.byte().unwrap() {
            CH_REQUEST => {
                let _ = r.uint32().unwrap();
                let req = r.string(64).unwrap().to_vec();
                assert!(!r.boolean().unwrap(), "want_reply must be false");
                if req == b"exit-signal" {
                    let name = r.string(64).unwrap().to_vec();
                    let core_dumped = r.boolean().unwrap();
                    assert_eq!(r.string(64).unwrap(), b"", "empty message");
                    assert_eq!(r.string(64).unwrap(), b"", "empty language tag");
                    requests.push((req, Some((name, core_dumped))));
                } else {
                    requests.push((req, None));
                }
            }
            CH_CLOSE => break,
            _ => {}
        }
    }
    assert_eq!(
        requests,
        vec![(b"exit-signal".to_vec(), Some((b"TERM".to_vec(), false)))],
        "exactly one exit-signal, and no exit-status"
    );
}

#[tokio::test]
async fn exec_stderr_is_extended_data() {
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_exec(server_chan, b"echo oops 1>&2"))
        .await;

    let (stdout, stderr, exit) = collect_session(&mut client, &mut stream, server_chan).await;
    assert_eq!(stdout, b"");
    assert_eq!(stderr, b"oops\n");
    assert_eq!(exit, Some(0));
    client
        .write_sealed(&mut stream, &channel_one_field(CH_CLOSE, server_chan))
        .await;
}

#[tokio::test]
async fn second_channel_open_is_refused() {
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let _server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    // A second open is refused; the first channel survives.
    client.write_sealed(&mut stream, &channel_open(1)).await;
    let reply = client.read_sealed(&mut stream).await;
    let mut r = Reader::new(&reply);
    assert_eq!(r.byte().unwrap(), CH_OPEN_FAILURE);
    assert_eq!(r.uint32().unwrap(), 1); // recipient echoes our second sender
    assert_eq!(r.uint32().unwrap(), 1); // ADMINISTRATIVELY_PROHIBITED
}

#[tokio::test]
async fn non_session_channel_type_is_refused() {
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client
        .write_sealed(&mut stream, &channel_open_type(0, b"direct-tcpip"))
        .await;
    let reply = client.read_sealed(&mut stream).await;
    let mut r = Reader::new(&reply);
    assert_eq!(r.byte().unwrap(), CH_OPEN_FAILURE);
    assert_eq!(r.uint32().unwrap(), 0); // recipient echoes our sender
    assert_eq!(r.uint32().unwrap(), 3); // UNKNOWN_CHANNEL_TYPE
}

#[tokio::test]
async fn zero_max_packet_is_rejected() {
    // A zero maximum_packet_size would stall flush_output forever (DoS);
    // the server must fail closed at channel open.
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    let mut w = Writer::new();
    w.put_byte(CH_OPEN);
    w.put_string(b"session");
    w.put_uint32(0);
    w.put_uint32(2 * 1024 * 1024);
    w.put_uint32(0); // maximum_packet_size = 0
    client.write_sealed(&mut stream, &w.into_bytes()).await;

    let reply = client.read_sealed(&mut stream).await;
    assert_eq!(reply.first(), Some(&kex::SSH_MSG_DISCONNECT));
}

#[tokio::test]
async fn pty_req_without_a_helper_is_refused() {
    // ADR-0038 §5: with no helper executable configured, the library never
    // spawns one, so every `pty-req` is refused.
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(
            &mut stream,
            &channel_pty_req(server_chan, b"xterm", 80, 24, &[]),
        )
        .await;
    let reply = client.read_sealed(&mut stream).await;
    assert_eq!(reply.first(), Some(&CH_FAILURE));
}

#[tokio::test]
async fn subsystem_without_a_helper_is_refused() {
    // ADR-0041 §1: with no helper executable, `subsystem` is refused.
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_subsystem(server_chan, b"sftp"))
        .await;
    let reply = client.read_sealed(&mut stream).await;
    assert_eq!(reply.first(), Some(&CH_FAILURE));
}

#[tokio::test]
async fn malformed_pty_req_disconnects() {
    // ADR-0038 §2: a field that fails to parse is a protocol error.
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_request(server_chan, b"pty-req"))
        .await;
    let reply = client.read_sealed(&mut stream).await;
    assert_eq!(reply.first(), Some(&kex::SSH_MSG_DISCONNECT));
}

#[tokio::test]
async fn window_change_without_a_pty_is_refused() {
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_window_change(server_chan, 100, 40))
        .await;
    let reply = client.read_sealed(&mut stream).await;
    assert_eq!(reply.first(), Some(&CH_FAILURE));
}

#[tokio::test]
async fn exec_cat_gets_stdin_sent_before_the_exec_first_and_in_order() {
    // Data that arrives before `exec` is held in one buffer and handed to
    // the command ahead of what follows; empty messages add nothing.
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    for data in [&b"one,"[..], b"", b"two,", b""] {
        client
            .write_sealed(&mut stream, &channel_data(server_chan, data))
            .await;
    }
    client
        .write_sealed(&mut stream, &channel_exec(server_chan, b"cat"))
        .await;
    for data in [&b""[..], b"three"] {
        client
            .write_sealed(&mut stream, &channel_data(server_chan, data))
            .await;
    }
    client
        .write_sealed(&mut stream, &channel_one_field(CH_EOF, server_chan))
        .await;

    let (stdout, _stderr, exit) = collect_session(&mut client, &mut stream, server_chan).await;
    assert_eq!(stdout, b"one,two,three");
    assert_eq!(exit, Some(0));
}

#[tokio::test]
async fn shell_without_a_pty_runs_on_pipes() {
    // ADR-0038 §1: `shell` without a PTY starts `/bin/sh` on pipes, like
    // `exec`, and reads its commands from stdin.
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_request(server_chan, b"shell"))
        .await;
    client
        .write_sealed(
            &mut stream,
            &channel_data(server_chan, b"echo hi; exit 3\n"),
        )
        .await;
    client
        .write_sealed(&mut stream, &channel_one_field(CH_EOF, server_chan))
        .await;
    let (stdout, _stderr, exit) = collect_session(&mut client, &mut stream, server_chan).await;
    assert!(
        stdout.windows(2).any(|w| w == b"hi"),
        "the shell ran the command: {stdout:?}"
    );
    assert_eq!(exit, Some(3));
}

#[tokio::test]
async fn client_early_close_kills_child() {
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    // A long-running command, then an immediate client close.
    client
        .write_sealed(&mut stream, &channel_exec(server_chan, b"sleep 30"))
        .await;
    client
        .write_sealed(&mut stream, &channel_one_field(CH_CLOSE, server_chan))
        .await;

    // The server kills the child and replies with its own CLOSE promptly
    // (it must not wait out the sleep).
    let mut saw_close = false;
    for _ in 0..20 {
        let pkt = client.read_sealed(&mut stream).await;
        if pkt.first() == Some(&CH_CLOSE) {
            saw_close = true;
            break;
        }
    }
    assert!(saw_close, "server must close after early client close");
}

#[tokio::test]
async fn early_close_after_exit_does_not_wait_on_a_left_behind_pipe_holder() {
    // #190: the leader exits normally, but its background job keeps the
    // output pipes open. A client close must still be answered promptly
    // (ADR-0023), not after the job ends.
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(
            &mut stream,
            &channel_exec(server_chan, b"sleep 30 & echo ready"),
        )
        .await;
    // `ready` is the leader's last act; give it a moment to exit.
    loop {
        let pkt = client.read_sealed(&mut stream).await;
        if pkt.first() == Some(&CH_DATA) {
            break;
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    client
        .write_sealed(&mut stream, &channel_one_field(CH_CLOSE, server_chan))
        .await;

    // Shorter than the read budget, so a hang fails this assertion.
    let closed = timeout(Duration::from_secs(3), async {
        loop {
            if client.read_sealed(&mut stream).await.first() == Some(&CH_CLOSE) {
                break;
            }
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "server must answer the client's close without waiting for the job"
    );
}

#[tokio::test]
async fn cancel_safety_under_load() {
    // 3 MiB of output exceeds the 2 MiB window, forcing many
    // WINDOW_ADJUST round-trips and repeated select! cancellation of the
    // resumable read — the real test of the cancel-safe framing.
    const N: usize = 3 * 1024 * 1024;
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(
            &mut stream,
            &channel_exec(server_chan, b"head -c 3145728 /dev/zero"),
        )
        .await;

    let (stdout, _stderr, exit) = collect_session(&mut client, &mut stream, server_chan).await;
    assert_eq!(stdout.len(), N, "exact byte count must survive the stream");
    assert!(stdout.iter().all(|&b| b == 0), "stream integrity");
    assert_eq!(exit, Some(0));
    client
        .write_sealed(&mut stream, &channel_one_field(CH_CLOSE, server_chan))
        .await;
}

#[tokio::test]
async fn stdin_past_the_window_flows_as_the_command_reads_it() {
    // ADR-0023: 3 MiB of stdin exceeds the server's 2 MiB window, which is
    // spent before the exec, so the rest can only be sent once the server
    // returns the window the command's reads free with WINDOW_ADJUST.
    const WINDOW: usize = 2 * 1024 * 1024;
    const PACKET: usize = 32 * 1024;
    const N: usize = 3 * 1024 * 1024;
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    let chunk = vec![b'x'; PACKET];
    for _ in 0..WINDOW / PACKET {
        client
            .write_sealed(&mut stream, &channel_data(server_chan, &chunk))
            .await;
    }
    client
        .write_sealed(&mut stream, &channel_exec(server_chan, b"wc -c"))
        .await;

    // Without a WINDOW_ADJUST the read below fails at its budget.
    let mut sent = WINDOW;
    let mut window = 0;
    while sent < N {
        let pkt = client.read_sealed(&mut stream).await;
        let mut r = Reader::new(&pkt);
        if r.byte().unwrap() != CH_WINDOW_ADJUST {
            continue; // CHANNEL_SUCCESS for the exec
        }
        let _ = r.uint32().unwrap();
        window += usize::try_from(r.uint32().unwrap()).unwrap();
        while sent < N && window > 0 {
            let n = PACKET.min(window).min(N - sent);
            client
                .write_sealed(&mut stream, &channel_data(server_chan, &chunk[..n]))
                .await;
            sent += n;
            window -= n;
        }
    }
    client
        .write_sealed(&mut stream, &channel_one_field(CH_EOF, server_chan))
        .await;

    let (stdout, _stderr, exit) = collect_session(&mut client, &mut stream, server_chan).await;
    let count = String::from_utf8(stdout).expect("utf-8");
    assert_eq!(
        count.trim().parse::<usize>(),
        Ok(N),
        "the command read every byte"
    );
    assert_eq!(exit, Some(0));
}

#[tokio::test]
async fn auth_failure_on_wrong_signature() {
    let auth_signing = SigningKey::from_bytes(&[77u8; 32]);
    let auth_vk = auth_signing.verifying_key();
    let key_blob = auth_test_blob(&auth_vk);

    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let mut stream = connect(addr).await;
    let (mut client, _session_id, _server_id) = establish(
        &mut stream,
        &host_key,
        OPENSSH_KEX_PLAIN,
        "chacha20-poly1305@openssh.com",
        "chacha20-poly1305@openssh.com",
    )
    .await;

    client
        .write_sealed(&mut stream, &service_request_payload())
        .await;
    let reply = client.read_sealed(&mut stream).await;
    assert_eq!(reply.first(), Some(&6));

    // Build a request with a tampered signature.
    let mut w = Writer::new();
    w.put_byte(auth::SSH_MSG_USERAUTH_REQUEST);
    w.put_string(b"testuser");
    w.put_string(b"ssh-connection");
    w.put_string(b"publickey");
    w.put_boolean(true);
    w.put_string(b"ssh-ed25519");
    w.put_string(&key_blob);
    // RFC 8709 §6 nested encoding with wrong raw signature bytes.
    let mut sig_blob = Writer::new();
    sig_blob.put_string(b"ssh-ed25519");
    sig_blob.put_string(&[0u8; 64]);
    w.put_string(&sig_blob.into_bytes());
    client.write_sealed(&mut stream, &w.into_bytes()).await;

    let auth_reply = client.read_sealed(&mut stream).await;
    assert_eq!(auth_reply.first(), Some(&auth::SSH_MSG_USERAUTH_FAILURE));
}

/// RFC-0019 §2: the first `USERAUTH_REQUEST` fixes the user name; a
/// later one that names another user ends the connection with
/// `SSH_DISCONNECT_PROTOCOL_ERROR` before its method is acted on.
#[tokio::test]
async fn auth_user_name_change_ends_the_connection() {
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let mut stream = connect(addr).await;
    let (mut client, _session_id, _server_id) = establish(
        &mut stream,
        &host_key,
        OPENSSH_KEX_PLAIN,
        "chacha20-poly1305@openssh.com",
        "chacha20-poly1305@openssh.com",
    )
    .await;
    client
        .write_sealed(&mut stream, &service_request_payload())
        .await;
    let reply = client.read_sealed(&mut stream).await;
    assert_eq!(reply.first(), Some(&6));

    // The first request, under "testuser", fails as any refused method does.
    let mut w = Writer::new();
    w.put_byte(auth::SSH_MSG_USERAUTH_REQUEST);
    w.put_string(b"testuser");
    w.put_string(b"ssh-connection");
    w.put_string(b"none");
    client.write_sealed(&mut stream, &w.into_bytes()).await;
    let reply = client.read_sealed(&mut stream).await;
    assert_eq!(reply.first(), Some(&auth::SSH_MSG_USERAUTH_FAILURE));

    // The same user again is still answered.
    client
        .write_sealed(&mut stream, &probe_auth_request(&unlisted_key_blob()))
        .await;
    let reply = client.read_sealed(&mut stream).await;
    assert_eq!(reply.first(), Some(&auth::SSH_MSG_USERAUTH_FAILURE));

    // Another user name ends the connection, even for a probe whose key
    // the server would otherwise look up.
    let mut w = Writer::new();
    w.put_byte(auth::SSH_MSG_USERAUTH_REQUEST);
    w.put_string(b"root");
    w.put_string(b"ssh-connection");
    w.put_string(b"publickey");
    w.put_boolean(false);
    w.put_string(b"ssh-ed25519");
    w.put_string(&unlisted_key_blob());
    client.write_sealed(&mut stream, &w.into_bytes()).await;
    let reply = client.read_sealed(&mut stream).await;
    let mut r = Reader::new(&reply);
    assert_eq!(r.byte().unwrap(), kex::SSH_MSG_DISCONNECT);
    assert_eq!(r.uint32().unwrap(), 2, "SSH_DISCONNECT_PROTOCOL_ERROR");
}

/// A well-formed `ssh-ed25519` blob of a key no test server lists: the
/// blob's type must be the request's algorithm (ADR-0100 §1).
fn unlisted_key_blob() -> Vec<u8> {
    auth_test_blob(&SigningKey::from_bytes(&[0xe0u8; 32]).verifying_key())
}

#[tokio::test]
async fn auth_rejects_non_publickey_method() {
    let auth_signing = SigningKey::from_bytes(&[77u8; 32]);
    let _auth_vk = auth_signing.verifying_key();

    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let mut stream = connect(addr).await;
    let (mut client, _session_id, _server_id) = establish(
        &mut stream,
        &host_key,
        OPENSSH_KEX_PLAIN,
        "chacha20-poly1305@openssh.com",
        "chacha20-poly1305@openssh.com",
    )
    .await;

    client
        .write_sealed(&mut stream, &service_request_payload())
        .await;
    let reply = client.read_sealed(&mut stream).await;
    assert_eq!(reply.first(), Some(&6));

    // Send "password" method.
    let mut w = Writer::new();
    w.put_byte(auth::SSH_MSG_USERAUTH_REQUEST);
    w.put_string(b"testuser");
    w.put_string(b"ssh-connection");
    w.put_string(b"password");
    w.put_boolean(false);
    w.put_string(b"hunter2");
    client.write_sealed(&mut stream, &w.into_bytes()).await;

    let auth_reply = client.read_sealed(&mut stream).await;
    let mut r = Reader::new(&auth_reply);
    assert_eq!(r.byte().unwrap(), auth::SSH_MSG_USERAUTH_FAILURE);
    let methods = r.name_list(64).unwrap();
    assert!(methods.contains("publickey"));
    assert!(!r.boolean().unwrap());
}

#[tokio::test]
async fn auth_pk_ok_then_signed_succeeds() {
    let auth_signing = SigningKey::from_bytes(&[77u8; 32]);
    let auth_vk = auth_signing.verifying_key();
    let key_blob = auth_test_blob(&auth_vk);

    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let mut stream = connect(addr).await;
    let (mut client, session_id, _server_id) = establish(
        &mut stream,
        &host_key,
        OPENSSH_KEX_PLAIN,
        "chacha20-poly1305@openssh.com",
        "chacha20-poly1305@openssh.com",
    )
    .await;

    client
        .write_sealed(&mut stream, &service_request_payload())
        .await;
    let reply = client.read_sealed(&mut stream).await;
    assert_eq!(reply.first(), Some(&6));

    // Probe without signature → PK_OK.
    client
        .write_sealed(&mut stream, &probe_auth_request(&key_blob))
        .await;
    let pk_ok = client.read_sealed(&mut stream).await;
    assert_eq!(pk_ok.first(), Some(&auth::SSH_MSG_USERAUTH_PK_OK));

    // Signed request → SUCCESS.
    client
        .write_sealed(
            &mut stream,
            &signed_auth_request(&auth_signing, &session_id, &key_blob),
        )
        .await;
    let success = client.read_sealed(&mut stream).await;
    assert_eq!(success, vec![auth::SSH_MSG_USERAUTH_SUCCESS]);
}

/// Sends the userauth `request` (built for the session id) on a fresh
/// connection and returns the server's reply.
async fn userauth_reply(
    addr: std::net::SocketAddr,
    host_key: &quantumssh_core::host_key::HostKey,
    request: impl Fn(&[u8; 32]) -> Vec<u8>,
) -> Vec<u8> {
    let mut stream = connect(addr).await;
    let (mut client, session_id, _server_id) = establish(
        &mut stream,
        host_key,
        OPENSSH_KEX_PLAIN,
        "chacha20-poly1305@openssh.com",
        "chacha20-poly1305@openssh.com",
    )
    .await;
    client
        .write_sealed(&mut stream, &service_request_payload())
        .await;
    assert_eq!(client.read_sealed(&mut stream).await.first(), Some(&6));
    client
        .write_sealed(&mut stream, &request(&session_id))
        .await;
    client.read_sealed(&mut stream).await
}

fn signed_cert_request(session_id: &[u8; 32], cert_blob: &[u8]) -> Vec<u8> {
    signed_auth_request_for(
        &cert_user_key(),
        session_id,
        cert::CERT_ALGORITHM.as_bytes(),
        cert_blob,
    )
}

#[tokio::test]
async fn certificate_probe_gets_pk_ok_naming_the_certificate_then_signs_in() {
    // ADR-0050 §5: the probe and the signed request run the same checks.
    let cert_blob = user_cert(&test_ca(), &[b"testuser"], u64::MAX, true);
    let (addr, host_key) = start_server_with_ca(None).await;

    let pk_ok = userauth_reply(addr, &host_key, |_| {
        probe_auth_request_for(cert::CERT_ALGORITHM.as_bytes(), &cert_blob)
    })
    .await;
    let mut r = Reader::new(&pk_ok);
    assert_eq!(r.byte().unwrap(), auth::SSH_MSG_USERAUTH_PK_OK);
    assert_eq!(r.string(64).unwrap(), cert::CERT_ALGORITHM.as_bytes());
    assert_eq!(r.string(4096).unwrap(), cert_blob.as_slice());

    let success = userauth_reply(addr, &host_key, |sid| signed_cert_request(sid, &cert_blob)).await;
    assert_eq!(success, vec![auth::SSH_MSG_USERAUTH_SUCCESS]);
}

#[tokio::test]
async fn refused_certificates_fail_like_an_unknown_key() {
    // ADR-0050 §5: the client learns no reason.
    let ca = test_ca();
    let untrusted = CompositeKey::from_seeds(&[93u8; 64]);
    let (addr, host_key) = start_server_with_ca(None).await;
    for cert_blob in [
        user_cert(&ca, &[b"someone-else"], u64::MAX, true),
        user_cert(&ca, &[b"testuser"], 1, true),
        user_cert(&untrusted, &[b"testuser"], u64::MAX, true),
    ] {
        let reply =
            userauth_reply(addr, &host_key, |sid| signed_cert_request(sid, &cert_blob)).await;
        assert_eq!(reply, auth::build_failure_payload(false));
    }
}

#[tokio::test]
async fn certificates_fail_without_trusted_user_ca_keys() {
    // ADR-0050 §3: the key is optional, and unset accepts no certificate.
    let cert_blob = user_cert(&test_ca(), &[b"testuser"], u64::MAX, true);
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let reply = userauth_reply(addr, &host_key, |sid| signed_cert_request(sid, &cert_blob)).await;
    assert_eq!(reply, auth::build_failure_payload(false));
}

#[tokio::test]
async fn a_bare_key_still_signs_in_next_to_trusted_cas() {
    let signing = SigningKey::from_bytes(&[77u8; 32]);
    let key_blob = auth_test_blob(&signing.verifying_key());
    let (addr, host_key) = start_server_with_ca(None).await;
    let reply = userauth_reply(addr, &host_key, |sid| {
        signed_auth_request(&signing, sid, &key_blob)
    })
    .await;
    assert_eq!(reply, vec![auth::SSH_MSG_USERAUTH_SUCCESS]);
}

// ---- ADR-0100 to ADR-0102: composite user keys ----

/// A `publickey` request for the composite key with each field given:
/// what no stock client sends (ADR-0062 §1).
fn composite_request(algorithm: &[u8], blob: &[u8], signature: Option<(&[u8], &[u8])>) -> Vec<u8> {
    let mut w = Writer::new();
    w.put_byte(auth::SSH_MSG_USERAUTH_REQUEST);
    w.put_string(b"testuser");
    w.put_string(b"ssh-connection");
    w.put_string(b"publickey");
    w.put_boolean(signature.is_some());
    w.put_string(algorithm);
    w.put_string(blob);
    if let Some((name, raw)) = signature {
        let mut sig = Writer::new();
        sig.put_string(name);
        sig.put_string(raw);
        w.put_string(&sig.into_bytes());
    }
    w.into_bytes()
}

fn assert_protocol_error(reply: &[u8]) {
    let mut r = Reader::new(reply);
    assert_eq!(r.byte().unwrap(), kex::SSH_MSG_DISCONNECT);
    assert_eq!(r.uint32().unwrap(), 2, "SSH_DISCONNECT_PROTOCOL_ERROR");
}

#[tokio::test]
async fn a_composite_key_probes_then_signs_in() {
    let key = composite_user_key();
    let blob = key.public_key_blob();
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let pk_ok = userauth_reply(addr, &host_key, |_| {
        probe_auth_request_for(b"ssh-mldsa44-ed25519", &blob)
    })
    .await;
    let mut r = Reader::new(&pk_ok);
    assert_eq!(r.byte().unwrap(), auth::SSH_MSG_USERAUTH_PK_OK);
    assert_eq!(r.string(64).unwrap(), b"ssh-mldsa44-ed25519");
    assert_eq!(r.string(2048).unwrap(), blob.as_slice());
    let success = userauth_reply(addr, &host_key, |sid| {
        signed_composite_request(&key, sid, b"ssh-mldsa44-ed25519", &blob)
    })
    .await;
    assert_eq!(success, vec![auth::SSH_MSG_USERAUTH_SUCCESS]);
}

/// ADR-0100 §1, §2: a composite field over its exact length, or a
/// signature named for another algorithm, ends the connection; a key
/// blob one byte short matches no key, and a signature one byte short
/// fails verification, each as a wrong key does.
#[tokio::test]
async fn composite_fields_are_checked_before_any_cryptographic_work() {
    let key = composite_user_key();
    let blob = key.public_key_blob();
    let alg: &[u8] = b"ssh-mldsa44-ed25519";
    let raw = [7u8; 2484];
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;

    let long_blob = [blob.as_slice(), &[0]].concat();
    let malformed = [
        composite_request(alg, &long_blob, None),
        composite_request(alg, &blob, Some((alg, &[7u8; 2485]))),
        composite_request(alg, &blob, Some((b"ssh-ed25519", &[7u8; 64]))),
        composite_request(b"ssh-ed25519", &blob, None),
    ];
    for request in malformed {
        let reply = userauth_reply(addr, &host_key, |_| request.clone()).await;
        assert_protocol_error(&reply);
    }

    let refused = [
        composite_request(alg, &blob[..blob.len() - 1], None),
        composite_request(alg, &blob, Some((alg, &raw[..2483]))),
        composite_request(alg, &blob, Some((alg, &raw))),
    ];
    for request in refused {
        let reply = userauth_reply(addr, &host_key, |_| request.clone()).await;
        assert_eq!(reply, auth::build_failure_payload(false));
    }
}

#[tokio::test]
async fn a_composite_certificate_probes_then_signs_in() {
    // ADR-0100 §4: `ssh-mldsa44-ed25519-cert`, signed by the composite
    // key it certifies.
    let cert_blob = composite_user_cert(&test_ca(), &[b"testuser"]);
    let alg = cert::COMPOSITE_CERT_ALGORITHM.as_bytes();
    let (addr, host_key) = start_server_with_ca(None).await;
    let pk_ok = userauth_reply(addr, &host_key, |_| probe_auth_request_for(alg, &cert_blob)).await;
    let mut r = Reader::new(&pk_ok);
    assert_eq!(r.byte().unwrap(), auth::SSH_MSG_USERAUTH_PK_OK);
    assert_eq!(r.string(64).unwrap(), alg);
    let success = userauth_reply(addr, &host_key, |sid| {
        signed_composite_request(&composite_user_key(), sid, alg, &cert_blob)
    })
    .await;
    assert_eq!(success, vec![auth::SSH_MSG_USERAUTH_SUCCESS]);
    // The Ed25519 certified key's signature does not stand in for it.
    let wrong = userauth_reply(addr, &host_key, |sid| {
        signed_auth_request_for(&cert_user_key(), sid, alg, &cert_blob)
    })
    .await;
    assert_protocol_error(&wrong);
}

/// ADR-0102 §2: with the switch, `server-sig-algs` names the composite
/// alone, an Ed25519 key or certificate is refused as an unsupported
/// type, each spending one attempt, and the composite still signs in.
#[tokio::test]
async fn the_switch_refuses_ed25519_and_keeps_the_composite() {
    let audited = AuthFailures::default();
    let _subscriber = tracing::subscriber::set_default(audited.clone());
    let (addr, host_key) = start_server_refusing_ed25519().await;
    let mut stream = connect(addr).await;
    let (mut client, _session_id, _server_id) = establish(
        &mut stream,
        &host_key,
        OPENSSH_KEX_EXT_INFO,
        "chacha20-poly1305@openssh.com",
        "chacha20-poly1305@openssh.com",
    )
    .await;
    let ext_info = client.read_sealed(&mut stream).await;
    let mut r = Reader::new(&ext_info);
    assert_eq!(r.byte().unwrap(), kex::SSH_MSG_EXT_INFO);
    assert_eq!(r.uint32().unwrap(), 1);
    assert_eq!(r.string(64).unwrap(), b"server-sig-algs");
    assert_eq!(r.string(64).unwrap(), b"ssh-mldsa44-ed25519");

    client
        .write_sealed(&mut stream, &service_request_payload())
        .await;
    assert_eq!(client.read_sealed(&mut stream).await.first(), Some(&6));
    let signing = SigningKey::from_bytes(&[77u8; 32]);
    let key_blob = auth_test_blob(&signing.verifying_key());
    let cert_blob = user_cert(&test_ca(), &[b"testuser"], u64::MAX, true);
    for request in [
        probe_auth_request(&key_blob),
        probe_auth_request_for(cert::CERT_ALGORITHM.as_bytes(), &cert_blob),
    ] {
        client.write_sealed(&mut stream, &request).await;
        let reply = client.read_sealed(&mut stream).await;
        assert_eq!(reply, auth::build_failure_payload(false));
    }
    assert_eq!(*audited.0.lock().expect("capture"), [1, 2]);
    let key = composite_user_key();
    let success = userauth_reply(addr, &host_key, |sid| {
        signed_composite_request(&key, sid, b"ssh-mldsa44-ed25519", &key.public_key_blob())
    })
    .await;
    assert_eq!(success, vec![auth::SSH_MSG_USERAUTH_SUCCESS]);
}

/// Records the `failure_count` of every `auth.failed` audit event. The
/// test runtime is single-threaded, so the spawned server's events reach
/// the thread's default subscriber.
#[derive(Clone, Default)]
struct AuthFailures(std::sync::Arc<std::sync::Mutex<Vec<u64>>>);

impl tracing::Subscriber for AuthFailures {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        #[derive(Default)]
        struct Fields {
            auth_failed: bool,
            count: Option<u64>,
        }
        impl tracing::field::Visit for Fields {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.auth_failed = format!("{value:?}").trim_matches('"') == "auth.failed";
                }
            }
            fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
                if field.name() == "failure_count" {
                    self.count = Some(value);
                }
            }
        }
        if event.metadata().target() != "audit" {
            return;
        }
        let mut fields = Fields::default();
        event.record(&mut fields);
        if let (true, Some(count)) = (fields.auth_failed, fields.count) {
            self.0.lock().expect("capture").push(count);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Spends the whole attempt budget with failing requests for an unknown
/// key: signed requests when `signed`, unsigned probes otherwise. The
/// attempt that exhausts the budget is audited like the others: twelve
/// failures, twelve `auth.failed` events with `failure_count` 1 to 12,
/// then the disconnect. Before, the twelfth was rejected before its
/// event.
async fn exhaust_auth_attempts(signed: bool) {
    let audited = AuthFailures::default();
    let _subscriber = tracing::subscriber::set_default(audited.clone());

    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let mut stream = connect(addr).await;
    let (mut client, _session_id, _server_id) = establish(
        &mut stream,
        &host_key,
        OPENSSH_KEX_PLAIN,
        "chacha20-poly1305@openssh.com",
        "chacha20-poly1305@openssh.com",
    )
    .await;

    client
        .write_sealed(&mut stream, &service_request_payload())
        .await;
    let reply = client.read_sealed(&mut stream).await;
    assert_eq!(reply.first(), Some(&6));

    for i in 0..12 {
        let mut w = Writer::new();
        w.put_byte(auth::SSH_MSG_USERAUTH_REQUEST);
        w.put_string(b"testuser");
        w.put_string(b"ssh-connection");
        w.put_string(b"publickey");
        w.put_boolean(signed);
        w.put_string(b"ssh-ed25519");
        w.put_string(&unlisted_key_blob());
        if signed {
            // RFC 8709 §6 nested encoding with wrong raw signature bytes.
            let mut sig_blob = Writer::new();
            sig_blob.put_string(b"ssh-ed25519");
            sig_blob.put_string(&[0u8; 64]);
            w.put_string(&sig_blob.into_bytes());
        }
        client.write_sealed(&mut stream, &w.into_bytes()).await;

        let reply = client.read_sealed(&mut stream).await;
        if i < 11 {
            assert_eq!(
                reply.first(),
                Some(&auth::SSH_MSG_USERAUTH_FAILURE),
                "attempt {i}"
            );
        } else {
            let mut r = Reader::new(&reply);
            assert_eq!(r.byte().unwrap(), kex::SSH_MSG_DISCONNECT, "attempt {i}");
            assert_eq!(r.uint32().unwrap(), 11, "DISCONNECT_BY_APPLICATION");
            let counts = audited.0.lock().expect("capture").clone();
            assert_eq!(counts, (1..=12).collect::<Vec<u64>>());
            return;
        }
    }
}

#[tokio::test]
async fn max_auth_attempts_disconnects() {
    exhaust_auth_attempts(true).await;
}

#[tokio::test]
async fn max_auth_attempts_by_unknown_key_probes_disconnects() {
    exhaust_auth_attempts(false).await;
}

#[tokio::test]
async fn channel_messages_before_open_are_rejected() {
    // RFC 4254 §5.1: recipient ids exist only after CHANNEL_OPEN. Every
    // channel message for a never-opened channel is a protocol
    // violation, not something to answer (the type-state discipline).
    // Each frame is WELL-FORMED — the guard rejects on the message type
    // before parsing, so a malformed frame would not prove it is the
    // guard (not a parse error) doing the work. All five guarded types
    // are covered.
    let cases: [(&str, Vec<u8>); 5] = [
        ("CHANNEL_REQUEST", channel_request(0, b"exec")),
        ("CHANNEL_DATA", channel_data(0, b"x")),
        ("CHANNEL_WINDOW_ADJUST", window_adjust(0, 1)),
        ("CHANNEL_EOF", channel_one_field(CH_EOF, 0)),
        ("CHANNEL_CLOSE", channel_one_field(CH_CLOSE, 0)),
    ];
    for (label, frame) in cases {
        let (addr, host_key) = start_server(Duration::from_secs(30)).await;
        let (mut stream, mut client) = authenticate(addr, &host_key).await;
        client.write_sealed(&mut stream, &frame).await;
        let reply = client.read_sealed(&mut stream).await;
        assert_eq!(
            reply.first(),
            Some(&kex::SSH_MSG_DISCONNECT),
            "{label} must disconnect before open"
        );
    }
}

#[tokio::test]
async fn pk_ok_probes_spend_the_attempt_budget() {
    // A known-key probe (PK_OK) must count against MAX_AUTH_ATTEMPTS:
    // it is otherwise the only pre-auth message repeatable without
    // budget (threat model §5.3.1).
    let auth_signing = SigningKey::from_bytes(&[77u8; 32]);
    let auth_vk = auth_signing.verifying_key();
    let key_blob = auth_test_blob(&auth_vk);

    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let mut stream = connect(addr).await;
    let (mut client, _session_id, _server_id) = establish(
        &mut stream,
        &host_key,
        OPENSSH_KEX_PLAIN,
        "chacha20-poly1305@openssh.com",
        "chacha20-poly1305@openssh.com",
    )
    .await;

    client
        .write_sealed(&mut stream, &service_request_payload())
        .await;
    let reply = client.read_sealed(&mut stream).await;
    assert_eq!(reply.first(), Some(&6));

    for i in 0..12 {
        client
            .write_sealed(&mut stream, &probe_auth_request(&key_blob))
            .await;
        let reply = client.read_sealed(&mut stream).await;
        if i < 11 {
            assert_eq!(
                reply.first(),
                Some(&auth::SSH_MSG_USERAUTH_PK_OK),
                "probe {i}"
            );
        } else {
            let mut r = Reader::new(&reply);
            assert_eq!(r.byte().unwrap(), kex::SSH_MSG_DISCONNECT, "probe {i}");
            assert_eq!(r.uint32().unwrap(), 11, "DISCONNECT_BY_APPLICATION");
        }
    }
}

#[tokio::test]
async fn client_initiated_rekey_chacha() {
    rekey_roundtrip("chacha20-poly1305@openssh.com").await;
}

#[tokio::test]
async fn client_initiated_rekey_gcm() {
    // Guards the AES-GCM invocation-counter reset across a re-key.
    rekey_roundtrip("aes256-gcm@openssh.com").await;
}

#[tokio::test]
async fn rekey_under_the_longest_handshake_budget() {
    // The binary's re-key budget is its handshake timeout, which takes
    // any positive TOML integer of seconds (ADR-0029), up to 2^63 - 1:
    // the deadline must not overflow `Instant`.
    let mut rekey = test_rekey(u64::MAX);
    rekey.completion_deadline = Duration::from_secs(i64::MAX.unsigned_abs());
    rekey_roundtrip_with("chacha20-poly1305@openssh.com", rekey).await;
}

const REKEY_DEADLINE: Duration = Duration::from_millis(200);

/// A session whose re-key must complete within [`REKEY_DEADLINE`], with
/// its channel open. The next packet the client sends is the command.
async fn session_with_rekey_deadline() -> (tokio::net::TcpStream, SealedClient, u32) {
    let mut rekey = test_rekey(4096);
    rekey.completion_deadline = REKEY_DEADLINE;
    let (addr, host_key) = start_server_rekey(Duration::from_secs(30), rekey).await;
    let (mut stream, mut client, _sid, _server_id) =
        authenticate_full(addr, &host_key, "chacha20-poly1305@openssh.com").await;
    client.write_sealed(&mut stream, &channel_open(0)).await;
    let chan = expect_open_confirmation(&mut client, &mut stream).await;
    (stream, client, chan)
}

/// Runs a command whose output crosses the byte threshold, and reads up to
/// the server's KEXINIT, which the caller never answers.
async fn until_server_kexinit(
    stream: &mut tokio::net::TcpStream,
    client: &mut SealedClient,
    chan: u32,
) {
    client
        .write_sealed(stream, &channel_exec(chan, b"head -c 20000 /dev/zero"))
        .await;
    while client.read_sealed(stream).await.first() != Some(&kex::SSH_MSG_KEXINIT) {}
}

/// Asserts that the server's next packet is the DISCONNECT of a re-key
/// that missed its deadline (ADR-0026), and that it came well within a
/// second of `kexinit_at`.
async fn expect_rekey_timeout(
    client: &mut SealedClient,
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    kexinit_at: tokio::time::Instant,
) {
    let mut length = [0u8; 4];
    timeout(TEST_BUDGET, stream.read_exact(&mut length))
        .await
        .expect("the server gives up on the re-key within the budget")
        .expect("read the DISCONNECT's length");
    let mut body = vec![0u8; client.rx.body_len(client.seq_rx, length).unwrap()];
    timeout(TEST_BUDGET, stream.read_exact(&mut body))
        .await
        .expect("DISCONNECT body within the budget")
        .expect("read the DISCONNECT's body");
    let elapsed = kexinit_at.elapsed();
    let disconnect = client.rx.open(client.seq_rx, length, &mut body).unwrap();
    let mut r = Reader::new(&disconnect);
    assert_eq!(r.byte().unwrap(), kex::SSH_MSG_DISCONNECT);
    assert_eq!(r.uint32().unwrap(), kex::DISCONNECT_KEY_EXCHANGE_FAILED);
    assert_eq!(r.string(64).unwrap(), b"rekey-timeout");
    assert!(
        elapsed < Duration::from_secs(1),
        "the {REKEY_DEADLINE:?} deadline fired only after {elapsed:?}"
    );
}

#[tokio::test]
async fn unanswered_rekey_is_disconnected_at_its_deadline() {
    let (mut stream, mut client, chan) = session_with_rekey_deadline().await;
    until_server_kexinit(&mut stream, &mut client, chan).await;
    let kexinit_at = tokio::time::Instant::now();
    expect_rekey_timeout(&mut client, &mut stream, kexinit_at).await;
}

#[tokio::test]
async fn flood_during_unanswered_rekey_does_not_outlast_its_deadline() {
    // While the server waits for the client's KEXINIT it handles channel
    // data, window credit and EOF at once (RFC 4253 §9). A client that
    // keeps the socket readable with them, here WINDOW_ADJUST of 0 sealed
    // ahead and written in large chunks, must still be disconnected at the
    // deadline. Handling a packet takes the server longer than sealing it
    // takes the client, so a flood sealed for two seconds outlasts the
    // one-second bound. On Linux the server's receive queue empties within
    // the deadline even under this flood, so the test catches a regression
    // on macOS only.
    let (mut stream, mut client, chan) = session_with_rekey_deadline().await;
    let credit = window_adjust(chan, 0);
    let mut seq = client.seq_tx + 1; // the command takes `seq_tx`
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let sealing = tokio::time::Instant::now();
    while sealing.elapsed() < Duration::from_secs(2) && chunks.len() < 128 {
        let mut chunk = Vec::with_capacity(1 << 20);
        while chunk.len() < 1 << 20 {
            chunk.extend_from_slice(&client.tx.seal(seq, &credit).unwrap());
            seq += 1;
        }
        chunks.push(chunk);
    }

    until_server_kexinit(&mut stream, &mut client, chan).await;
    let kexinit_at = tokio::time::Instant::now();
    let (mut rd, mut wr) = stream.into_split();
    let flood = tokio::spawn(async move {
        for chunk in &chunks {
            if wr.write_all(chunk).await.is_err() {
                break;
            }
        }
        wr
    });
    expect_rekey_timeout(&mut client, &mut rd, kexinit_at).await;
    flood.abort();
}

#[tokio::test]
async fn byte_threshold_triggers_server_rekey() {
    // A low byte threshold makes the server initiate a re-key mid-stream.
    let cipher = "chacha20-poly1305@openssh.com";
    let (addr, host_key) = start_server_rekey(Duration::from_secs(30), test_rekey(4096)).await;
    let (mut stream, mut client, session_id, server_id) =
        authenticate_full(addr, &host_key, cipher).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    // > 4 KiB of output crosses the server's outbound byte threshold.
    client
        .write_sealed(
            &mut stream,
            &channel_exec(server_chan, b"head -c 20000 /dev/zero"),
        )
        .await;

    // Read until the server initiates a re-key (inbound KEXINIT), complete
    // it, then keep reading under the new keys to the clean close.
    let mut stdout = Vec::new();
    let mut exit = None;
    let mut rekeyed = false;
    loop {
        let pkt = client.read_sealed(&mut stream).await;
        match pkt.first().copied() {
            Some(20) => {
                // Server-initiated re-key: we already hold its KEXINIT.
                client
                    .rekey_as_client(&mut stream, &session_id, &server_id, cipher, Some(pkt))
                    .await;
                rekeyed = true;
            }
            Some(94) => {
                let mut r = Reader::new(&pkt);
                let _ = r.byte();
                let _ = r.uint32();
                let d = r.string(32 * 1024).unwrap();
                stdout.extend_from_slice(d);
                let credit = u32::try_from(d.len()).unwrap();
                client
                    .write_sealed(&mut stream, &window_adjust(server_chan, credit))
                    .await;
            }
            Some(98) => {
                let mut r = Reader::new(&pkt);
                let _ = r.byte();
                let _ = r.uint32();
                if r.string(64).unwrap() == b"exit-status" {
                    let _ = r.boolean();
                    exit = Some(i32::from_ne_bytes(r.uint32().unwrap().to_ne_bytes()));
                }
            }
            Some(97) => break, // CHANNEL_CLOSE
            _ => {}            // SUCCESS, EOF
        }
    }
    assert!(rekeyed, "server must have initiated a re-key");
    assert_eq!(stdout.len(), 20000, "all output survives the key switch");
    assert!(stdout.iter().all(|&b| b == 0));
    assert_eq!(exit, Some(0));
}

#[tokio::test]
async fn ignore_debug_unimplemented_are_tolerated_post_auth() {
    // RFC 4253 §11.2–§11.4: IGNORE and DEBUG MUST be accepted at any
    // time outside the KEX handshake; none of the three may kill the
    // session.
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    let mut ignore = Writer::new();
    ignore.put_byte(2); // SSH_MSG_IGNORE
    ignore.put_string(b"chaff");
    client.write_sealed(&mut stream, &ignore.into_bytes()).await;

    let mut debug = Writer::new();
    debug.put_byte(4); // SSH_MSG_DEBUG
    debug.put_boolean(false);
    debug.put_string(b"client-side debug message");
    debug.put_string(b"");
    client.write_sealed(&mut stream, &debug.into_bytes()).await;

    let mut unimpl = Writer::new();
    unimpl.put_byte(3); // SSH_MSG_UNIMPLEMENTED
    unimpl.put_uint32(7);
    client.write_sealed(&mut stream, &unimpl.into_bytes()).await;

    // The session survived: a normal exec round-trip still works.
    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_exec(server_chan, b"echo alive"))
        .await;
    let (stdout, _stderr, exit) = collect_session(&mut client, &mut stream, server_chan).await;
    assert_eq!(stdout, b"alive\n");
    assert_eq!(exit, Some(0));
}

#[tokio::test]
async fn after_the_servers_close_a_channel_request_gets_no_reply() {
    // Between the two CLOSEs a channel request has no sink and gets no
    // reply, as sshd sends none once it has sent its own CLOSE.
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_exec(server_chan, b"true"))
        .await;
    while client.read_sealed(&mut stream).await.first() != Some(&CH_CLOSE) {}
    client
        .write_sealed(
            &mut stream,
            &channel_request(server_chan, b"keepalive@openssh.com"),
        )
        .await;
    client
        .write_sealed(&mut stream, &global_request(b"keepalive@openssh.com", true))
        .await;
    // The global request's REQUEST_FAILURE comes first: no
    // CHANNEL_FAILURE was sent before it.
    assert_eq!(client.read_sealed(&mut stream).await, vec![82]);
}

#[tokio::test]
async fn global_request_replies_only_when_want_reply() {
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    // want_reply = TRUE → exactly one REQUEST_FAILURE (RFC 4254 §4).
    client
        .write_sealed(&mut stream, &global_request(b"keepalive@openssh.com", true))
        .await;
    assert_eq!(client.read_sealed(&mut stream).await, vec![82]);

    // want_reply = FALSE → no reply at all: the server's next packet
    // belongs to the channel open that follows (a spurious
    // REQUEST_FAILURE here would fail expect_open_confirmation).
    client
        .write_sealed(
            &mut stream,
            &global_request(b"no-more-sessions@openssh.com", false),
        )
        .await;
    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_exec(server_chan, b"echo paired"))
        .await;
    let (stdout, _stderr, exit) = collect_session(&mut client, &mut stream, server_chan).await;
    assert_eq!(stdout, b"paired\n");
    assert_eq!(exit, Some(0));
}

#[tokio::test]
async fn truncated_global_request_is_rejected() {
    // Fail closed: a GLOBAL_REQUEST without name/want_reply is a
    // protocol violation, not something to guess a reply for.
    let (addr, host_key) = start_server(Duration::from_secs(30)).await;
    let (mut stream, mut client) = authenticate(addr, &host_key).await;

    client.write_sealed(&mut stream, &[80]).await;
    let reply = client.read_sealed(&mut stream).await;
    assert_eq!(reply.first(), Some(&kex::SSH_MSG_DISCONNECT));
}

#[tokio::test]
async fn packet_threshold_triggers_server_rekey() {
    // Byte and time triggers disabled; only the RFC 4253 §9 packet
    // backstop can fire. Enough output crosses it on the tx side.
    let cipher = "chacha20-poly1305@openssh.com";
    let thresholds = RekeyThresholds {
        max_bytes: u64::MAX,
        max_interval: Duration::from_hours(1),
        max_packets: 40,
        completion_deadline: Duration::from_secs(5),
    };
    let (addr, host_key) = start_server_rekey(Duration::from_secs(30), thresholds).await;
    let (mut stream, mut client, session_id, server_id) =
        authenticate_full(addr, &host_key, cipher).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(
            &mut stream,
            &channel_exec(server_chan, b"head -c 2000000 /dev/zero"),
        )
        .await;

    let mut stdout = Vec::new();
    let mut exit = None;
    let mut rekeyed = false;
    loop {
        let pkt = client.read_sealed(&mut stream).await;
        match pkt.first().copied() {
            Some(20) => {
                client
                    .rekey_as_client(&mut stream, &session_id, &server_id, cipher, Some(pkt))
                    .await;
                rekeyed = true;
            }
            Some(94) => {
                let mut r = Reader::new(&pkt);
                let _ = r.byte();
                let _ = r.uint32();
                let d = r.string(32 * 1024).unwrap();
                stdout.extend_from_slice(d);
                let credit = u32::try_from(d.len()).unwrap();
                client
                    .write_sealed(&mut stream, &window_adjust(server_chan, credit))
                    .await;
            }
            Some(98) => {
                let mut r = Reader::new(&pkt);
                let _ = r.byte();
                let _ = r.uint32();
                if r.string(64).unwrap() == b"exit-status" {
                    let _ = r.boolean();
                    exit = Some(i32::from_ne_bytes(r.uint32().unwrap().to_ne_bytes()));
                }
            }
            Some(97) => break, // CHANNEL_CLOSE
            _ => {}            // SUCCESS, EOF
        }
    }
    assert!(rekeyed, "the packet backstop must have initiated a re-key");
    assert_eq!(
        stdout.len(),
        2_000_000,
        "all output survives the key switch"
    );
    assert_eq!(exit, Some(0));
}

/// An `SSH_MSG_IGNORE` carrying `len` bytes of chaff: payload the
/// re-key byte counters count, in any channel state.
fn ignore_packet(len: usize) -> Vec<u8> {
    let mut w = Writer::new();
    w.put_byte(2); // SSH_MSG_IGNORE
    w.put_string(&vec![0u8; len]);
    w.into_bytes()
}

#[tokio::test]
async fn byte_threshold_triggers_server_rekey_before_a_channel_opens() {
    // A connection that opens no channel (`ssh -N`) is re-keyed too
    // (ADR-0026): chaff crosses the inbound byte threshold before any
    // CHANNEL_OPEN, and the session then goes on under the new keys.
    let cipher = "chacha20-poly1305@openssh.com";
    let (addr, host_key) = start_server_rekey(Duration::from_secs(30), test_rekey(4096)).await;
    let (mut stream, mut client, session_id, server_id) =
        authenticate_full(addr, &host_key, cipher).await;

    // 4 × 1105 payload bytes: the fourth crosses 4096.
    for _ in 0..4 {
        client.write_sealed(&mut stream, &ignore_packet(1100)).await;
    }
    let kexinit = client.read_sealed(&mut stream).await;
    assert_eq!(
        kexinit.first(),
        Some(&kex::SSH_MSG_KEXINIT),
        "the server must re-key before the channel opens"
    );
    client
        .rekey_as_client(&mut stream, &session_id, &server_id, cipher, Some(kexinit))
        .await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_exec(server_chan, b"echo rekeyed"))
        .await;
    let (stdout, _stderr, exit) = collect_session(&mut client, &mut stream, server_chan).await;
    assert_eq!(stdout, b"rekeyed\n");
    assert_eq!(exit, Some(0));
}

#[tokio::test]
async fn interval_triggers_server_rekey_before_a_channel_opens() {
    // An idle connection with no channel, as a stock `ssh -N` holds, is
    // re-keyed on ADR-0026's interval (shortened here): the timer is
    // armed before the channel opens, and again after each re-key.
    let cipher = "chacha20-poly1305@openssh.com";
    let thresholds = RekeyThresholds {
        max_bytes: u64::MAX,
        max_interval: Duration::from_secs(1),
        max_packets: u32::MAX,
        completion_deadline: Duration::from_secs(5),
    };
    let (addr, host_key) = start_server_rekey(Duration::from_secs(30), thresholds).await;
    let (mut stream, mut client, session_id, server_id) =
        authenticate_full(addr, &host_key, cipher).await;

    // The client sends nothing; the server's timer starts each re-key.
    for _ in 0..2 {
        let kexinit = client.read_sealed(&mut stream).await;
        assert_eq!(
            kexinit.first(),
            Some(&kex::SSH_MSG_KEXINIT),
            "the interval must start a re-key before the channel opens"
        );
        client
            .rekey_as_client(&mut stream, &session_id, &server_id, cipher, Some(kexinit))
            .await;
    }
    // Both directions run under the latest keys.
    client
        .write_sealed(&mut stream, &global_request(b"keepalive@openssh.com", true))
        .await;
    assert_eq!(client.read_sealed(&mut stream).await, vec![82]);
}

#[tokio::test]
async fn byte_threshold_triggers_server_rekey_while_awaiting_the_client_close() {
    // After the server's CHANNEL_CLOSE and before the client's, the
    // connection still carries packets: crossing a threshold there
    // re-keys it too, and the client's CLOSE then ends it cleanly.
    let cipher = "chacha20-poly1305@openssh.com";
    let (addr, host_key) = start_server_rekey(Duration::from_secs(30), test_rekey(4096)).await;
    let (mut stream, mut client, session_id, server_id) =
        authenticate_full(addr, &host_key, cipher).await;

    client.write_sealed(&mut stream, &channel_open(0)).await;
    let server_chan = expect_open_confirmation(&mut client, &mut stream).await;
    client
        .write_sealed(&mut stream, &channel_exec(server_chan, b"echo done"))
        .await;
    // `collect_session` stops at the server's CHANNEL_CLOSE; ours waits.
    let (stdout, _stderr, exit) = collect_session(&mut client, &mut stream, server_chan).await;
    assert_eq!(stdout, b"done\n");
    assert_eq!(exit, Some(0));

    for _ in 0..4 {
        client.write_sealed(&mut stream, &ignore_packet(1100)).await;
    }
    let kexinit = client.read_sealed(&mut stream).await;
    assert_eq!(
        kexinit.first(),
        Some(&kex::SSH_MSG_KEXINIT),
        "the server must re-key while it awaits the client's CHANNEL_CLOSE"
    );
    client
        .rekey_as_client(&mut stream, &session_id, &server_id, cipher, Some(kexinit))
        .await;

    client
        .write_sealed(&mut stream, &channel_one_field(CH_CLOSE, server_chan))
        .await;
    let mut rest = Vec::new();
    timeout(TEST_BUDGET, stream.read_to_end(&mut rest))
        .await
        .expect("close within budget")
        .expect("read");
    assert!(rest.is_empty(), "a clean close sends nothing more");
}

#[tokio::test]
async fn two_connections_are_served_concurrently() {
    let (addr, host_key) = start_server(TEST_BUDGET).await;
    // A holds its slot mid-handshake (server ID read, nothing sent).
    let mut held = connect(addr).await;
    let _ = read_server_id(&mut held).await;
    // B completes a full handshake and authenticates while A is still
    // open — impossible under the Phase-1 sequential spawn-and-join.
    let (stream, sealed) = authenticate(addr, &host_key).await;
    drop((stream, sealed, held));
}

#[tokio::test]
async fn per_source_half_open_cap_refuses_with_no_banner() {
    let limits = Limits {
        max_per_source: 2,
        ..Limits::default()
    };
    let (addr, _hk, _tx, _serve) = start_server_full(
        TEST_BUDGET,
        RekeyThresholds::bsi_defaults(TEST_BUDGET),
        limits,
    )
    .await;
    let mut a = connect(addr).await;
    let _ = read_server_id(&mut a).await;
    let mut b = connect(addr).await;
    let _ = read_server_id(&mut b).await;
    // The third half-open from the same source is refused pre-banner:
    // the socket closes without a single byte (ADR-0028).
    let mut c = connect(addr).await;
    let mut buf = [0u8; 1];
    let n = timeout(TEST_BUDGET, c.read(&mut buf))
        .await
        .expect("refusal within budget")
        .expect("read");
    assert_eq!(n, 0, "refused connection must close without a banner");
    drop((a, b));
}

#[tokio::test]
async fn accept_rate_limit_refuses_after_the_burst() {
    let limits = Limits {
        accept_burst: 2,
        accept_rate: 1,
        ..Limits::default()
    };
    let (addr, _hk, _tx, _serve) = start_server_full(
        TEST_BUDGET,
        RekeyThresholds::bsi_defaults(TEST_BUDGET),
        limits,
    )
    .await;
    let mut a = connect(addr).await;
    let _ = read_server_id(&mut a).await;
    let mut b = connect(addr).await;
    let _ = read_server_id(&mut b).await;
    // Burst exhausted: the third accept inside the same second is
    // refused pre-banner even though half-open slots remain.
    let mut c = connect(addr).await;
    let mut buf = [0u8; 1];
    let n = timeout(TEST_BUDGET, c.read(&mut buf))
        .await
        .expect("refusal within budget")
        .expect("read");
    assert_eq!(n, 0, "rate-limited connection must close without a banner");
    drop((a, b));
}

#[tokio::test]
async fn shutdown_disconnects_pre_auth_immediately_and_serve_returns() {
    let (addr, _hk, tx, serve) = start_server_full(
        TEST_BUDGET,
        RekeyThresholds::bsi_defaults(TEST_BUDGET),
        Limits::default(),
    )
    .await;
    let mut held = connect(addr).await;
    let _ = read_server_id(&mut held).await;
    // Drain deadline far away: a pre-auth connection must not get it.
    tx.send(tokio::time::Instant::now() + Duration::from_secs(61))
        .expect("send shutdown");
    read_to_eof(&mut held).await;
    // The loop drains and returns Ok well before the 60 s deadline.
    let result = timeout(TEST_BUDGET, serve)
        .await
        .expect("serve returns before the deadline")
        .expect("join serve");
    result.expect("clean shutdown");
}

/// A signal that arrives before `serve` first runs — right after
/// `READY=1`, under systemd (ADR-0043 §2) — still drains: the loop's
/// receiver exists from the channel's creation. On this single-threaded
/// test runtime the spawned `serve` has not been polled yet when the
/// signal is sent.
#[tokio::test]
async fn shutdown_sent_before_serve_first_runs_is_not_lost() {
    let (_addr, _hk, tx, serve) = start_server_full(
        TEST_BUDGET,
        RekeyThresholds::bsi_defaults(TEST_BUDGET),
        Limits::default(),
    )
    .await;
    tx.send(tokio::time::Instant::now() + Duration::from_secs(61))
        .expect("the loop's receiver exists before serve runs");
    let result = timeout(TEST_BUDGET, serve)
        .await
        .expect("serve returns instead of accepting forever")
        .expect("join serve");
    result.expect("clean shutdown");
}

#[tokio::test]
async fn shutdown_drains_an_authenticated_session_at_the_deadline() {
    let (addr, host_key, tx, serve) = start_server_full(
        TEST_BUDGET,
        RekeyThresholds::bsi_defaults(TEST_BUDGET),
        Limits::default(),
    )
    .await;
    let (mut stream, _sealed) = authenticate(addr, &host_key).await;
    let started = std::time::Instant::now();
    let drain = Duration::from_secs(1);
    tx.send(tokio::time::Instant::now() + drain)
        .expect("send shutdown");
    // The authenticated session gets the drain window (not an
    // immediate cut), then closes at the deadline.
    read_to_eof(&mut stream).await;
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "authenticated session was cut before the drain deadline"
    );
    let result = timeout(TEST_BUDGET, serve)
        .await
        .expect("serve returns after the drain")
        .expect("join serve");
    result.expect("clean shutdown");
}

// ---- RFC-0019: account mode's authentication ----

fn record(name: &str, uid: u32) -> quantumssh_core::account::AccountRecord {
    quantumssh_core::account::AccountRecord {
        name: name.to_string(),
        uid,
        gid: uid,
        home: std::path::PathBuf::from(format!("/home/{name}")),
        shell: std::path::PathBuf::from("/bin/sh"),
        groups: vec![uid],
    }
}

/// The service account's UID in [`account_server`].
const SERVICE_UID: u32 = 999;

/// `alice` (UID 1001) with key 1, `deploy` (UID 1002) with key 2, `toor`
/// (UID 0) and `twin` (the service account's UID) with key 3; any other
/// name has no record.
async fn account_server() -> (
    std::net::SocketAddr,
    std::sync::Arc<quantumssh_core::host_key::HostKey>,
    [SigningKey; 3],
) {
    let keys = [
        SigningKey::from_bytes(&[1u8; 32]),
        SigningKey::from_bytes(&[2u8; 32]),
        SigningKey::from_bytes(&[3u8; 32]),
    ];
    let resolve: auth::AccountResolver = std::sync::Arc::new(|name: &str| match name {
        "alice" => Ok(record("alice", 1001)),
        "deploy" => Ok(record("deploy", 1002)),
        "toor" => Ok(record("toor", 0)),
        "twin" => Ok(record("twin", SERVICE_UID)),
        _ => Err(quantumssh_core::account::ResolveError::Unresolved(
            quantumssh_core::account::Unresolved::NoEntry,
        )),
    });
    let (addr, host_key) = start_server_accounts(
        &[
            ("alice", &[&keys[0]]),
            ("deploy", &[&keys[1]]),
            ("toor", &[&keys[2]]),
            ("twin", &[&keys[2]]),
            ("ghost", &[&keys[0]]),
        ],
        resolve,
        SERVICE_UID,
    )
    .await;
    (addr, host_key, keys)
}

#[tokio::test]
async fn account_mode_a_listed_key_logs_in_to_its_account() {
    let (addr, host_key, keys) = account_server().await;
    assert_eq!(
        userauth_reply_as(addr, &host_key, b"alice", &keys[0], false).await,
        auth::SSH_MSG_USERAUTH_PK_OK
    );
    assert_eq!(
        userauth_reply_as(addr, &host_key, b"alice", &keys[0], true).await,
        auth::SSH_MSG_USERAUTH_SUCCESS
    );
}

#[tokio::test]
async fn account_mode_an_unlisted_name_fails_as_a_wrong_key_does() {
    let (addr, host_key, keys) = account_server().await;
    for user in [&b"root"[..], b"bob", b"Alice"] {
        for signed in [false, true] {
            assert_eq!(
                userauth_reply_as(addr, &host_key, user, &keys[0], signed).await,
                auth::SSH_MSG_USERAUTH_FAILURE,
                "{} signed={signed}",
                String::from_utf8_lossy(user)
            );
        }
    }
}

#[tokio::test]
async fn account_mode_a_key_authorizes_only_its_own_account() {
    let (addr, host_key, keys) = account_server().await;
    for signed in [false, true] {
        assert_eq!(
            userauth_reply_as(addr, &host_key, b"deploy", &keys[0], signed).await,
            auth::SSH_MSG_USERAUTH_FAILURE
        );
    }
}

/// RFC-0019 §4: once the credential verifies, the record is read; a UID of
/// 0 or a name that no longer resolves fails as a wrong key does.
#[tokio::test]
async fn account_mode_a_record_that_does_not_resolve_fails_the_login() {
    let (addr, host_key, keys) = account_server().await;
    assert_eq!(
        userauth_reply_as(addr, &host_key, b"toor", &keys[2], true).await,
        auth::SSH_MSG_USERAUTH_FAILURE
    );
    assert_eq!(
        userauth_reply_as(addr, &host_key, b"ghost", &keys[0], true).await,
        auth::SSH_MSG_USERAUTH_FAILURE
    );
}

/// ADR-0064 §2: the launcher refuses every session with the service
/// account's UID, so the record read at authentication refuses that UID
/// as it refuses 0, and the login fails as a wrong key does.
#[tokio::test]
async fn account_mode_the_service_accounts_uid_fails_the_login() {
    let (addr, host_key, keys) = account_server().await;
    assert_eq!(
        userauth_reply_as(addr, &host_key, b"twin", &keys[2], true).await,
        auth::SSH_MSG_USERAUTH_FAILURE
    );
}
