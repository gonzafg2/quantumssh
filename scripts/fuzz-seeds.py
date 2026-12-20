#!/usr/bin/env python3
"""Writes the fuzz targets' fixtures and seed inputs (ADR-0060 §6).

Every file under fuzz/fixtures/ and fuzz/seeds/ comes from this script,
so the script is the record of how each seed was produced. It uses only
the standard library and is deterministic: running it again writes the
same bytes.

Sources:
  * The OpenSSH 10.6p1 client's identification line, KEXINIT and hybrid
    init, and a composite public key, from the golden vector
    crates/quantumssh-core/tests/vectors/mlkem768x25519-sha256-openssh.txt
    (scripts/capture-openssh-kex-vector.sh). The composite key is the
    fixture CA of the user_certificate target.
  * The Ed25519 public key of RFC 8032 §7.1 TEST 1, a fixture
    authorized key of the userauth_request target.
  * The ML-DSA-44 public key of ACVP keyGen test case 1, from
    crates/quantumssh-core/tests/vectors/ml-dsa-44-acvp.txt, followed by
    the Ed25519 public key of RFC 8032 §7.1 TEST 2: the composite
    fixture authorized key of the userauth_request target, and the
    certified key of the composite certificate seeds (ADR-0100 §8).
  * Everything else is built here from the SSH wire grammar (RFC 4251
    §5, RFC 4253 §6, RFC 4252 §7, RFC 4254 §8, draft-ietf-sshm-cert,
    draft-ietf-secsh-filexfer-02), as the integration tests' encoders in
    crates/quantumssh-core/tests/support/mod.rs build the same messages.

Usage: python3 scripts/fuzz-seeds.py   (from the repository root)
"""

import base64
import pathlib
import struct

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTOR = ROOT / "crates/quantumssh-core/tests/vectors/mlkem768x25519-sha256-openssh.txt"
MLDSA_VECTOR = ROOT / "crates/quantumssh-core/tests/vectors/ml-dsa-44-acvp.txt"
FUZZ = ROOT / "fuzz"

# RFC 8032 §7.1, TEST 1: the public key.
ED25519_PUBLIC = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)
# RFC 8032 §7.1, TEST 2: the public key.
ED25519_PUBLIC_2 = bytes.fromhex(
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
)

SSH_MSG_SERVICE_REQUEST = 5
SSH_MSG_KEXINIT = 20
SSH_MSG_NEWKEYS = 21
SSH_MSG_KEX_HYBRID_INIT = 30
SSH_MSG_USERAUTH_REQUEST = 50
SSH_MSG_GLOBAL_REQUEST = 80
SSH_MSG_CHANNEL_OPEN = 90
SSH_MSG_CHANNEL_WINDOW_ADJUST = 93
SSH_MSG_CHANNEL_DATA = 94
SSH_MSG_CHANNEL_EOF = 96
SSH_MSG_CHANNEL_CLOSE = 97
SSH_MSG_CHANNEL_REQUEST = 98

CERT_ALGORITHM = b"ssh-ed25519-cert-v01@openssh.com"
COMPOSITE_ALGORITHM = b"ssh-mldsa44-ed25519"
COMPOSITE_CERT_ALGORITHM = b"ssh-mldsa44-ed25519-cert"
COMPOSITE_PUBLIC_LEN = 1312 + 32
COMPOSITE_SIGNATURE_LEN = 2420 + 64


def u32(v):
    return struct.pack(">I", v)


def u64(v):
    return struct.pack(">Q", v)


def string(b):
    return u32(len(b)) + b


def boolean(v):
    return b"\x01" if v else b"\x00"


def frame(payload):
    """A plaintext binary packet (RFC 4253 §6) with zero padding."""
    padding = 8 - (5 + len(payload)) % 8
    if padding < 4:
        padding += 8
    return u32(1 + len(payload) + padding) + bytes([padding]) + payload + bytes(padding)


def read_vector():
    fields = {}
    for line in VECTOR.read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = (part.strip() for part in line.split("=", 1))
            fields[key] = bytes.fromhex(value)
    return fields


def acvp_mldsa44_public_key():
    """The public key of the first keyGen test case."""
    for line in MLDSA_VECTOR.read_text().splitlines():
        if line.startswith("pk = "):
            pk = bytes.fromhex(line[len("pk = "):])
            assert len(pk) == 1312
            return pk
    raise SystemExit("no keyGen public key in " + str(MLDSA_VECTOR))


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def main():
    v = read_vector()
    ed25519_blob = string(b"ssh-ed25519") + string(ED25519_PUBLIC)
    composite_public = acvp_mldsa44_public_key() + ED25519_PUBLIC_2
    assert len(composite_public) == COMPOSITE_PUBLIC_LEN
    composite_blob = string(COMPOSITE_ALGORITHM) + string(composite_public)
    ca_blob = v["host_key_blob"]

    write(
        FUZZ / "fixtures/authorized_keys",
        b"ssh-ed25519 "
        + base64.b64encode(ed25519_blob)
        + b" fuzz\n"
        + COMPOSITE_ALGORITHM
        + b" "
        + base64.b64encode(composite_blob)
        + b" fuzz-composite\n",
    )
    write(
        FUZZ / "fixtures/trusted_user_ca_keys",
        COMPOSITE_ALGORITHM + b" " + base64.b64encode(ca_blob) + b" fuzz-ca\n",
    )

    seeds = FUZZ / "seeds"
    client_id = v["client_id"]
    client_kexinit = v["client_kexinit"]
    hybrid_init = bytes([SSH_MSG_KEX_HYBRID_INIT]) + string(v["client_init"])
    assert client_kexinit[0] == SSH_MSG_KEXINIT

    write(seeds / "peer_id/openssh-10.6p1", client_id)
    write(seeds / "packet/kexinit-openssh-10.6p1", frame(client_kexinit))
    write(seeds / "packet/newkeys", frame(bytes([SSH_MSG_NEWKEYS])))
    write(seeds / "kexinit/openssh-10.6p1", client_kexinit)
    write(seeds / "hybrid_init/openssh-10.6p1", v["client_init"])
    write(
        seeds / "handshake/openssh-10.6p1",
        client_id
        + b"\r\n"
        + frame(client_kexinit)
        + frame(hybrid_init)
        + frame(bytes([SSH_MSG_NEWKEYS])),
    )

    # sealed_frame: selector (even: ChaCha20-Poly1305, odd: AES-256-GCM),
    # sequence number, the four length bytes, then the body and tag.
    gcm_length = 32  # a multiple of the 16-byte block, at least 5
    for selector, name in ((0, "chacha20-poly1305"), (1, "aes256-gcm")):
        write(
            seeds / f"sealed_frame/{name}",
            bytes([selector]) + u32(3) + u32(gcm_length) + bytes(gcm_length + 16),
        )

    write(
        seeds / "service_request/ssh-userauth",
        bytes([SSH_MSG_SERVICE_REQUEST]) + string(b"ssh-userauth"),
    )

    def userauth(method, tail=b"", user=b"alice"):
        return (
            bytes([SSH_MSG_USERAUTH_REQUEST])
            + string(user)
            + string(b"ssh-connection")
            + string(method)
            + tail
        )

    probe = boolean(False) + string(b"ssh-ed25519") + string(ed25519_blob)
    signed = (
        boolean(True)
        + string(b"ssh-ed25519")
        + string(ed25519_blob)
        + string(string(b"ssh-ed25519") + string(bytes(64)))
    )
    write(seeds / "userauth_request/probe", userauth(b"publickey", probe))
    write(seeds / "userauth_request/signed", userauth(b"publickey", signed))
    write(seeds / "userauth_request/none", userauth(b"none"))
    # RFC-0019 §2: a refused method under the bound user goes on; a probe
    # under another user ends where the connection would.
    write(seeds / "userauth_request/password", userauth(b"password", boolean(False) + string(b"x")))
    write(seeds / "userauth_request/other_user", userauth(b"publickey", probe, user=b"bob"))

    # ADR-0100 §8: the composite key, probed and signed, and each of its
    # fields one byte off its exact length. A signature of the right
    # length that does not verify, as for Ed25519.
    def composite_request(algorithm, blob, raw_signature=None, signature_name=COMPOSITE_ALGORITHM):
        tail = boolean(raw_signature is not None) + string(algorithm) + string(blob)
        if raw_signature is not None:
            tail += string(string(signature_name) + string(raw_signature))
        return userauth(b"publickey", tail)

    zero_signature = bytes(COMPOSITE_SIGNATURE_LEN)
    write(
        seeds / "userauth_request/composite-probe",
        composite_request(COMPOSITE_ALGORITHM, composite_blob),
    )
    write(
        seeds / "userauth_request/composite-signed",
        composite_request(COMPOSITE_ALGORITHM, composite_blob, zero_signature),
    )
    write(
        seeds / "userauth_request/composite-blob-short",
        composite_request(COMPOSITE_ALGORITHM, composite_blob[:-1]),
    )
    write(
        seeds / "userauth_request/composite-blob-long",
        composite_request(COMPOSITE_ALGORITHM, composite_blob + b"\x00"),
    )
    write(
        seeds / "userauth_request/composite-signature-short",
        composite_request(COMPOSITE_ALGORITHM, composite_blob, zero_signature[:-1]),
    )
    write(
        seeds / "userauth_request/composite-signature-long",
        composite_request(COMPOSITE_ALGORITHM, composite_blob, zero_signature + b"\x00"),
    )
    write(
        seeds / "userauth_request/composite-signature-name",
        composite_request(COMPOSITE_ALGORITHM, composite_blob, bytes(64), b"ssh-ed25519"),
    )

    # A structurally valid user certificate from the fixture CA, with a
    # signature of the right length that does not verify.
    def certificate(*extensions, cert_type=CERT_ALGORITHM, key=ED25519_PUBLIC):
        return (
            string(cert_type)
            + string(bytes(range(32)))  # nonce
            + string(key)
            + u64(1)  # serial
            + u32(1)  # user certificate
            + string(b"fuzz-key-id")
            + string(string(b"fuzz"))  # principals
            + u64(0)  # valid after
            + u64(2**64 - 1)  # valid before
            + string(b"")  # critical options
            + string(b"".join(string(name) + string(b"") for name in extensions))
            + string(b"")  # reserved
            + string(ca_blob)
            + string(string(COMPOSITE_ALGORITHM) + string(bytes(COMPOSITE_SIGNATURE_LEN)))
        )

    write(seeds / "user_certificate/composite-ca", certificate(b"permit-pty"))
    # ADR-0097: extension names out of byte order, repeated, or empty.
    write(
        seeds / "user_certificate/unordered-extensions",
        certificate(b"permit-pty", b"permit-X11-forwarding"),
    )
    write(seeds / "user_certificate/repeated-extension", certificate(b"permit-pty", b"permit-pty"))
    write(seeds / "user_certificate/unnamed-extension", certificate(b"", b"permit-pty"))
    # ADR-0100 §4: a composite certified key, and its key one byte off
    # its exact length.
    def composite_certificate(key):
        return certificate(b"permit-pty", cert_type=COMPOSITE_CERT_ALGORITHM, key=key)

    write(seeds / "user_certificate/composite-key", composite_certificate(composite_public))
    write(
        seeds / "user_certificate/composite-key-short",
        composite_certificate(composite_public[:-1]),
    )
    write(
        seeds / "user_certificate/composite-key-long",
        composite_certificate(composite_public + b"\x00"),
    )
    write(
        seeds / "userauth_request/composite-certificate",
        composite_request(COMPOSITE_CERT_ALGORITHM, composite_certificate(composite_public)),
    )

    # SFTP: framed packets (uint32 length, then the packet).
    def sftp(packet):
        return u32(len(packet)) + packet

    all_attrs = u32(0x1 | 0x2 | 0x4 | 0x8 | 0x8000_0000) + u64(4096)
    all_attrs += u32(1000) + u32(1000) + u32(0o644) + u32(1) + u32(2)
    all_attrs += u32(1) + string(b"name@example.com") + string(b"data")
    write(
        seeds / "sftp/session",
        sftp(b"\x01" + u32(3))  # INIT, version 3
        + sftp(b"\x03" + u32(1) + string(b"file") + u32(0x1 | 0x8) + u32(0))  # OPEN
        + sftp(b"\x09" + u32(2) + string(b"file") + all_attrs)  # SETSTAT
        + sftp(b"\x10" + u32(3) + string(b"~/dir")),  # REALPATH
    )

    # sftp_handlers (ADR-0076 §7): whole sessions, INIT first, over the
    # tree the target rebuilds before each input (fuzz/src/lib.rs,
    # confined::reset): file, dir/inner, empty, link -> file and
    # dirlink -> dir, in the session's working directory. Together the
    # sessions send every request type and extension of ADR-0041. A
    # handle is the server's uint32 index, the first one 0.
    def request(kind, request_id, fields):
        return sftp(bytes([kind]) + u32(request_id) + fields)

    init = sftp(b"\x01" + u32(3))
    handle = string(u32(0))
    no_attrs = u32(0)
    fxf_read, fxf_write, fxf_creat, fxf_trunc = 0x01, 0x02, 0x08, 0x10
    attr_permissions, attr_acmodtime = 0x04, 0x08
    sessions = {
        "read_file": [
            request(3, 1, string(b"file") + u32(fxf_read) + no_attrs),  # OPEN
            request(5, 2, handle + u64(0) + u32(64)),  # READ
            request(8, 3, handle),  # FSTAT
            request(4, 4, handle),  # CLOSE
        ],
        "list_dir": [
            request(11, 1, string(b".")),  # OPENDIR
            request(12, 2, handle),  # READDIR
            request(12, 3, handle),  # READDIR, to EOF
            request(4, 4, handle),  # CLOSE
        ],
        "write_new": [
            request(3, 1, string(b"new") + u32(fxf_write | fxf_creat | fxf_trunc) + no_attrs),  # OPEN
            request(6, 2, handle + u64(0) + string(b"data")),  # WRITE
            request(10, 3, handle + u32(attr_permissions) + u32(0o600)),  # FSETSTAT
            request(4, 4, handle),  # CLOSE
        ],
        "tree_ops": [
            request(14, 1, string(b"sub") + no_attrs),  # MKDIR
            request(18, 2, string(b"file") + string(b"sub/moved")),  # RENAME
            request(20, 3, string(b"moved") + string(b"sub/ln")),  # SYMLINK: target, then link
            request(19, 4, string(b"sub/ln")),  # READLINK
            request(13, 5, string(b"sub/ln")),  # REMOVE
            request(13, 6, string(b"sub/moved")),  # REMOVE
            request(15, 7, string(b"sub")),  # RMDIR
        ],
        "stat_paths": [
            request(16, 1, string(b"~/dir/../link")),  # REALPATH
            request(17, 2, string(b"dirlink/inner")),  # STAT
            request(7, 3, string(b"link")),  # LSTAT
            request(9, 4, string(b"empty") + u32(attr_permissions | attr_acmodtime) + u32(0o755) + u32(0) + u32(0)),  # SETSTAT
        ],
        "extensions": [
            request(200, 1, string(b"posix-rename@openssh.com") + string(b"file") + string(b"renamed")),
            request(200, 2, string(b"limits@openssh.com")),
            request(200, 3, string(b"expand-path@openssh.com") + string(b"~/dir")),
            request(3, 4, string(b"renamed") + u32(fxf_write) + no_attrs),  # OPEN
            request(200, 5, string(b"fsync@openssh.com") + handle),
        ],
    }
    for name, requests in sessions.items():
        write(seeds / "sftp_handlers" / name, init + b"".join(requests))

    # pty-req terminal modes (RFC 4254 §8): VINTR 3, ECHO 1, TTY_OP_END.
    modes = b"\x01" + u32(3) + b"\x35" + u32(1) + b"\x00"
    write(seeds / "pty_modes/modes", modes)
    write(seeds / "pty_modes/term", b"xterm-256color")

    # channel: channel-layer payloads (RFC 4254 §5, §6), each as a string,
    # in the order a stock OpenSSH client sends them for three sessions.
    def channel(*payloads):
        return b"".join(string(p) for p in payloads)

    def request(name, want_reply, fields=b""):
        return bytes([SSH_MSG_CHANNEL_REQUEST]) + u32(0) + string(name) + boolean(want_reply) + fields

    open_session = bytes([SSH_MSG_CHANNEL_OPEN]) + string(b"session") + u32(0) + u32(2097152) + u32(32768)
    data = bytes([SSH_MSG_CHANNEL_DATA]) + u32(0) + string(b"hello\n")
    adjust = bytes([SSH_MSG_CHANNEL_WINDOW_ADJUST]) + u32(0) + u32(1048576)
    eof = bytes([SSH_MSG_CHANNEL_EOF]) + u32(0)
    close = bytes([SSH_MSG_CHANNEL_CLOSE]) + u32(0)
    write(
        seeds / "channel/exec",
        channel(
            open_session,
            request(b"env", False, string(b"LANG") + string(b"C.UTF-8")),
            request(b"exec", True, string(b"echo hello")),
            data,
            adjust,
            eof,
            close,
        ),
    )
    write(
        seeds / "channel/pty-shell",
        channel(
            open_session,
            request(b"pty-req", True, string(b"xterm-256color") + u32(80) + u32(24) + u32(0) + u32(0) + string(modes)),
            request(b"shell", True),
            request(b"window-change", False, u32(132) + u32(43) + u32(0) + u32(0)),
            bytes([SSH_MSG_GLOBAL_REQUEST]) + string(b"keepalive@openssh.com") + boolean(True),
            data,
            eof,
            close,
        ),
    )
    write(
        seeds / "channel/sftp",
        channel(open_session, request(b"subsystem", True, string(b"sftp")), eof, close),
    )

    # launcher_request: records from the network server to the root
    # launcher (ADR-0063 §2), one record per seed, with an empty one and a
    # start at every bound of §3 (ADR-0063 §6).
    def start(account, kind, tail=b""):
        return bytes([2]) + string(account) + bytes([kind]) + tail

    def pty(term, modes_blob):
        return boolean(True) + string(term) + u32(80) + u32(24) + u32(0) + u32(0) + string(modes_blob)

    write(seeds / "launcher_request/ready", bytes([1]))
    write(seeds / "launcher_request/end", bytes([3]) + u64(1))
    write(seeds / "launcher_request/exec", start(b"alice", 1, string(b"uptime") + boolean(False)))
    write(seeds / "launcher_request/shell-pty", start(b"alice", 2, pty(b"xterm-256color", modes)))
    write(seeds / "launcher_request/sftp", start(b"deploy", 3))
    write(seeds / "launcher_request/empty", b"")
    # Bounds: account 256 (the user-name bound), command 35000
    # (wire::MAX_PACKET), TERM 64 and modes 1024 (ADR-0038 §2).
    write(
        seeds / "launcher_request/bounds",
        start(b"a" * 256, 1, string(b"x" * 35000) + pty(b"t" * 64, bytes(1024))),
    )


if __name__ == "__main__":
    main()
