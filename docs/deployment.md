# Deploying QuantumSSH under systemd

This guide installs QuantumSSH as a systemd service with the reference
unit [`contrib/systemd/quantumssh.service`](../contrib/systemd/quantumssh.service).
[ADR-0043](adr/0043-systemd-notify-service-and-reference-unit.md) records
why the unit looks the way it does. CI runs these same steps under a
real systemd ([`tests/systemd/`](../tests/systemd/)). Clients need
OpenSSH 10.6 or newer (§10). Windows runs the server through WSL2 (§11),
and Homebrew offers a single-user evaluation path (§12). On Linux,
account mode runs each session as its own account instead (§4,
"Account mode").

QuantumSSH is **alpha**. Read the next section before you expose it
to anyone.

## What a Phase-2 deployment is

By default QuantumSSH runs as one dedicated, unprivileged account
([ADR-0016](adr/0016-phase-1-service-account-uid-model.md)), and every
session runs as that account. That is service-account mode. Account
mode, on Linux, runs each session as its own account instead (§4,
"Account mode"). In service-account mode:

- Every key in `authorized_keys` carries the account's full
  authority. The supported posture is one operator, one set of keys,
  one account.
- Every session can read what the account can read, including the
  host private key, which the account must own (step 3).
- Sessions start in the account's home directory and can reach any
  path the account can reach.

## 1. Install the binary

From `0.2.0` on, each release publishes a static binary for Linux on
`x86_64` and `aarch64` ([RFC-0017](rfcs/0017-alpha-distribution.md)).
Download one and verify it before you install it, or build from source.

### From a release

Download the tarball for your machine, `x86_64-unknown-linux-musl` or
`aarch64-unknown-linux-musl`, with the release's checksums and their
signature:

```sh
V=0.4.4
T=x86_64-unknown-linux-musl
base="https://github.com/gonzafg2/quantumssh/releases/download/v$V"
curl -fsSLO "$base/quantumssh-$V-$T.tar.gz"
curl -fsSLO "$base/SHA256SUMS"
curl -fsSLO "$base/SHA256SUMS.asc"
```

Then verify it, in this order
([ADR-0054](adr/0054-release-artifact-integrity.md) §6):

1. **The signature on `SHA256SUMS`.** Run `scripts/verify-download.sh`
   from a checkout of this repository's `main`. It imports every key of
   the pin set [`keys/release-keys.txt`](../keys/release-keys.txt) into
   a throwaway GnuPG home. It accepts only a signature by the current
   release key, or by a retired key inside its window, and a revoked
   key always fails. A bare `gpg --verify` is not enough: it reports
   "Good signature" for a revoked or expired key.

   ```sh
   git clone --depth 1 https://github.com/gonzafg2/quantumssh.git
   quantumssh/scripts/verify-download.sh "v$V" .
   ```

   Check the current release-key fingerprint it prints against
   [`SECURITY.md`](../SECURITY.md). The current-key path needs only
   `gpg`. A release signed by a retired key also needs `gh` and `jq`,
   because the script reads GitHub's immutable-release record.
2. **The tarball against `SHA256SUMS`:**

   ```sh
   sha256sum --ignore-missing -c SHA256SUMS
   ```

3. **Its provenance (recommended).** The attestation binds the tarball
   to the release workflow, the commit and the tag:

   ```sh
   gh attestation verify "quantumssh-$V-$T.tar.gz" -R gonzafg2/quantumssh \
     --signer-workflow gonzafg2/quantumssh/.github/workflows/release.yml \
     --source-ref "refs/tags/v$V" --deny-self-hosted-runners
   ```

4. **A rebuild (optional).** With Docker, from the checkout of step 1,
   rebuild the tarball from its tag. The script fails unless the
   rebuilt tarball's line is in the `SHA256SUMS` that step 1 checked:

   ```sh
   git -C quantumssh fetch --depth 1 origin tag "v$V"
   (cd quantumssh && scripts/rebuild-release.sh "v$V" "$T" ../rebuilt ../SHA256SUMS)
   ```

   The build runs in a container of the tarball's platform, under
   emulation on a machine of the other architecture. A different
   digest is a finding: report it in an issue, or through
   [`SECURITY.md`](../SECURITY.md)'s private channel if you suspect
   a compromise. The macOS tarball cannot be rebuilt this way, nor can
   a release tagged before
   [#333](https://github.com/gonzafg2/quantumssh/pull/333), `0.3.0`
   and earlier, whose tree has no build script.

Steps 1 and 2 are the minimum. A user who checks only the attestation
gets no check of the maintainer's signature. Then install the binary where the
unit expects it:

```sh
tar -xzf "quantumssh-$V-$T.tar.gz"
sudo install -m 0755 "quantumssh-$V-$T/quantumssh" /usr/local/bin/quantumssh
```

The tarball also holds the reference unit
(`contrib/systemd/quantumssh.service`, step 5) and `config.toml`, the
configuration of step 4.

### From source

```sh
cargo build --release
sudo install -m 0755 target/release/quantumssh /usr/local/bin/quantumssh
```

### Staying up to date

While the project is in alpha, only the latest release gets fixes
([`SECURITY.md`](../SECURITY.md), "Scope"). Every fix ships in a
release, and the notes of a release that fixes a vulnerability point
to its advisory. To hear of one, watch the repository's releases on
GitHub (**Watch** → **Custom** → **Releases**), or follow
`https://github.com/gonzafg2/quantumssh/releases.atom`. Install each
new release with the steps above, verification included, then restart
the service (step 8). The server does not update itself. A Homebrew
install takes `brew upgrade quantumssh` (§12).

## 2. Create the service account

```sh
sudo useradd --system --create-home --home-dir /var/lib/quantumssh \
    --shell /usr/sbin/nologin quantumssh
sudo chmod 0700 /var/lib/quantumssh
```

Give the account no `sudoers` entry. The unit's `NoNewPrivileges=yes`
blocks setuid programs (`sudo`, `su`) in every session anyway. Sessions
run their commands through `/bin/sh`, so the `nologin` shell does not
get in their way.

## 3. Lay out `/etc/quantumssh`

The server refuses to start when a trusted file is writable by anyone
but its owner, or when any directory above it is writable by group or
others or is owned by anyone but root or the account the server runs as
([ADR-0029](adr/0029-phase-2-config-file-v1-schema-parser-strictmodes.md),
[ADR-0092](adr/0092-strictmodes-checks-each-directory-owner-and-the-path-as-given.md),
StrictModes). For a path that goes through a symlink, that holds both
for the directories of the path as configured, the one that holds the
symlink included, and for those of the file it leads to. The host key
is also a secret: it must be a regular file, not readable by group or
others, and its owner must be root or the account.

| Path | Owner | Mode | Why |
|---|---|---|---|
| `/etc/quantumssh/` | `root:root` | `0755` | Not group- or world-writable. |
| `/etc/quantumssh/config.toml` | `root:root` | `0644` | The account cannot change its own configuration. |
| `/etc/quantumssh/ssh_host_mldsa44_ed25519_key` | `quantumssh:quantumssh` | `0600` | The account must read it, so a root-owned `0600` key would not work. |
| `/etc/quantumssh/authorized_keys` | `root:root` | `0644` | The account cannot change who may log in. |
| `/etc/quantumssh/trusted_user_ca_keys` (optional, §4) | `root:root` | `0644` | The account cannot change which CAs it trusts. |

```sh
sudo install -d -m 0755 /etc/quantumssh
sudo quantumssh keygen /etc/quantumssh/ssh_host_mldsa44_ed25519_key
sudo chown quantumssh:quantumssh /etc/quantumssh/ssh_host_mldsa44_ed25519_key
sudo install -m 0644 your_key.pub /etc/quantumssh/authorized_keys
```

The host key is the composite `ssh-mldsa44-ed25519`, the only type the
server accepts ([ADR-0047](adr/0047-host-key-algorithm-ssh-mldsa44-ed25519.md)).
`quantumssh keygen` ([RFC-0018](rfcs/0018-host-key-generation.md)) does
the following:

- It writes the key with mode `0600` and its `.pub` with `0644`.
- It prints both paths and the key's fingerprint, the one `server.started`
  logs. Publish the fingerprint out of band, so clients can check it on
  their first connection.
- `ssh-keyscan` cannot fetch the key. It does not negotiate strict-kex,
  which the server requires, so the server disconnects it with code 3
  (`no-strict-kex`) before it sends a host key. To trust the key before a
  first connection, add the `.pub` line to the client's `known_hosts`
  with the host in front: `[<host>]:<port> ssh-mldsa44-ed25519 AAAA…`, or
  `<host> ssh-mldsa44-ed25519 AAAA…` on port 22. On the server, this
  prints the line for the name and the port that clients connect to:

  ```sh
  printf '[%s]:%s %s\n' qssh.example.org 2222 \
      "$(cut -d' ' -f1-2 /etc/quantumssh/ssh_host_mldsa44_ed25519_key.pub)"
  ```

  §10 says which file takes it on a client that also has an `ssh` older
  than 10.6.
- It never replaces a file, the key or its `.pub`. To rotate the key,
  move both aside, run `keygen` and the `chown` above again, publish the
  new fingerprint and restart. Each client then removes the old entry
  with `ssh-keygen -R`, as in step 5, and checks the new fingerprint on
  its next connection; otherwise OpenSSH refuses the host with "REMOTE
  HOST IDENTIFICATION HAS CHANGED". Once clients have the new
  fingerprint, destroy the old private key.
- It refuses a directory the server would refuse to read the key from
  (the StrictModes rule above, with the user who runs `keygen` in place
  of the account).
- It refuses to write the key where another user could read it: when
  the private file, read back after `keygen` sets `0600`, has a group or
  other read or write bit, or belongs to another user. That happens on a
  filesystem that does not keep file modes or owners, such as vfat or an
  NFS export that squashes root. It then leaves no file
  ([ADR-0091](adr/0091-keygen-refuses-a-private-file-another-user-could-read.md)).
  On macOS, it and the server also refuse a file on a volume that
  ignores ownership, which `mount` lists as `noowners`, as external
  disks and disk images often are
  ([ADR-0095](adr/0095-refuse-a-trusted-file-or-private-key-on-a-macos-volume-that-ignores-ownership.md)).
  Otherwise it sees only what the filesystem reports: on a filesystem
  that reports a safe mode without enforcing it, such as cifs mounted
  with `noperm`, or under an extended ACL that grants read access,
  neither `keygen` nor the server can tell. Keep the key on a local
  filesystem that enforces modes.

`ssh-keygen -t mldsa44-ed25519 -N "" -f <path>` from OpenSSH 10.6 or
later writes the same format and remains an alternative; §10 lists
where each platform gets 10.6. Either way,
generate a new key: do not reuse the Ed25519 half of an existing key
([RFC-0012](rfcs/0012-composite-host-key-cutover.md)). A host key of any
other type, `ssh-ed25519` included, stops the server at startup with
`invalid_host_key`.

`authorized_keys` takes plain `ssh-mldsa44-ed25519` and `ssh-ed25519`
lines, and `your_key.pub` above is the user's public key. A user who
has none creates a composite one on the client with OpenSSH 10.6 or
later, `ssh-keygen -t mldsa44-ed25519`: by default it writes
`~/.ssh/id_mldsa44_ed25519` and its `.pub`, and it asks before it
replaces a key that is already there. Step 4, "Composite user keys",
says what changes for `ssh-ed25519` keys. A line with options
(`from=`, `command=`, `restrict` and the like) stops the server from
starting until those options are enforced
([ADR-0040](adr/0040-refuse-authorized-keys-options-until-enforced.md)).

## 4. Write the configuration

```toml
# /etc/quantumssh/config.toml
schema_version = 1

[server]
listen   = "0.0.0.0:2222"
host_key = "/etc/quantumssh/ssh_host_mldsa44_ed25519_key"

[auth]
authorized_keys = "/etc/quantumssh/authorized_keys"
```

A release tarball holds this file (step 1). From the directory where
you extracted the tarball:

```sh
sudo install -m 0644 "quantumssh-$V-$T/config.toml" /etc/quantumssh/config.toml
```

After a build from source, save the block above to that path as root,
then set its mode:

```sh
sudo chmod 0644 /etc/quantumssh/config.toml
```

`0.0.0.0` accepts connections on every interface of the host. To try
the server from the host itself and from nowhere else, set
`listen = "127.0.0.1:2222"`.

These optional keys exist:

- `[server] handshake_timeout`, the pre-authentication budget in
  seconds (default 30);
- `[server] drain_timeout`, the graceful-shutdown deadline in seconds
  (default 30);
- the `[limits]` admission caps (defaults 256 connections, 100
  half-open, 10 per source);
- `[auth] trusted_user_ca_keys`, the CAs whose user certificates log in
  (below);
- `[auth] refuse_ed25519_user_keys`, which refuses every `ssh-ed25519`
  user key and certificate (below).

ADR-0028 and ADR-0029 define the first three. The log format follows
the stream: under systemd it is JSON.

### Composite user keys

A user key is `ssh-mldsa44-ed25519` or `ssh-ed25519`, and one file may
hold both ([ADR-0100](adr/0100-accept-ssh-mldsa44-ed25519-user-keys-and-certificates.md)). A composite signature pairs ML-DSA-44 with
Ed25519 and is valid only when both halves verify. An `ssh-ed25519` key
stays classical: a quantum computer able to break Ed25519 could derive
it from its public key ([threat model §7](threat-model.md#7-residual-risk)).
Both are accepted for a window, which opens in the first release that
accepts composite user keys and closes no sooner than 90 days and no
later than twelve months after it. From the release that closes it,
the server refuses `ssh-ed25519` user keys ([ADR-0104](adr/0104-the-user-key-window-opens-after-0.5.0.md) §2).

- **A warning at startup.** For each key file that still holds
  `ssh-ed25519` keys, the server logs `key file holds ssh-ed25519 user
  keys`, with the file and their count.
- **One key, one role.** Two different keys that share a component key,
  or one key listed both as a user key and as the host key or a CA key,
  stop the server with `invalid_authorized_keys`, naming both places
  ([ADR-0101](adr/0101-refuse-to-start-when-two-loaded-keys-share-a-component-key.md)). Generate each composite key new; do not build one
  around an Ed25519 key that is already in use.
- **The client offers its agent's keys first.** A stock client offers
  the keys of its agent, then its default identity files, and
  `~/.ssh/id_mldsa44_ed25519` is the last of those. The server takes 12
  authentication requests per connection, so a client with many keys
  can run out before it offers the composite. Use `IdentitiesOnly`:
  `ssh -o IdentitiesOnly=yes -i ~/.ssh/id_mldsa44_ed25519`, or
  `IdentitiesOnly yes` and `IdentityFile ~/.ssh/id_mldsa44_ed25519` in
  the host's block (§10). While both of a user's keys are listed, a
  client that also has `~/.ssh/id_ed25519` logs in with that one first.

**Moving the users of a server:**

1. Each user generates a composite key with
   `ssh-keygen -t mldsa44-ed25519`. Add the composite lines next to
   the `ssh-ed25519` ones and restart. A release that does not accept
   composite user keys refuses to start with these files, so keep the
   old ones for a rollback.
2. Each user logs in once with
   `ssh -o IdentitiesOnly=yes -i ~/.ssh/id_mldsa44_ed25519`. The
   `auth.succeeded` record of that login has `user_key_algorithm`
   `ssh-mldsa44-ed25519` ([ADR-0103](adr/0103-user-key-algorithm-on-auth-succeeded.md)).
3. Reissue certificates over composite keys (below). A certificate
   over an Ed25519 key stays accepted until it expires, the switch is
   set, or the window closes.
4. Remove the `ssh-ed25519` lines, set the switch and restart:

   ```toml
   [auth]
   refuse_ed25519_user_keys = true
   ```

   The server then refuses every `ssh-ed25519` key and certificate, as
   the release that closes the window will ([ADR-0102](adr/0102-the-auth-refuse-ed25519-user-keys-switch.md)). A key file
   that still holds an `ssh-ed25519` line stops it at startup, naming
   the line. Unsetting the switch undoes the step.

With the switch set, the server's `server-sig-algs` names
`ssh-mldsa44-ed25519` alone, where negotiation profile version 1 also
lists `ssh-ed25519`. A stock client consults that list for RSA keys
only, so it offers the same keys either way.

### User certificates

Instead of listing every key in `authorized_keys`, you can trust a
certificate authority (CA) and give users short-lived certificates
([ADR-0050](adr/0050-accept-openssh-user-certificates.md)). Put the
CA's public key in `trusted_user_ca_keys`, one `ssh-mldsa44-ed25519`
line per CA, with no options, and name the file in `[auth]`:

```sh
ssh-keygen -t mldsa44-ed25519 -f user_ca      # keep user_ca offline
sudo install -m 0644 user_ca.pub /etc/quantumssh/trusted_user_ca_keys
```

```toml
[auth]
authorized_keys      = "/etc/quantumssh/authorized_keys"
trusted_user_ca_keys = "/etc/quantumssh/trusted_user_ca_keys"
```

Sign a user's key, composite or Ed25519, with a principal and a
validity window:

```sh
ssh-keygen -s user_ca -I alice@laptop -n alice -V +8h alice_key.pub
```

- **Always pass `-V`.** Without it the certificate never expires, and
  expiry is the only revocation: the server keeps no revocation list.
- **The principal is the login name.** `ssh alice@host` needs `alice`
  in `-n`. In service-account mode every session still runs as the
  service account, so the principal does not limit access: every
  certificate the CA issued, for any principal, gets in. Use a CA
  dedicated to this server. In account mode the principal selects the
  account (below).
- **No critical options.** A certificate signed with `-O force-command`,
  `-O source-address` or `-O verify-required` is refused, because the
  server does not enforce them yet.
- **No repeated or unnamed extension.** A certificate whose extensions
  repeat a name or leave one empty is refused
  ([ADR-0097](adr/0097-refuse-a-certificate-whose-options-are-out-of-order-repeated-or-unnamed.md)).
  `-O extension:permit-pty` repeats the `permit-pty` that `ssh-keygen -s`
  adds by default, and `-O extension:` adds an extension with no name:
  leave both out.
- **PTY.** A certificate gets a PTY only with the `permit-pty`
  extension, which `ssh-keygen -s` includes unless you pass `-O no-pty`.
- **CA algorithm.** The CA key is `ssh-mldsa44-ed25519` only, which
  OpenSSH 10.6 or later can generate and sign with. An `ssh-ed25519`
  line stops the server with `invalid_trusted_user_ca_keys`
  (ADR-0050 §4). The certificate type follows the user's key:
  `ssh-mldsa44-ed25519-cert` for a composite key
  ([ADR-0100](adr/0100-accept-ssh-mldsa44-ed25519-user-keys-and-certificates.md) §4).

A refused certificate fails like an unknown key. The server records the
reason (for example `expired` or `principal_mismatch`) in a
`certificate refused` diagnostic line.

A version-1 file keeps its meaning on every later release that reads
version 1: later releases only add keys and accepted forms, which an
older binary refuses by name, and a change that would break a version-1
file ships as `schema_version = 2`
([RFC-0016](rfcs/0016-config-schema-v1.md)).

### Account mode

On Linux, account mode runs each session as the account that the
client's user name selects, from a list you write
([RFC-0019](rfcs/0019-identity-model-ssh-user-name-to-os-account.md),
[RFC-0020](rfcs/0020-privilege-separation-root-launcher-and-session-helper.md)).
Use it when each person should log in to their own account.
Service-account mode, above, stays the single-user path, and the only
one on macOS.

**How it runs.** systemd starts the binary as root. That process, the
launcher, never reads the network. It starts the network server as
`quantumssh`, with no groups, no capabilities and `no_new_privs`
([ADR-0066](adr/0066-account-mode-start-readiness-and-stop.md)). It
starts each session as its account, with the account's groups, home
and login shell
([ADR-0065](adr/0065-session-helper-identity-change-checks-and-environment.md)).

**Set it up:**

1. **Keep the service account** `quantumssh` of step 2. The network
   server still runs as it, so it must exist and must not be listed.
2. **Create the accounts,** if they do not exist yet.
3. **Install each account's key file,** owned by root:

   ```sh
   sudo install -d -m 0755 -o root -g root /etc/quantumssh/keys
   sudo install -m 0644 -o root -g root alice.pub /etc/quantumssh/keys/alice
   ```

4. **List the accounts** in `config.toml`, in place of
   `[auth] authorized_keys`, which account mode refuses
   ([ADR-0070](adr/0070-account-sections-grammar-and-startup-errors.md)):

   ```toml
   [auth]
   trusted_user_ca_keys = "/etc/quantumssh/trusted_user_ca_keys"

   [[account]]
   name            = "alice"
   authorized_keys = "/etc/quantumssh/keys/alice"

   [[account]]
   name = "deploy"    # no key file: only a certificate for "deploy" logs in
   ```

   - A key logs in only to the accounts whose key files list it.
   - A certificate logs in only to the listed account its principals
     name.
   - Any other name fails as a wrong key does: `root`, an unlisted
     account, or a name with no account.
   - An entry with no key file needs `[auth] trusted_user_ca_keys`.

5. **Install the account-mode unit** at step 5, in place of the
   reference unit's command, under the same name:

   ```sh
   sudo install -m 0644 contrib/systemd/quantumssh-account-mode.service \
       /etc/systemd/system/quantumssh.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now quantumssh
   ```

   On a host that already runs in service-account mode, use
   `sudo systemctl restart quantumssh` in place of the last command.

   The unit
   ([ADR-0067](adr/0067-account-mode-systemd-unit.md)) differs from
   the reference unit in three ways:
   - **No `User=`,** because the launcher must start as root.
   - **No `NoNewPrivileges=`,** which would reach every session and
     stop `sudo` there.
   - **`--require-account-mode`.**

   Each wrong combination fails the start, and `journalctl -u
   quantumssh` names the reason:
   - an account-mode configuration under the reference unit gives
     `account mode must start as root`;
   - a configuration without accounts under this unit gives
     `--require-account-mode: the configuration lists no account`.

   The launcher binds the port as root, so port 22 needs none of §6.

**File ownership** follows RFC-0019 §8, which is stricter than step 3:

- **Root-owned, with nothing writable above them.** This covers the
  configuration, the CA file and every key file. Each must be owned by
  root and not writable by group or others. Every directory above it
  must be root-owned and not writable by group or others, and no symlink
  is allowed anywhere. The launcher checks the same of `/etc/passwd`,
  `/etc/group` and its own binary. A file that fails stops the start,
  with `insecure_permissions` or `file_unavailable`.
- **The host key** stays owned by `quantumssh` with mode `0600`,
  because the network server reads it.

**When a change takes effect:**

| Change | Takes effect |
|---|---|
| Remove an account from `[[account]]` | at the next restart |
| Remove a key from an account's key file | at the next restart, because key files load at startup |
| `userdel` the account, or give it UID 0 or the UID of `quantumssh` | at its next connection, which fails as a wrong key does |
| Remove the account from a group | at its next session |
| `passwd -l`, or an expiry date | never: account mode does not read `/etc/shadow`. Remove the account from `[[account]]` and restart, or remove it from `/etc/passwd`. Emptying its key file is not enough when `trusted_user_ca_keys` is set, because a certificate whose principals include the name still logs in |

**What a listed account exposes.** The network server parses every
byte a client sends, and it can start a session as any listed account.
Every way a listed account has to become root is therefore within
reach of a compromised server: `sudo`, the `docker` group and the
like. List only accounts whose whole privilege, those paths included,
you accept exposing that way (RFC-0020 §8).

To keep every session from gaining privilege, add
`NoNewPrivileges=yes` with `sudo systemctl edit quantumssh`. The cost
is `sudo` in every session.

**SFTP reaches what the account reaches.** An account whose shell is
`/usr/sbin/nologin` cannot run a command or a shell, but it can still
use SFTP, which runs the binary's own server
([RFC-0020](rfcs/0020-privilege-separation-root-launcher-and-session-helper.md)
§5). Its SFTP sessions reach every path the account can read or write,
because QuantumSSH confines SFTP to no directory and has no counterpart
to OpenSSH's `ChrootDirectory`
([ADR-0077](adr/0077-the-sftp-helper-is-confined-by-its-account-alone.md)).
To limit what such an account reaches, narrow its own permissions: file
modes, groups and ACLs.

**Session keyrings.** Each session joins a kernel session keyring of
its own, so a key that one session links into it is out of reach of the
other sessions and of the network server
([ADR-0074](adr/0074-each-account-mode-session-joins-its-own-session-keyring.md)).
The network server also joins one of its own before it serves, so it
does not keep the keyring the launcher was started with
([ADR-0094](adr/0094-the-account-mode-network-server-joins-a-session-keyring-of-its-own.md)).
Where `keyctl` is blocked as a whole, as under Docker's default seccomp
profile, sessions and the network server run with no keyring of their
own, and cannot reach one either. Where only joining a keyring is
denied, account mode does not start, and the network server's reason is
in the journal. A filter may still deny the join and the probe but allow
another keyring call. Under such a filter, sessions keep the keyring the
unit's processes share, so keep no secret in the session keyring
there.

**Logs.** `server.started` carries `"identity_mode":"account"`.
`exec.started` and `exec.finished` carry the account's name in
`account`, and its UID in `executing_uid` (§7).

## 5. Install and start the unit

Run these inside the checkout or inside the extracted tarball of
step 1, because the unit's path is relative: from the directory that
step 1 downloaded into, `cd quantumssh` or `cd "quantumssh-$V-$T"`
first. In account
mode, run the account-mode unit's commands instead (§4, "Account mode",
step 5): installing the reference unit over it would make the next
start fail with `account mode must start as root`. The notes below hold
for both units.

```sh
sudo install -m 0644 contrib/systemd/quantumssh.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now quantumssh
```

- `systemctl start` returns once the server listens. A configuration,
  permission, key or bind error fails the start, and
  `journalctl -u quantumssh` shows it as `server.config_error`.
- The `server.started` record names the host-key fingerprint, so you
  can check it before the first connection.
- The server identifies itself to every client as `SSH-2.0-quantumssh`,
  with no release (threat model §5.1.1), so a scan does not tell which
  release a host runs. On the host, `quantumssh --version` prints it.
- The client must be OpenSSH 10.6 or newer (§10), because the server
  offers only `mlkem768x25519-sha256` (9.9 or newer) and only the
  `ssh-mldsa44-ed25519` host key (10.6 or newer). An older client fails
  with "no matching host key type found. Their offer:
  ssh-mldsa44-ed25519".
- A client that trusted an Ed25519 key for this host before the switch
  to the composite key must forget it and learn the new fingerprint out
  of band: `ssh-keygen -R <host>` on port 22, and
  `ssh-keygen -R '[<host>]:2222'` for another port, because
  `known_hosts` stores the port with the host. Keeping the old entry trusted keeps
  the classical path open for anyone who can forge Ed25519
  (RFC-0012 §Why exactly one algorithm).

Then connect, from a client of OpenSSH 10.6 or newer (§10):

```sh
ssh -p 2222 alice@qssh.example.org
```

- **The user name.** In service-account mode it selects nothing. A key
  in `authorized_keys` logs in under any name, the client's default
  included, and the session runs as `quantumssh`, in
  `/var/lib/quantumssh`
  ([RFC-0019](rfcs/0019-identity-model-ssh-user-name-to-os-account.md)).
  In account mode the name is the account: `alice` above runs as
  `alice`, and a name that is not listed fails as a wrong key does (§4,
  "Account mode").
- **The host key.** The first connection shows the key's fingerprint
  and asks whether to trust it. Compare it with the one `keygen`
  printed. To trust the key before that connection instead, and to pin
  what the client accepts, see §10.
- **Homebrew's client** runs by its full path,
  `"$(brew --prefix openssh)/bin/ssh"` (§10).

## 6. Serving on port 22

The unit runs unprivileged and grants no capability, so it cannot bind
a port below 1024. You have two options.

**Redirect port 22 with the firewall (recommended).** Keep
`listen = "0.0.0.0:2222"` and redirect incoming connections. The
client's source address is preserved, which the per-source limits rely
on.

```
# /etc/nftables.conf (excerpt)
table inet quantumssh {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        tcp dport 22 redirect to :2222
    }
}
```

The redirect applies to connections from other hosts. Port 2222 stays
reachable directly unless you filter it.

**Grant the capability (with a cost).** A drop-in
(`sudo systemctl edit quantumssh`) with
`AmbientCapabilities=CAP_NET_BIND_SERVICE`, and `listen = "0.0.0.0:22"`,
lets the server bind port 22. The ambient capability set survives
`execve`, so **every session inherits it**: any authorized key could
then bind any privileged port on the host.

Either way, move an existing OpenSSH server off port 22 first.

## 7. Logs

The server writes one JSON object per line to stderr, and systemd
stores it in the journal:

```sh
journalctl -u quantumssh -o cat | jq .
```

Each line is one record of the audit-log schema, version 1
([RFC-0014](rfcs/0014-audit-log-schema-v1.md)). A catalogue record names
its `event`, such as `auth.succeeded` or `exec.finished`, and carries
`schema_version`, `timestamp`, `level` and, inside a connection,
`peer_addr`. A diagnostic carries `message` instead and is not part of
the contract. To keep only the contract:

```sh
journalctl -u quantumssh -o cat | jq -c 'select(has("event"))'
```

`RUST_LOG` governs diagnostics only: no directive removes a catalogue
event. Every line lands at the journal's default priority, so filter
on the JSON `level` field rather than with `journalctl -p`. Ship the records to a sink the host
cannot rewrite (threat model §5.5.1).

## 8. Stop, restart and reload

- **`systemctl stop`.** systemd sends SIGTERM to the server alone.
  The server stops accepting connections, and running sessions continue
  until `drain_timeout`, then end. When the server exits, systemd sends
  SIGKILL to whatever sessions left behind, such as `nohup` jobs and
  `setsid` processes. The server extends systemd's stop timeout to
  cover the drain, so a long `drain_timeout` needs no
  `TimeoutStopSec=`.
- **Skipping the rest of a drain.** Signal the server a second time:
  `sudo systemctl kill --kill-whom=main quantumssh`. Without
  `--kill-whom=main`, `systemctl kill` signals every session as well.
- **`systemctl restart`** is a stop then a start, so every session
  ends. One process serves every connection, and there is no
  hand-over to the new one.
- **`systemctl reload`** is refused. The configuration is read once at
  startup, so restart to apply a change
  ([RFC-0010](rfcs/0010-configuration-file.md)).

## 9. Further hardening, and what it does to sessions

Sessions are processes of the same unit, so every sandboxing directive
confines them along with the server. The reference unit therefore sets
only `NoNewPrivileges=yes`. You can add more with
`sudo systemctl edit quantumssh` (threat model §8.8), knowing the
effect:

| Directive | Effect on sessions |
|---|---|
| `ProtectSystem=strict` | The whole file system is read-only except `ReadWritePaths=`. Every write elsewhere fails, in the account's home too unless it is listed. |
| `ProtectHome=yes` | `/home`, `/root` and `/run/user` disappear. That includes the account's home if it lives there; the default `/var/lib/quantumssh` is not affected. |
| `PrivateTmp=yes` | Sessions share a private `/tmp`, separate from the host's. |
| `PrivateDevices=yes` | Only pseudo devices remain in `/dev`. PTYs still work. |
| `RestrictAddressFamilies=` | Sessions lose the address families it omits, network access included. |
| `SystemCallFilter=` | Every program a session runs is held to the allowed system calls. |
| `MemoryDenyWriteExecute=yes` | JIT runtimes (Java, Node.js and others) fail in sessions. |

Per-user identity is account mode (§4, "Account mode"). It confines
no session beyond its account.

## 10. Clients: OpenSSH 10.6 or newer

Every client must be OpenSSH 10.6 or newer, on every platform, and there
is no fallback ([RFC-0017](rfcs/0017-alpha-distribution.md)). An older
client fails with "no matching host key type found. Their offer:
ssh-mldsa44-ed25519". Where 10.6 comes from, as of November 2026:

| Platform | How to get OpenSSH 10.6 or newer |
|---|---|
| Arch, Alpine edge, Debian forky or sid, Fedora rawhide, openSUSE Tumbleweed, Void, NixOS 26.05 | The distribution package |
| Ubuntu (every release), Debian 13, Fedora 44 | Homebrew on Linux (`brew install openssh`), Homebrew's Tier 1 at glibc 2.39 or newer. On Ubuntu 22.04 (glibc 2.35), Homebrew installs its own glibc and supports it only at its Tier 2 |
| RHEL 9 and its rebuilds (glibc 2.34), openSUSE Leap | No supported route. Homebrew's Tier 2 is best effort only. `quantumssh keygen` creates the host key without OpenSSH (step 3) |
| macOS (arm64) | Homebrew's `openssh`, run by full path after `brew unlink openssh`, so the system `ssh` stays in place: `"$(brew --prefix openssh)/bin/ssh"` |
| Windows | A client inside WSL2 (§11). No native Windows build of 10.6 is known to work |

On macOS, the system `ssh` is 10.5p1 and does not connect. If
`~/.ssh/config` sets `UseKeychain`, an option only Apple's `ssh` knows,
Homebrew's `ssh` refuses the whole file ("Bad configuration option:
usekeychain"). Put `IgnoreUnknown UseKeychain` on its first line, before
any `Host`: the option applies only to the lines after it. Homebrew's
`ssh` does not read passphrases from the Keychain either;
`/usr/bin/ssh-add --apple-load-keychain` loads them into the agent.

### Pin what the client accepts for this server

The server offers one host-key algorithm and one key exchange. A client
that accepts only those for this host loses nothing, and refuses
anything else that answers at that name. In the client's configuration
file, which "Where the block goes" names below:

```
Host qssh.example.org
    HostKeyAlgorithms ssh-mldsa44-ed25519
    KexAlgorithms mlkem768x25519-sha256
    StrictHostKeyChecking yes
```

- **`HostKeyAlgorithms`.** The client accepts only the composite host
  key for this host. A server or an impostor that presents an Ed25519
  key fails to negotiate, even if an Ed25519 entry for this name is
  still in `known_hosts`, from before the switch to the composite key
  (step 5) or from another SSH server on the host. Forging Ed25519 alone
  is then not enough.
- **`KexAlgorithms`.** The client never negotiates a classical key
  exchange for this host. A server that does not offer the hybrid
  exchange fails to negotiate. Otherwise X25519 alone would protect the
  session, and a quantum computer could later decrypt a recording of it.
- **`StrictHostKeyChecking yes`.** The client refuses a host key it does
  not already trust, instead of asking. Add the key to `known_hosts`
  before the first connection, from its `.pub` line (step 3). The
  default asks, and `accept-new` trusts whatever answers first.

These options do not cover user authentication. To log in with a
composite user key (step 4, "Composite user keys"), add to the same
block:

```
    IdentitiesOnly yes
    IdentityFile ~/.ssh/id_mldsa44_ed25519
```

**Where the block goes.** Not in a file that an `ssh` older than 10.6
reads, on a machine that has one:

- **The older `ssh` refuses the whole file,** for every host and not
  only for this one, with "Bad key types 'ssh-mldsa44-ed25519'". A
  client older than 9.9 adds "Bad SSH2 KexAlgorithms
  'mlkem768x25519-sha256'". It does not know these names, and it checks
  a value wherever it reads it, so a `Host` that does not match, an
  `Include` and `IgnoreUnknown` do not avoid it.
- **The older `ssh-keygen` refuses to edit a `known_hosts` file that
  holds a composite key.** Its `-R` and `-H` fail for every host with
  "is not a valid known_hosts file". The older `ssh` still connects
  with that file.

So the block and the host key's line (step 3) both go where only a
10.6 client reads them:

| The machine's OpenSSH | The block | The host key's line |
|---|---|---|
| 10.6 or newer, and no other | `~/.ssh/config` | `~/.ssh/known_hosts` |
| Homebrew's, next to an older one: the system's on macOS, the distribution's on Linux | `$(brew --prefix)/etc/ssh/ssh_config` | `$(brew --prefix)/etc/ssh/ssh_known_hosts` |

Homebrew's `ssh` reads those two files of its own besides the ones in
`~/.ssh`, and the older `ssh` never reads them. The cost is that they
serve every user of that Homebrew rather than one, and that a value
`~/.ssh/config` sets for the same host wins over the block. To see what
a client will use for the host:

```sh
"$(brew --prefix openssh)/bin/ssh" -G qssh.example.org |
    grep -E '^(hostkeyalgorithms|kexalgorithms|stricthostkeychecking) '
```

With no file at all, the same three options go on the command line,
where an older `ssh` never sees them:

```sh
"$(brew --prefix openssh)/bin/ssh" -p 2222 \
    -o HostKeyAlgorithms=ssh-mldsa44-ed25519 \
    -o KexAlgorithms=mlkem768x25519-sha256 \
    -o StrictHostKeyChecking=yes alice@qssh.example.org
```

Only a 10.6 `ssh-keygen` removes a composite key's line, as a key
rotation requires (step 3). It edits `~/.ssh/known_hosts` unless `-f`
names another file, so for Homebrew's file:

```sh
"$(brew --prefix openssh)/bin/ssh-keygen" -R '[qssh.example.org]:2222' \
    -f "$(brew --prefix)/etc/ssh/ssh_known_hosts"
```

## 11. Windows through WSL2

QuantumSSH does not run natively on Windows. On Windows 10 or 11, run it
in a WSL2 distribution with the Linux binary for the machine's
architecture. Nothing here is tested in CI.

1. Install a distribution. Arch Linux is the recommended one, because
   it ships OpenSSH 10.6 for the client (§10):

   ```powershell
   wsl --install archlinux
   ```

2. Turn on systemd if the distribution does not, in its
   `/etc/wsl.conf`, then restart it with `wsl --shutdown`:

   ```ini
   [boot]
   systemd=true
   ```

3. Inside the distribution, follow steps 1 to 5 of this guide.

**Reaching the server.** In WSL's default NAT mode, Windows itself
reaches the server on `localhost`, but other machines on the LAN do not.
To reach it from the LAN, use mirrored networking: on Windows 11 22H2 or
newer, set `networkingMode=mirrored` under `[wsl2]` in
`%UserProfile%\.wslconfig`. Then allow the port through the Hyper-V
firewall, in an administrator PowerShell:

```powershell
New-NetFirewallHyperVRule -Name "QuantumSSH" -DisplayName "QuantumSSH" -Direction Inbound -VMCreatorId '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -Protocol TCP -LocalPorts 2222
```

**A systemd service does not keep WSL running.** The server stops with
the WSL instance, so a WSL2 deployment serves only while the instance is
running.

## 12. Homebrew: a single-user evaluation path

From `0.2.0` on, the tap `gonzafg2/homebrew-quantumssh` installs the
release binary on macOS arm64 and on Linux `x86_64` and `aarch64`
([ADR-0056](adr/0056-homebrew-tap.md)). Its CI checks each `sha256` in
the formula against the signed `SHA256SUMS` before it installs anything.

```sh
brew install gonzafg2/quantumssh/quantumssh openssh
brew unlink openssh
chmod g-w "$(brew --prefix)/etc"
E="$(brew --prefix)/etc/quantumssh"
quantumssh keygen "$E/ssh_host_mldsa44_ed25519_key"
install -m 0644 ~/.ssh/id_ed25519.pub "$E/authorized_keys"
brew services start quantumssh
printf '[127.0.0.1]:2222 %s\n' \
    "$(cut -d' ' -f1-2 "$E/ssh_host_mldsa44_ed25519_key.pub")" > "$E/known_hosts"
"$(brew --prefix openssh)/bin/ssh" -p 2222 \
    -o HostKeyAlgorithms=ssh-mldsa44-ed25519 \
    -o KexAlgorithms=mlkem768x25519-sha256 \
    -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$E/known_hosts" "$USER@127.0.0.1"
```

- Installing by the full name trusts that formula (Homebrew's tap
  trust).
- `~/.ssh/id_ed25519.pub` is your user key. `ssh-keygen -t ed25519`
  creates it if you have none (step 3).
- The formula writes `$(brew --prefix)/etc/quantumssh/config.toml` once,
  and an upgrade keeps your edits. Its paths point inside that
  directory, and its `listen` is `127.0.0.1:2222`.
- The `chmod`: Homebrew's installer leaves its `etc` group-writable on
  macOS for an account in the `admin` group, and the server refuses its
  configuration and keys below a group-writable directory (step 3).
- The server also refuses them below a directory that another user
  owns (step 3), so run `keygen` and `brew services` as the user who
  owns the Homebrew prefix.
- `brew install` trusts the formula's `sha256`, not the PGP signature.
  For the full chain, verify the tarball as in step 1.
- The last two commands trust the host key and pin the connection (§10)
  without writing under `~/.ssh`. The key's line goes in a `known_hosts`
  file of the evaluation's own, and the three options go on the command
  line, so an older `ssh` on the machine is not affected (§10, "Where
  the block goes").
- The user name selects nothing here: any name logs in, and the session
  runs as the user who started the service (step 5).

**Stop it and remove it.** `brew services start` also registers the
server to start at every login, until `brew services stop`:

```sh
brew services stop quantumssh
brew uninstall quantumssh
rm -r "$(brew --prefix)/etc/quantumssh"
rm -f "$(brew --prefix)/var/log/quantumssh.log"
```

- `brew uninstall` leaves the configuration directory, and says so.
  The `rm -r` removes it, with the host key, `authorized_keys` and the
  evaluation's `known_hosts`.
- The last `rm` removes the service's log.
- Where the first `chmod` removed a group write bit, as on macOS,
  `chmod g+w "$(brew --prefix)/etc"` gives it back.
- `brew untap gonzafg2/quantumssh` removes the tap, and
  `brew uninstall openssh` the client, if nothing else uses it.

**This is not the deployment the rest of this guide describes.**
`brew services` runs the server as the user who started it, on macOS
usually an administrator account. That account owns the configuration
under `$(brew --prefix)/etc/quantumssh/`, `authorized_keys` included,
so the server's own account can rewrite its trust anchors, and every
session carries that user's full authority. Steps 2 and 3 instead run it
as a dedicated account that cannot change its configuration or who may
log in ([ADR-0016](adr/0016-phase-1-service-account-uid-model.md)). The
supported server posture stays the Linux deployment.
