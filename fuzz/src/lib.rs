//! What every fuzz target shares (ADR-0060): the allocator cap of §5 and
//! the fixtures of §4, written by `scripts/fuzz-seeds.py`; and the confined
//! targets' scratch tree and confinement check (ADR-0076 §4).
//!
//! Each target links this crate, so each gets the capped allocator.

use cap::Cap;
use std::alloc::System;

/// ADR-0060 §5: more than 64 MiB of live Rust heap aborts, and libFuzzer
/// records the input. The largest legitimate buffer is an SFTP packet of
/// at most 256 KiB; a 32-bit length field can ask for 4 GiB.
#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, 64 * 1024 * 1024);

/// The `userauth_request` target's `authorized_keys`: the Ed25519 public
/// key of RFC 8032 §7.1 TEST 1, and a composite key of ACVP's ML-DSA-44
/// keyGen test case 1 and RFC 8032 §7.1 TEST 2's Ed25519 key.
pub const AUTHORIZED_KEYS: &str = include_str!("../fixtures/authorized_keys");

/// The `user_certificate` target's `trusted_user_ca_keys`: the composite
/// key of the OpenSSH golden vector.
pub const TRUSTED_USER_CA_KEYS: &str = include_str!("../fixtures/trusted_user_ca_keys");

/// The `userauth_request` target's session id.
pub const SESSION_ID: [u8; 32] = [0x5a; 32];

/// The seeds of the `handshake` target's host key.
pub const HOST_KEY_SEEDS: [u8; 64] = [0x42; 64];

/// The confined targets' scratch tree and the check of their confinement
/// (ADR-0076 §4). `scripts/fuzz-confined.sh` provides the confinement: a
/// container with a read-only root, no network and a tmpfs at
/// [`SCRATCH`](confined::SCRATCH), the one place the handlers are meant to
/// act on.
pub mod confined {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    /// The tmpfs the container mounts for the handlers.
    pub const SCRATCH: &str = "/scratch";

    /// The fixed tree, and the session's working directory.
    pub const ROOT: &str = "/scratch/root";

    /// Exits with an error unless the process runs on Linux, not as root,
    /// with `/` read-only and [`SCRATCH`] a tmpfs.
    ///
    /// This is not the confinement. It stops the target before its first
    /// input when it is run on a host, from a replay loop or by hand,
    /// where `/` is writable or `/scratch` is missing.
    pub fn check() {
        if let Err(reason) = confinement() {
            eprintln!(
                "refusing to run a confined target: {reason}. \
                 Run it through scripts/fuzz-confined.sh (ADR-0076)."
            );
            std::process::exit(2);
        }
    }

    #[cfg(target_os = "linux")]
    fn confinement() -> Result<(), String> {
        use rustix::fs::{StatVfsMountFlags, statfs, statvfs};
        if rustix::process::geteuid().is_root() {
            return Err("it runs as root".into());
        }
        let root = statvfs("/").map_err(|e| format!("statvfs(\"/\"): {e}"))?;
        if !root.f_flag.contains(StatVfsMountFlags::RDONLY) {
            return Err("/ is writable".into());
        }
        let scratch = statfs(SCRATCH).map_err(|e| format!("statfs(\"{SCRATCH}\"): {e}"))?;
        // TMPFS_MAGIC, from linux/magic.h. The literal takes f_type's own
        // type, which differs between architectures.
        if scratch.f_type != 0x0102_1994 {
            return Err(format!("{SCRATCH} is not a tmpfs"));
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn confinement() -> Result<(), String> {
        Err("it runs only on Linux".into())
    }

    /// Rebuilds the fixed tree under [`ROOT`] and makes it the process's
    /// working directory, before each input:
    /// - sets the mode of [`SCRATCH`] and of every directory below it to
    ///   `0700`, so a fuzzed mode cannot keep the reset out or pass a
    ///   setgid bit on to the new tree;
    /// - empties [`SCRATCH`];
    /// - writes a regular file, a directory holding a file, an empty
    ///   directory, a symlink to the file and a symlink to the directory;
    /// - changes into [`ROOT`], as the helper changes into the home
    ///   directory: the handlers resolve a relative path against the
    ///   process's working directory.
    ///
    /// `scripts/fuzz-seeds.py` names the same tree.
    ///
    /// # Panics
    ///
    /// If the tree cannot be rebuilt: an input left state that the reset
    /// cannot undo, and libFuzzer records that input.
    pub fn reset() {
        let scratch = Path::new(SCRATCH);
        set_modes(scratch);
        for entry in fs::read_dir(scratch).unwrap_or_else(|e| panic!("list {SCRATCH}: {e}")) {
            let entry = entry.unwrap_or_else(|e| panic!("list {SCRATCH}: {e}"));
            let path = entry.path();
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            let removed = if is_dir {
                fs::remove_dir_all(&path)
            } else {
                fs::remove_file(&path)
            };
            removed.unwrap_or_else(|e| panic!("remove {}: {e}", path.display()));
        }

        let root = Path::new(ROOT);
        let built = fs::create_dir(root)
            .and_then(|()| fs::write(root.join("file"), b"file\n"))
            .and_then(|()| fs::create_dir(root.join("dir")))
            .and_then(|()| fs::write(root.join("dir/inner"), b"inner\n"))
            .and_then(|()| fs::create_dir(root.join("empty")))
            .and_then(|()| symlink("file", root.join("link")))
            .and_then(|()| symlink("dir", root.join("dirlink")))
            .and_then(|()| std::env::set_current_dir(root));
        built.unwrap_or_else(|e| panic!("build {ROOT}: {e}"));
    }

    /// Sets `dir`'s mode to `0700`, then does the same for each directory
    /// it holds. A directory's mode is set before it is listed, so a
    /// fuzzed mode of `0000` does not stop the walk. Symlinks are not
    /// followed: a directory entry's type is the link's own.
    fn set_modes(dir: &Path) {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("chmod {}: {e}", dir.display()));
        let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("list {}: {e}", dir.display()));
        for entry in entries {
            let entry = entry.unwrap_or_else(|e| panic!("list {}: {e}", dir.display()));
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                set_modes(&entry.path());
            }
        }
    }
}
