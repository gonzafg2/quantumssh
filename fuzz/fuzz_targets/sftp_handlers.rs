//! The SFTP request handlers, through the helper's own `serve`: one
//! session's client byte stream per input, over a fixed tree that is
//! rebuilt before each input. The handlers act on the filesystem, so the
//! target runs only inside the container of `scripts/fuzz-confined.sh`,
//! and refuses to run anywhere else (ADR-0076).
#![no_main]

use libfuzzer_sys::fuzz_target;
use quantumssh_core::fuzzing;
use quantumssh_fuzz::confined;
use std::path::Path;

fuzz_target!(init: confined::check(), |data: &[u8]| {
    confined::reset();
    fuzzing::sftp_session(data, Path::new(confined::ROOT));
});
