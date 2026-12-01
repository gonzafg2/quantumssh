//! The stack probe of the residue tests: ADR-0061 §5 and ADR-0075 §5.
//!
//! It reads this thread's own stack through `/proc/self/mem`, in safe
//! Rust, so it exists on Linux only, and in tests only. Each operation
//! under test runs under a padding frame and one caller frame, as in
//! the ADRs' measurements. The probe's own calls then do not overwrite
//! what it looks for, and a copy left in the caller's frame stays
//! visible.

use std::hint::black_box;
use std::io::{Read, Seek, SeekFrom};

/// Padding between the probe and the operations it watches.
const PAD: usize = 128 * 1024;
/// Bytes of stack the residue probe reads below itself.
const WINDOW: usize = 512 * 1024;
/// Bytes cleared before each step, so that a count is what that one
/// step left.
const SCRUB: usize = 64 * 1024;
/// Bytes the depth probe reads below the padding. It is twice the
/// largest wipe it checks, the host-key load's 1 MiB (ADR-0075 §3), so
/// an operation that outgrows its wipe still shows how far it went.
const DEPTH_WINDOW: usize = 2 * 1024 * 1024;
/// Bytes the depth probe zeroes first. More than it reads, so that the
/// zeroing's own frame stays below the region read.
const DEPTH_ZEROED: usize = DEPTH_WINDOW + 256 * 1024;
/// A stack that holds the padding, the zeroed region and the frames
/// around them, with room to spare.
const DEPTH_STACK: usize = 8 * 1024 * 1024;

/// The `window` bytes of this thread's stack below the caller, cut
/// short where the mapping ends.
fn stack_below(window: usize) -> Vec<u8> {
    let local = 0u8;
    let top = std::ptr::from_ref(&local).addr();
    let maps = std::fs::read_to_string("/proc/self/maps").expect("/proc/self/maps");
    let floor = maps
        .lines()
        .find_map(|line| {
            let (lo, hi) = line.split_whitespace().next()?.split_once('-')?;
            let lo = usize::from_str_radix(lo, 16).ok()?;
            let hi = usize::from_str_radix(hi, 16).ok()?;
            (lo..hi).contains(&top).then_some(lo)
        })
        .expect("the mapping that holds this stack");
    let start = top.saturating_sub(window).max(floor);
    let mut bytes = vec![0u8; top - start];
    let mut mem = std::fs::File::open("/proc/self/mem").expect("/proc/self/mem");
    mem.seek(SeekFrom::Start(
        u64::try_from(start).expect("a 64-bit address"),
    ))
    .expect("seek to the stack");
    mem.read_exact(&mut bytes).expect("read the stack");
    bytes
}

/// How many of the 16-byte chunks of `secret` are in `stack`.
fn count_in(stack: &[u8], secret: &[u8]) -> usize {
    secret
        .as_chunks::<16>()
        .0
        .iter()
        .filter(|chunk| stack.windows(16).any(|window| window == chunk.as_slice()))
        .count()
}

/// `secret` with each `width`-byte word byte-swapped.
fn swapped(secret: &[u8], width: usize) -> Vec<u8> {
    secret
        .chunks(width)
        .flat_map(|word| word.iter().rev().copied())
        .collect()
}

/// How many of the 16-byte chunks of `secret` are on the stack below
/// the caller.
pub fn found(secret: &[u8]) -> usize {
    count_in(&stack_below(WINDOW), secret)
}

/// How many 16-byte chunks of `secret` are on the stack below the
/// caller, in the three forms ADR-0075 counts: raw, and with each 32-bit
/// or 64-bit word byte-swapped, as SHA-256's and SHA-512's message
/// schedules hold their input.
pub fn found_in_any_form(secret: &[u8]) -> usize {
    // The stack is read first: building the other forms must not add
    // to what it holds.
    let stack = stack_below(WINDOW);
    count_in(&stack, secret)
        + count_in(&stack, &swapped(secret, 4))
        + count_in(&stack, &swapped(secret, 8))
}

/// Fails if a chunk of any of `values`, in any of the three forms, is
/// on the stack below the caller. `after` names the step that ran.
pub fn assert_none_left(after: &str, values: &[(&str, &[u8])]) {
    for (name, value) in values {
        assert_eq!(
            found_in_any_form(value),
            0,
            "{after} left {name} on the stack"
        );
    }
}

/// One caller frame of its own, below the padding.
#[inline(never)]
fn stage<R>(f: impl FnOnce() -> R) -> R {
    f()
}

/// Runs `f` under `PAD` bytes of padding and one caller frame.
// The padding is the point: it keeps the probe's own calls away from
// the frames under test.
#[allow(clippy::large_stack_arrays)]
#[inline(never)]
pub fn deep<R>(f: impl FnOnce() -> R) -> R {
    let pad = [0u8; PAD];
    black_box(&pad);
    let result = stage(f);
    black_box(&pad);
    result
}

/// Clears the region the operations run in.
pub fn scrub() {
    deep(zeroize::zeroize_stack::<SCRUB>);
}

/// Bytes that exist on the heap alone: built one at a time, never as a
/// 16-byte chunk on this stack.
pub fn heap_bytes(len: usize, offset: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let i = u8::try_from(i % 251).expect("below 251");
            black_box(i.wrapping_mul(37).wrapping_add(offset))
        })
        .collect()
}

/// How deep `f` reaches below its caller frame, in bytes: the deepest
/// byte it leaves non-zero in a region zeroed beforehand. Reports at
/// most `DEPTH_WINDOW`. Call it through [`on_a_deep_stack`].
pub fn depth_of<R>(f: impl FnOnce() -> R) -> usize {
    deep(zeroize::zeroize_stack::<DEPTH_ZEROED>);
    let result = deep(f);
    black_box(&result);
    let stack = stack_below(PAD + DEPTH_WINDOW);
    let deepest = stack.iter().position(|&b| b != 0).unwrap_or(stack.len());
    (stack.len() - deepest).saturating_sub(PAD)
}

/// Runs `f` on a thread whose stack holds what [`depth_of`] zeroes.
pub fn on_a_deep_stack<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
    std::thread::Builder::new()
        .stack_size(DEPTH_STACK)
        .spawn(f)
        .expect("spawn a thread with a deep stack")
        .join()
        .expect("the thread with a deep stack")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[inline(never)]
    fn plant(secret: &[u8]) {
        let mut copy = [0u8; 64];
        copy.copy_from_slice(secret);
        black_box(&mut copy);
    }

    /// The control: without it, a probe that had stopped seeing anything
    /// would pass every residue test.
    #[test]
    fn the_probe_sees_a_planted_secret() {
        let secret = heap_bytes(64, 91);
        scrub();
        assert_eq!(
            found(&secret),
            0,
            "the secret is on the stack before it is planted"
        );
        deep(|| plant(&secret));
        assert_eq!(
            found(&secret),
            4,
            "the probe does not see the stack below it"
        );
        scrub();
        assert_eq!(found(&secret), 0, "the scrub left the planted secret");
    }

    /// The control of the other two forms.
    #[test]
    fn the_probe_sees_the_swapped_forms() {
        let secret = heap_bytes(64, 47);
        for width in [4, 8] {
            let form = swapped(&secret, width);
            scrub();
            assert_eq!(found_in_any_form(&secret), 0, "the secret is on the stack");
            deep(|| plant(&form));
            assert_eq!(
                found_in_any_form(&secret),
                4,
                "the probe does not see {width}-byte words swapped"
            );
        }
        scrub();
    }

    /// The control of the depth probe: without it, a probe that had
    /// stopped seeing anything would pass every depth test. The probe
    /// counts from its own frame, a few hundred bytes from the caller's,
    /// so a frame of known size may measure a little short of it.
    #[test]
    fn the_depth_probe_sees_a_known_frame() {
        const FRAME: usize = 64 * 1024;
        #[allow(clippy::large_stack_arrays)]
        #[inline(never)]
        fn use_a_frame() {
            let mut frame = [0x5au8; FRAME];
            black_box(&mut frame);
        }
        let depth = on_a_deep_stack(|| depth_of(use_a_frame));
        assert!(
            (FRAME - 1024..2 * FRAME).contains(&depth),
            "a {FRAME}-byte frame measured {depth} bytes deep"
        );
    }
}
