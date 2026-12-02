#!/usr/bin/env bash
# Runs a confined fuzz target (ADR-0076) in a disposable container of the
# gate image, which tests/gate-image/verify.sh checks on the host first
# (ADR-0059 §4). Every execution of a confined target goes through here:
# the replay of seeds and regressions, a time-boxed run, cmin, tmin and a
# maintainer's reproduction of a finding (a replay of its file).
#
# The container (ADR-0076 §3): no network, no IPC namespace sharing, a
# read-only root, no capabilities, no privilege gain, capped memory and
# processes. Its first process runs as 65533, which owns nothing writable;
# each step runs as 65534. The target binary and the inputs are mounted
# read-only. The only writable places are /scratch, the tmpfs the handlers
# act on, and a tmpfs at a random path for the corpus, the artifacts and
# TMPDIR. Results leave as a tar stream on standard output, which the host
# checks as untrusted before it writes anything.
#
# Usage (from the repository root; GH_TOKEN, or a gh login, for verify.sh):
#   scripts/fuzz-confined.sh list
#       The confined targets, from fuzz/Cargo.toml. Needs Python 3.11+.
#   scripts/fuzz-confined.sh build <target>
#       Builds the target in a container of the gate image, from a copy of
#       the checkout, for Docker's own architecture (ADR-0076 §5). That
#       container has network, to install rustup and cargo-fuzz, and never
#       runs the target. On a Linux host, scripts/fuzz-prepare.sh builds
#       the same binary.
#   scripts/fuzz-confined.sh replay <target> <dir-or-file>...
#       Runs each input once. Directories or files, not both.
#   scripts/fuzz-confined.sh fuzz <target> <corpus-dir> <artifact-dir> \
#           <output-file> [<input-dir>...] [-- <libFuzzer flag>...]
#       Fuzzes from the corpus and the input directories. New corpus
#       entries are added to <corpus-dir>, artifacts written to
#       <artifact-dir>, and libFuzzer's output, bounded, to <output-file>.
#   scripts/fuzz-confined.sh cmin <target> <corpus-dir> <output-file>
#       Replaces the corpus with its minimized set.
#   scripts/fuzz-confined.sh tmin <target> <input-file> <artifact-dir>
#       Minimizes a crashing input to <artifact-dir>/minimized.
#
# Exit: 0 success; 1 the target failed (a finding, or an exit by signal);
#       2 usage or setup error, or an export the host rejected.
set -euo pipefail

# The largest input libFuzzer generates or writes, and so the largest
# member the host accepts (ADR-0076 §3, item 5). Every mode passes it to
# libFuzzer except tmin, which checks its input against it instead.
MAX_LEN=4096
# ponytail: fixed caps on the export stream. A corpus of 65536 entries of
# MAX_LEN bytes, with tar's headers, fits in the 640 MiB; raise both if a
# corpus outgrows them.
MAX_MEMBERS=65536
MAX_STREAM_BYTES=$((640 * 1024 * 1024))
# libFuzzer's output the host keeps, from the start and from the end.
OUTPUT_KEEP=65536

die() { echo "fuzz-confined: $*" >&2; exit 2; }
usage() { sed -n '/^# Usage/,/^# Exit/p' "$0" >&2; exit 2; }

[ "$#" -ge 1 ] || usage
mode=$1
shift

if [ "$mode" = list ]; then
    python3 - <<'PY'
import re, tomllib
with open("fuzz/Cargo.toml", "rb") as f:
    names = tomllib.load(f)["package"]["metadata"]["quantumssh"]["confined"]
assert all(re.fullmatch("[a-z_]+", n) for n in names), names
print("\n".join(names))
PY
    exit 0
fi

[ "$#" -ge 1 ] || usage
target=$1
shift
[[ "$target" =~ ^[a-z_]+$ ]] || usage

# An absolute path, for docker's -v.
abs() { (cd "$(dirname "$1")" && printf '%s/%s\n' "$(pwd)" "$(basename "$1")"); }

image="$(sed -n 's/^image=//p' tests/systemd/run_in_docker.sh)"
[ -n "$image" ] || die "no image pin in tests/systemd/run_in_docker.sh"
bash tests/gate-image/verify.sh >/dev/null || die "the gate image does not verify"
arch="$(docker info --format '{{.Architecture}}')"
[[ "$arch" =~ ^(x86_64|aarch64)$ ]] || die "unsupported Docker architecture '$arch'"
bin_dir="fuzz/target/$arch-unknown-linux-gnu/release"

if [ "$mode" = build ]; then
    [ "$#" -eq 0 ] || usage
    mkdir -p "$bin_dir"
    # The checkout as it stands: tracked and untracked files, minus what
    # .gitignore excludes and what is deleted. The named volumes keep
    # rustup, cargo's registry and the fuzz build between runs.
    # COPYFILE_DISABLE keeps macOS's tar from adding AppleDouble files.
    git ls-files -z --cached --others --exclude-standard |
        while IFS= read -r -d '' f; do [ -e "$f" ] && printf '%s\0' "$f"; done |
        COPYFILE_DISABLE=1 tar --null -T - -cf - |
        docker run -i --rm \
            -v quantumssh-fuzz-cargo:/root/.cargo \
            -v quantumssh-fuzz-rustup:/root/.rustup \
            -v quantumssh-fuzz-target:/src/fuzz/target \
            -w /src "$image" bash -euo pipefail -c '
                tar --warning=no-unknown-keyword -xf - >&2
                if ! [ -x /root/.cargo/bin/rustup ]; then
                    curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs |
                        sh -s -- -y --profile minimal --default-toolchain none >&2
                fi
                . /root/.cargo/env
                bash scripts/fuzz-prepare.sh "$1" >&2
                tar -cf - -C "fuzz/target/$(uname -m)-unknown-linux-gnu/release" "$1"
            ' _ "$target" |
        tar -xf - -C "$bin_dir"
    echo "built: $bin_dir/$target"
    exit 0
fi

bin="$bin_dir/$target"
[ -x "$bin" ] || die "no $bin: build it with scripts/fuzz-prepare.sh $target on Linux, or scripts/fuzz-confined.sh build $target"

# The bounded copy of a step's output (ADR-0076 §3, item 6): the first
# and the last OUTPUT_KEEP bytes. The text is untrusted.
read -r -d '' BOUND <<'PY' || true
import sys
keep = int(sys.argv[1])
head, tail, total = bytearray(), bytearray(), 0
for chunk in iter(lambda: sys.stdin.buffer.read(65536), b""):
    total += len(chunk)
    if len(head) < keep:
        take = keep - len(head)
        head += chunk[:take]
        chunk = chunk[take:]
    tail += chunk
    del tail[:-keep]
out = sys.stdout.buffer
out.write(head)
dropped = total - len(head) - len(tail)
if dropped:
    out.write(b"\n[fuzz-confined: %d bytes dropped]\n" % dropped)
out.write(tail)
PY

# The host's check of the export (ADR-0076 §3, item 5): regular,
# non-sparse members named as libFuzzer names them, of at most MAX_LEN
# bytes, within fixed counts. Writes them flat into <dest>/corpus and
# <dest>/artifacts, which exist and are empty, without owner or mode.
read -r -d '' IMPORT <<'PY' || true
import os, re, sys, tarfile
dest, max_len, max_members, max_bytes = sys.argv[1], *map(int, sys.argv[2:5])
names = {
    "corpus": re.compile(r"[0-9a-f]{40}"),
    "artifacts": re.compile(r"(crash|leak|timeout|oom|slow-unit)-[0-9a-f]{40}|minimized"),
}

class Bounded:
    def __init__(self, f, limit):
        self.f, self.left = f, limit
    def read(self, n=-1):
        if n is None or n < 0 or n > self.left + 1:
            n = self.left + 1
        data = self.f.read(n)
        self.left -= len(data)
        if self.left < 0:
            sys.exit(f"export rejected: more than {max_bytes} bytes")
        return data

count = 0
try:
    with tarfile.open(fileobj=Bounded(sys.stdin.buffer, max_bytes), mode="r|") as tar:
        for m in tar:
            count += 1
            if count > max_members:
                sys.exit(f"export rejected: more than {max_members} members")
            parent, _, name = m.name.partition("/")
            if parent not in names or not names[parent].fullmatch(name):
                sys.exit(f"export rejected: member name {m.name!r}")
            if m.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or m.issparse():
                sys.exit(f"export rejected: {m.name!r} is not a plain regular file")
            if m.size > max_len:
                sys.exit(f"export rejected: {m.name!r} is {m.size} bytes")
            data = tar.extractfile(m).read()
            if len(data) != m.size:
                sys.exit(f"export rejected: {m.name!r} is truncated")
            try:
                with open(os.path.join(dest, parent, name), "xb") as f:
                    f.write(data)
            except FileExistsError:
                sys.exit(f"export rejected: {m.name!r} twice")
except (tarfile.TarError, ValueError, EOFError) as e:
    sys.exit(f"export rejected: a malformed stream ({e})")
PY

# Inputs are mounted read-only at /in/<n>, in the order given.
mounts=() inputs=()
mount_input() {
    [ -e "$1" ] || die "no such input: $1"
    mounts+=(-v "$(abs "$1"):/in/${#inputs[@]}:ro")
    inputs+=("/in/${#inputs[@]}")
}

work="/work-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
tmp="$(mktemp -d)"
cid=""
cleanup() {
    [ -z "$cid" ] || docker rm -f "$cid" >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap cleanup EXIT

start() {
    cid="$(docker run -d --rm \
        --network none --ipc none --read-only \
        --user 65533:65533 --cap-drop ALL --security-opt no-new-privileges \
        --tmpfs /dev/pts:ro,size=4k --tmpfs /dev/mqueue:ro,size=4k \
        --pids-limit 64 --memory 3g \
        --tmpfs /scratch:rw,nosuid,nodev,noexec,size=16m,uid=65534,gid=65534,mode=0700 \
        --tmpfs "$work:rw,nosuid,nodev,noexec,size=512m,uid=65534,gid=65534,mode=0700" \
        -v "$(abs "$bin"):/fuzz/$target:ro" \
        "${mounts[@]}" \
        "$image" sleep infinity)" || die "the container did not start"
    step mkdir "$work/corpus" "$work/artifacts" "$work/tmp" || die "the container has no work tmpfs"
}

# A step as the fuzzing user, from /.
step() { docker exec --user 65534:65534 -w / -e "TMPDIR=$work/tmp" "$cid" "$@"; }

# Runs libFuzzer with the given flags and arguments; its output, bounded,
# goes to $1 (a file, or /dev/stderr). Sets $status to its exit status.
run_target() {
    local output=$1
    shift
    set +e
    step "/fuzz/$target" -artifact_prefix="$work/artifacts/" "$@" 2>&1 |
        python3 -I -c "$BOUND" "$OUTPUT_KEEP" >"$output"
    status=${PIPESTATUS[0]}
    set -e
}

# Ends whatever the fuzzing user left running, then streams the corpus
# and the artifacts out and checks them into $tmp/corpus and
# $tmp/artifacts.
export_results() {
    step kill -KILL -1 2>/dev/null || true
    mkdir "$tmp/corpus" "$tmp/artifacts"
    docker exec --user 65534:65534 -w "$work" "$cid" bash -euo pipefail -c '
        find corpus artifacts -maxdepth 1 -type f -size -"$1"c -print0 |
            tar --null --no-recursion -cf - -T -
    ' _ "$((MAX_LEN + 1))" |
        python3 -I -c "$IMPORT" "$tmp" "$MAX_LEN" "$MAX_MEMBERS" "$MAX_STREAM_BYTES"
}

# Moves the checked files into a host directory, keeping what is there.
add_to() {
    mkdir -p "$2"
    local f
    for f in "$1"/*; do
        [ -e "$f" ] || continue
        [ -e "$2/${f##*/}" ] || mv "$f" "$2/"
    done
}

# The exit for a step's status once its results are out: a failed export
# after a failed step is still the step's failure.
finish() {
    local exported=$1
    if [ "$status" -ne 0 ]; then
        [ "$exported" -eq 0 ] || echo "fuzz-confined: the export failed as well" >&2
        exit 1
    fi
    [ "$exported" -eq 0 ] || die "the export failed"
    exit 0
}

case "$mode" in
    replay)
        [ "$#" -ge 1 ] || usage
        for p in "$@"; do mount_input "$p"; done
        start
        run_target /dev/stderr -max_len="$MAX_LEN" -runs=0 "${inputs[@]}"
        [ "$status" -eq 0 ] || exit 1
        ;;
    fuzz)
        [ "$#" -ge 3 ] || usage
        corpus=$1 artifacts=$2 output=$3
        shift 3
        mkdir -p "$corpus"
        mount_input "$corpus"
        while [ "$#" -gt 0 ] && [ "$1" != -- ]; do mount_input "$1"; shift; done
        [ "$#" -eq 0 ] || shift
        start
        run_target "$output" -max_len="$MAX_LEN" "$@" "$work/corpus" "${inputs[@]}"
        exported=0
        export_results || exported=$?
        if [ "$exported" -eq 0 ]; then
            add_to "$tmp/corpus" "$corpus"
            add_to "$tmp/artifacts" "$artifacts"
        fi
        finish "$exported"
        ;;
    cmin)
        [ "$#" -eq 2 ] || usage
        corpus=$1 output=$2
        mount_input "$corpus"
        start
        run_target "$output" -max_len="$MAX_LEN" -merge=1 "$work/corpus" "${inputs[@]}"
        exported=0
        export_results || exported=$?
        if [ "$status" -eq 0 ] && [ "$exported" -eq 0 ]; then
            find "$corpus" -mindepth 1 -maxdepth 1 -type f -delete
            add_to "$tmp/corpus" "$corpus"
        fi
        finish "$exported"
        ;;
    tmin)
        [ "$#" -eq 2 ] || usage
        [ -f "$1" ] || die "no such file: $1"
        # libFuzzer's crash minimization fails an assertion when -max_len
        # is set, so the input's size bounds the output instead:
        # minimizing never makes an input larger.
        [ "$(wc -c <"$1")" -le "$MAX_LEN" ] || die "$1 is larger than $MAX_LEN bytes"
        artifacts=$2
        mount_input "$1"
        start
        run_target /dev/stderr -minimize_crash=1 -runs=255 \
            -exact_artifact_path="$work/artifacts/minimized" "${inputs[@]}"
        exported=0
        export_results || exported=$?
        [ "$exported" -ne 0 ] || add_to "$tmp/artifacts" "$artifacts"
        finish "$exported"
        ;;
    *)
        usage
        ;;
esac
