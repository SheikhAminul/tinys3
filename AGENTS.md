# Working on tinys3

Guidance for coding agents (Claude Code, Codex, Cursor and others) and for people new to the code.

tinys3 is one Rust binary with two roles: a **node** that stores objects on its own disk and serves a
subset of the S3 API, and a **gateway** that gives several nodes one S3 endpoint and fills them in order.
The project's priorities, in order: security, speed, low CPU and memory use, a small binary. A change that
trades a higher priority for a lower one needs a strong reason.

## Commands

```sh
export CARGO_TARGET_DIR=target          # all commands below assume the default target dir
cargo build --release                   # target/release/tinys3, about 4.4 MB
cargo fmt --check                       # rustfmt.toml sets max_width = 160
cargo clippy --all-targets -- -D warnings
cargo test                              # unit tests, AWS SigV4 vectors, short randomized tests (seconds)
cargo test --release -- --ignored       # long randomized tests in src/hardening.rs (about 3 minutes)
```

Integration suites (need Python 3 with `boto3 awscrt awscli`; the JavaScript suite needs Node.js with
`@aws-sdk/client-s3 @aws-sdk/lib-storage @aws-sdk/s3-request-presigner aws4fetch`):

```sh
python3 -m venv /tmp/venv && /tmp/venv/bin/pip install boto3 awscrt awscli
cp tests/node.toml /tmp/node.toml && chmod 600 /tmp/node.toml
target/release/tinys3 serve --config /tmp/node.toml &           # port 9100, data in ./data
/tmp/venv/bin/python tests/s3_compat.py http://127.0.0.1:9100       # about 140 checks
tests/recovery.sh target/release/tinys3 /tmp/venv/bin/python     # kill -9, orphans, rebuild-index
tests/tls.sh target/release/tinys3 /tmp/venv/bin/python          # HTTPS, reload, timeouts
JSTEST=/path/with/node_modules tests/gateway.sh target/release/tinys3 /tmp/venv/bin/python
tests/rclone.sh target/release/tinys3                            # rclone against a node and a gateway
/tmp/venv/bin/python tests/ops.py target/release/tinys3          # health, ready, metrics, JSON logs
/tmp/venv/bin/python tests/diskfull.py target/release/tinys3 DIR # DIR on a small tmpfs (needs root to mount)
python3 tests/soak.py target/release/tinys3 12 gateway           # long load test with crashes
```

CI (`.github/workflows/ci.yml`) runs all of these except the soak test and the ignored tests, plus
cargo-deny (`deny.toml`), a Rust 1.90 build and the container build. Run the
suites that touch your change before calling it done; run `tests/gateway.sh` for anything in `s3.rs`,
`auth.rs`, `client.rs` or `gateway.rs`.

## Layout

| File | What it does |
| --- | --- |
| `src/main.rs` | Command line, config loading, listener, TLS accept, connection limits, signals, shutdown |
| `src/config.rs` | Config file parsing and validation (node and gateway roles), size units, key rules |
| `src/s3.rs` | Node request handling: routing, `admit` (auth and access), every S3 operation, XML answers |
| `src/auth.rs` | SigV4: header signatures, presigned URLs, chunk and trailer signatures, and `sign` for the gateway |
| `src/chunked.rs` | Streaming `aws-chunked` decoder |
| `src/checksum.rs` | CRC32, CRC32C, CRC64NVME, SHA-1, SHA-256 checksums |
| `src/store.rs` | On-disk objects, the redb index, the single writer thread (group commit), crash recovery |
| `src/multipart.rs` | Multipart uploads on a node: parts under `parts/`, completion, expiry |
| `src/gateway.rs` | Gateway: lookups, fill-first placement, forwarding, merged listings, stale copy removal |
| `src/client.rs` | The gateway's pooled HTTP/1.1 client to nodes |
| `src/tls.rs` | rustls setup and certificate reload |
| `src/ops.rs` | `/-/health`, `/-/ready`, `/-/metrics` and the request counters |
| `src/log.rs` | Log lines as text or JSON (`info!`, `warn!`, `error!`, request lines) |
| `src/body.rs`, `src/error.rs`, `src/util.rs` | Response bodies, S3 errors, small helpers |
| `src/hardening.rs` | Long randomized tests (ignored by default) |
| `tests/` | Shell, Python and JavaScript integration suites (not part of the crate package) |

## Invariants: don't break these

- **No `unsafe`:** `#![forbid(unsafe_code)]` stays.
- **A key is never a path.** Object files are named by random ids (`objects/ab/cd/<id>`); the key lives only
  in the index and the file's footer.
- **Write order:** temp file, footer, fsync, rename, fsync the folder, then commit the index. Remove old files
  only after the commit. A crash may leave orphan files, never an index entry without its file.
- **Nothing is visible before it's verified:** signature, body digest, Content-MD5 and checksums are checked
  before the index commit. A failed check stores nothing.
- **No reply before the commit is on disk.** All index changes go through the one writer thread in `store.rs`.
- **Capacity is reserved before writing** and released only once the index counts the object.
- **The gateway stores nothing.** Every decision comes from asking the nodes. When a node can't be reached and
  the answer might depend on it, answer 503 SlowDown, never a guess (no partial listings, no 404s, no deletes).
- **Unsupported means 501**, never silently ignored.
- **Bounded everything:** request heads, bodies, XML, keys, metadata, timeouts, connections. New input paths
  need a limit and a randomized no-panic test.
- **Never log secrets,** signatures or presigned query strings. Log with `info!`, `warn!` and `error!` from
  `log.rs`, never `eprintln!`: those respect `log_format` and don't panic when stderr can't be written.
- **Operator endpoints live under `/-/`** and are answered before S3 routing; never forward them to a node.

## Conventions

- Keep dependencies few and with default features off. Adding a crate needs a reason in the commit message;
  check binary size (`ls -l target/release/tinys3`) before and after.
- Comments explain why, in plain sentences. Each module starts with a `//!` summary.
- Errors to clients are S3 error codes from `error.rs`; internal details go to stderr, not to clients.
- Tests that need a running server go in `tests/`; pure logic gets unit tests next to the code.
- Performance claims in the README must come from a measurement, with the machine and date.
- Commit messages: a short imperative subject, then why.
- Update `CHANGELOG.md` under "Unreleased" for anything a user would notice.
