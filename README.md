# tinys3

**Lightweight, self-hosted S3-compatible object storage in one 4.4 MB Rust binary.** Run it on each storage
server to get an S3 API on that server's disk with a fixed capacity, and put the tinys3 gateway in front to
use several servers as one endpoint that fills them in order: the first until its cap, then the next. Deleted
space on an earlier server is used again straight away.

[![crates.io](https://img.shields.io/crates/v/tinys3.svg)](https://crates.io/crates/tinys3)
[![CI](https://github.com/SheikhAminul/tinys3/actions/workflows/ci.yml/badge.svg)](https://github.com/SheikhAminul/tinys3/actions/workflows/ci.yml)
[![Licence: MIT or Apache-2.0](https://img.shields.io/crates/l/tinys3.svg)](#licence)
[![Minimum Rust version](https://img.shields.io/crates/msrv/tinys3.svg)](https://www.rust-lang.org/tools/install)

> **Status: ready for production use (version 0.2).** Every change runs the full test suite in CI: S3
> compatibility with the AWS CLI, boto3, the AWS SDK for JavaScript and rclone; crash, disk-full and TLS tests;
> randomized tests of every parser; and a dependency audit. It's young software that keeps one copy of each
> object, so protect your disks with RAID or backups (see [Before you rely on it](#before-you-rely-on-it)) and
> report problems in the issue tracker. [How it's tested](#how-its-tested) has the details.

Works with any S3 client that uses SigV4 and path-style URLs; tested with the AWS CLI, boto3, the AWS SDK for
JavaScript v3, aws4fetch and rclone.

## Why

The existing small S3 servers either don't place data by filling nodes in order, need hundreds of MB of
RAM, or carry licences and security records that don't fit. tinys3 aims to be:

1. **Secure:** SigV4 only, every byte checked, no `unsafe` code, strict input limits.
2. **Fast:** async I/O, one copy per byte on reads, small objects read and written in one disk trip.
3. **Light on CPU and RAM:** about 7 MB of memory when idle, 27 MB at peak in the tests below.
4. **Small:** one 4.4 MB binary (node and gateway), no runtime dependencies beyond the C library.

Use tinys3 when you want plain object storage for an application on one or a few servers, with each
server's share capped. Use something else when you need replication or erasure coding across servers,
versioning, object lock, IAM policies or a web console.

## Compared with other self-hosted S3 servers

tinys3 keeps a narrow feature set so it can stay small. Other servers do much more; this table is about
footprint and placement only.

| Server | Language | Licence | Idle memory | How data is placed across servers |
| --- | --- | --- | --- | --- |
| tinys3 | Rust | MIT or Apache-2.0 | 6.6 MB per node, 5.3 MB gateway | Fills servers in order, each up to its cap |
| [Garage](https://garagehq.deuxfleurs.fr/) | Rust | AGPL-3.0 | about 53 MB | Spreads by capacity weight; one copy per object is documented as for testing only |
| [RustFS](https://github.com/rustfs/rustfs) | Rust | Apache-2.0 | about 345 MB | Distributed pools |
| MinIO | Go | AGPL-3.0 | about 424 MB | Server pools; community repository archived in April 2026 |
| [SeaweedFS](https://github.com/seaweedfs/seaweedfs) | Go | Apache-2.0 | about 804 MB (three processes) | Volume servers |

tinys3's figures are from [Measured performance](#measured-performance). The others are from one
[independent benchmark](https://gist.github.com/komsit37/7029089c05b741931dd21ac49687dd4b) (March 2026), on
a different machine, so compare them only roughly.

## Installation

tinys3 is a command-line program published on [crates.io](https://crates.io/crates/tinys3). It needs Rust
1.90 or newer ([install Rust with rustup](https://www.rust-lang.org/tools/install)) and runs on Linux.

```sh
cargo install tinys3 --locked
tinys3 --version
```

`--locked` builds with the exact dependency versions that were tested. The program lands in
`~/.cargo/bin/tinys3`; copy it to `/usr/local/bin` for a system service. Run the same command again to update,
and `cargo uninstall tinys3` to remove it.

Other ways to get it:

- **From source:** `git clone https://github.com/SheikhAminul/tinys3 && cd tinys3 && cargo build --release`,
  which gives `target/release/tinys3`.
- **Container:** build the image from the [Dockerfile](Dockerfile); see [Running in production](#running-in-production).
- **Post-quantum TLS:** `cargo install tinys3 --locked --features post-quantum` uses aws-lc for the
  X25519MLKEM768 key exchange. It needs a C compiler and adds about 2 MB.

There are no prebuilt binaries yet.

## Quick start

Run one node on your machine and talk to it with the AWS CLI.

1. Make a secret key:

   ```sh
   head -c 32 /dev/urandom | base64
   ```

2. Write `tinys3.toml`, pasting the secret in place of the placeholder:

   ```toml
   listen = "127.0.0.1:9000"
   data_dir = "./data"
   capacity = "10GB"
   buckets = ["my-bucket"]

   [[keys]]
   access_key = "MYACCESSKEY00001"
   secret_key = "paste-the-secret-from-step-1-here"
   read_write = ["my-bucket"]
   ```

   Every setting is explained in [tinys3.example.toml](tinys3.example.toml).

3. Make the file private (tinys3 refuses to start otherwise, because it holds secrets) and start the node:

   ```sh
   chmod 600 tinys3.toml
   tinys3 serve --config tinys3.toml
   ```

4. In another terminal, upload and list a file:

   ```sh
   export AWS_ACCESS_KEY_ID=MYACCESSKEY00001 AWS_SECRET_ACCESS_KEY=<the secret> AWS_DEFAULT_REGION=us-east-1
   aws --endpoint-url http://127.0.0.1:9000 s3 cp photo.jpg s3://my-bucket/photos/photo.jpg
   aws --endpoint-url http://127.0.0.1:9000 s3 ls s3://my-bucket/photos/
   ```

Any S3 client works with path-style addressing and any region name:

```js
// AWS SDK for JavaScript v3
new S3Client({ endpoint: "http://127.0.0.1:9000", region: "us-east-1", forcePathStyle: true, credentials });
```

```python
# boto3
boto3.client("s3", endpoint_url="http://127.0.0.1:9000", config=Config(s3={"addressing_style": "path"}))
```

For several servers behind one endpoint, run a node on each and a gateway in front:
`tinys3 gateway --config gateway.toml` (see [Gateway](#gateway) and [gateway.example.toml](gateway.example.toml)).

Other commands:

```sh
tinys3 rebuild-index --data /var/lib/tinys3   # rebuild a lost or damaged index from the object files
tinys3 --version
```

## S3 support

| Operation | Support |
| --- | --- |
| PutObject | Yes. Content-MD5, `x-amz-checksum-*` (CRC32, CRC32C, CRC64NVME, SHA1, SHA256), `If-None-Match: *`, user metadata, stored headers |
| GetObject, HeadObject | Yes. Single ranges, `If-Match`, `If-None-Match`, `response-*` overrides, checksums with `x-amz-checksum-mode: ENABLED` |
| DeleteObject, DeleteObjects | Yes. Up to 1000 keys per request |
| ListObjectsV2, ListObjects (v1) | Yes. Prefix, delimiter, pagination, `start-after`, `encoding-type=url` |
| ListBuckets, HeadBucket, GetBucketLocation | Yes. Buckets are fixed in the config |
| Presigned URLs | GET, HEAD and PUT of single objects, up to 7 days |
| Upload bodies | Plain, `UNSIGNED-PAYLOAD`, signed SHA-256, and `aws-chunked` with or without chunk signatures and trailing checksums |
| Multipart upload | Yes. Create, UploadPart, Complete, Abort, ListParts, ListMultipartUploads; COMPOSITE and FULL_OBJECT checksums; unfinished uploads expire after `upload_expiry_days` |
| CopyObject, UploadPartCopy | Yes. Metadata `COPY` or `REPLACE`, `x-amz-copy-source-if-match` and `-if-none-match`, source ranges for parts; the source's checksum is verified on the way. Through the gateway, a copy stays on the source's node when it has room and is streamed to another node when it doesn't |
| Versioning, ACLs, tagging, lifecycle, copy date preconditions | Not yet. Returns 501 NotImplemented rather than silently ignoring |
| SigV2, virtual-hosted bucket names | No. SigV4 and path-style only |

`HeadBucket` also returns `x-tinys3-used` and `x-tinys3-capacity` to keys that can write.

## Gateway

`tinys3 gateway --config gateway.toml` (see [gateway.example.toml](gateway.example.toml)) serves the same
S3 API from one endpoint in front of several nodes. A new object goes to the first node in the list with room
for it; an overwrite stays on the node that holds the key if it still fits there. Space freed by deletes on an
earlier node is used again for the next write.

How it works: the gateway checks each client's signature and access with the same code as a node, then
forwards the client's request unchanged (body streamed, never buffered), so the node checks the signature,
body digests and checksums again. To find a key it asks every node in parallel (`HEAD`), signing those and
its other own requests with the gateway key. Each object lives on one node. If a key is found on two nodes
(an overwrite that moved to another node, or a node that was down during a delete), the newest copy wins and
the older one is removed with a delete that only succeeds if that copy hasn't changed since. Listings ask
every node and merge the answers into one sorted, paged listing. Multipart uploads start on the first node
with at least `multipart_headroom` free (else the one with the most room); the node's id inside the upload id
sends every later part to the same node.

Setup: every node needs a distinct `node_id` matching its `id` in the gateway's list, the same client keys and
buckets as the gateway, and the gateway key with `read_write` to those buckets. Node clocks must be in sync
(NTP), because the newest modification time decides between two copies. Keep the nodes reachable only by
the gateway or use `https://` node URLs; on start the gateway warns about any node it can't reach, that
refuses its key, or whose `node_id` doesn't match.

Where the gateway differs from a single node:

- **Extra round trip:** GET, HEAD, PUT and Complete first look the key up on every node.
- **A node down:** keys on the other nodes can still be read and written, but a key that isn't found while a
  node is unreachable answers 503 SlowDown rather than 404, and so do DELETE, DeleteObjects, listings,
  HeadBucket and `If-None-Match: *` writes, since the missing node might hold the key. Clients retry 503s.
  A delete checks that every node answers before it deletes anywhere, so an old copy can't come back.
- **`If-None-Match: *`** on PUT is checked across all nodes and again on the chosen node, but not atomically
  across nodes. Other `If-None-Match` values and `If-Match` on PUT return 501.
- **Full:** 507 InsufficientStorage when no node has room; if a node fills up between the lookup and the
  write, the answer is 503 so the client retries and the gateway picks again.
- **DeleteObjects** goes to every node; the answer is passed on if all nodes agree, else 503. It must be sent
  with a Content-Length (not `aws-chunked`).
- **HeadBucket** sums `x-tinys3-used` and `x-tinys3-capacity` over all nodes. Other `x-tinys3-*`
  headers from nodes are removed.
- **Request ids** are the node's for forwarded requests, the gateway's own for merged answers.

Known limits of the gateway, found by the soak tests and left as they are because fixing them would cost a
lookup on every write:

- Two PUTs of the same key at the same moment can land on different nodes. Reads and listings show the
  newest; the older copy is removed the next time the key is read or written, and until then its space is
  counted on its node.
- While an overwrite moves a key to another node, a listing can miss it (seen once in 10,000 listings).
- A node that goes down in the instant between the delete's check and the delete itself can still keep an
  old copy.


## Configuration

Each process reads one TOML file, which must be mode 0600 because it holds secret keys. The commented
examples list every setting: [tinys3.example.toml](tinys3.example.toml) for a node and
[gateway.example.toml](gateway.example.toml) for a gateway. The main node settings:

| Setting | Default | Meaning |
| --- | --- | --- |
| `listen` | required | Address and port, for example `0.0.0.0:9000` |
| `data_dir` | required | Folder for objects and the index, created with mode 0700 |
| `capacity` | required | Most object bytes this node holds, for example `50GB`; then 507 InsufficientStorage |
| `min_free` | `1GB` | Refuse writes when the disk's real free space would drop below this |
| `max_object_size` | `5GiB` | Largest object, for a single PUT or a completed multipart upload |
| `max_connections` | `256` | Open connections at once |
| `buckets` | required | Fixed list of bucket names; there is no API to create buckets |
| `node_id` | none | This node's name in a gateway's node list |
| `access_log` | `false` | One line per request: id, method, path, status, time, client address |
| `log_format` | `"text"` | `"json"` writes every log line as one JSON object, for log collectors |
| `metrics` | `false` | Serve Prometheus metrics at `/-/metrics` |
| `[tls]` | off | `cert` and `key` PEM files for HTTPS; SIGHUP reloads them |
| `[[keys]]` | required | Access key, secret, and `read` or `read_write` bucket lists (`"*"` for all) |

## Running in production

### As a systemd service

Hardened units for a node and a gateway are in [contrib/systemd](contrib/systemd). They run tinys3 as a
dedicated user that can write only its data folder. For a node:

```sh
sudo install -m 0755 ~/.cargo/bin/tinys3 /usr/local/bin/tinys3
sudo useradd --system --home-dir /var/lib/tinys3 --shell /usr/sbin/nologin tinys3
sudo install -d -m 0750 -o root -g tinys3 /etc/tinys3
sudo install -m 0600 -o tinys3 -g tinys3 tinys3.toml /etc/tinys3/tinys3.toml   # data_dir = "/var/lib/tinys3"
sudo cp contrib/systemd/tinys3.service /etc/systemd/system/
sudo systemctl enable --now tinys3
journalctl -u tinys3 -f                                                          # logs
```

The gateway is the same with `gateway.toml` and `tinys3-gateway.service`.

### HTTPS

Add a `[tls]` table after the plain settings in the config, with a PEM certificate chain (leaf first) and its
private key. The key must be mode 0600 and owned by the service user.

```toml
[tls]
cert = "/etc/tinys3/cert.pem"
key = "/etc/tinys3/key.pem"
```

tinys3 serves TLS 1.2 and 1.3 only. After renewing the certificate (for example from a certbot deploy hook),
run `sudo systemctl reload tinys3`: it loads the new files without dropping connections, and keeps the old
certificate if the new files are bad. Without `[tls]`, put a TLS proxy in front or use a private network.

### In a container

The [Dockerfile](Dockerfile) builds a 49 MB image on distroless that runs as uid 65532. There is no published
image yet, so build it yourself:

```sh
docker build -t tinys3 https://github.com/SheikhAminul/tinys3.git
sudo chown 65532:65532 tinys3.toml data && chmod 600 tinys3.toml   # data_dir = "/data" in the config
docker run -d -p 9000:9000 -v "$PWD/tinys3.toml:/etc/tinys3/tinys3.toml:ro" -v "$PWD/data:/data" tinys3
```

### Health checks and monitoring

Every node and gateway answers these without a signature. They can't clash with a bucket, because bucket names
can't start with `-`, and they reveal nothing about stored objects.

| Path | Answers |
| --- | --- |
| `/-/health` | 200 while the process serves requests: a liveness check |
| `/-/ready` | 200 when it can do its job, else 503 with the reason. A node checks its index and disk; a gateway checks that every node answers |
| `/-/metrics` | With `metrics = true`: requests by status class, request time, open connections, uptime and version; a node adds used, capacity, available and free disk bytes; a gateway adds `tinys3_node_up` per node |

Logs go to stderr, which systemd sends to the journal. Server errors, warnings (such as a full disk) and, with
`access_log = true`, one line per request are written as text or, with `log_format = "json"`, as JSON. Query
strings are never logged, so presigned signatures stay out of logs. A full disk under the log file doesn't stop
the server.

### Before you rely on it

- **One copy per object:** tinys3 doesn't replicate. Protect each node's disk with RAID or back up its data
  folder; `tinys3 rebuild-index` recreates the index from the object files alone.
- **Clocks:** keep server clocks in sync (NTP). Requests more than 15 minutes off are refused, and the gateway
  uses modification times to pick the newest copy.
- **Network:** keep nodes reachable only by the gateway, or give them HTTPS too.

## Security

- **Authentication:** AWS Signature V4 for headers, presigned URLs, and chunk and trailer signatures,
  checked against AWS's published examples. Signatures are compared in constant time. Requests more than
  15 minutes from the server's clock are refused. Any `x-amz-*` header that isn't signed is refused.
- **Access:** keys get read or read-write access to named buckets. Presigned URLs reach only single objects.
- **Integrity:** the body is checked against its signed SHA-256, Content-MD5, `x-amz-checksum-*` value and
  chunk signatures *before* the object becomes visible. A failed check stores nothing.
- **File access:** object files are named by a random 128-bit id, never by the key, so a key such as
  `../../etc/passwd` can't touch the file system. Data folders are mode 0700, files 0600.
- **Limits:** request heads 32 KiB, keys 1024 bytes, user metadata 2 KiB, DeleteObjects bodies 2 MiB.
  Slow senders are dropped after 30 s waiting for headers or 60 s between body chunks, and after 10 s if a
  TLS handshake doesn't finish. An error answer to a request with a body closes the connection.
- **Parsing:** XML is parsed without DTDs or entity expansion, with capped text and depth. Parsers, the
  signature checks and the gateway's listing merge have randomized tests (millions of cases) that check they
  never panic, because a panic would stop the server, and that merged pages match a brute-force model.
- **TLS:** rustls with TLS 1.2 and 1.3 only, for clients and between gateway and nodes. The key file must be
  private, and SIGHUP loads a renewed certificate (a bad one is refused, the old one stays). Build with
  `--features post-quantum` to use aws-lc and the X25519MLKEM768 key exchange (about 2 MB more).
- **Dependencies:** `cargo audit` is clean.
- **Code:** `#![forbid(unsafe_code)]` in tinys3 itself. Dependencies are well-known crates (tokio, hyper,
  redb, RustCrypto).

## Durability

Each upload is written to a temporary file, synced, renamed into place, its folder synced, and only then
recorded in the index (a [redb](https://github.com/cberner/redb) database, which is crash-safe). Index
changes from concurrent requests share one commit (up to 512 at a time), and no request is answered before
its commit is on disk. Each object
file ends with a footer holding its bucket, key and metadata, so `rebuild-index` can recreate the index
from the files alone. After a crash, the next start removes temporary and orphaned files. A replaced or
deleted object's space is reusable as soon as the request returns. Multipart parts are files of their own,
count toward capacity, survive restarts, and are joined into one object file on Complete.

`capacity` counts object bytes. File systems use at least one block (usually 4 KiB) per file, so many tiny
objects take more disk than their total size. `min_free` guards the real free space on the disk.

## Measured performance

Measured on 18 December 2026 on a 4-vCPU Xeon (2.1 GHz) cloud VM with 16 GB of RAM, using the release
build. The load generator ([oha](https://github.com/hatoo/oha)) ran on the same machine, so it competed
for CPU. Treat these as a first baseline, not a benchmark.

| Measure | Result |
| --- | --- |
| Binary size | 4.4 MB (4,436,088 bytes) with the gateway, TLS and copies, stripped, links only libc, libm and libgcc_s |
| Memory, idle | 6.6 MB resident |
| Memory, peak under load | 27 MB (64 connections) |
| Memory with 100,000 objects | 29 MB peak while writing; index file 16 MB |
| Start-up | 31 ms after a clean stop; 0.4 to 2.9 s after a crash with 100,000 objects (orphan scan) |
| GET 4 KB, 64 connections | 26,400 requests/s, p99 4.9 ms, about 96 µs of server CPU per request |
| HEAD, 64 connections | 37,100 requests/s, p99 3.7 ms |
| GET 10 MB, 8 connections | 3.4 GiB/s |
| PUT 4 KB, 64 connections | 6,560 requests/s, p99 17 ms |
| PUT 4 KB, 16 connections | 5,100 requests/s, p99 6.3 ms (2,600 before index commits were batched) |
| PUT 4 KB, 1 connection | 790 requests/s, median 1.1 ms |
| PUT 10 MB, 4 connections | 700 MB/s |
| Soak test, 12 minutes of mixed load with 4 crashes | 25 MB peak, 23 MB at the end |
| List 997 common prefixes from 100,000 keys | 10 ms |
| `rebuild-index`, 100,000 objects | 6 s, 31 MB peak |

Every PUT syncs its file, its folder and the index to disk, so small-write speed depends mostly on the disk.

Through the gateway, measured the same day on the same machine: two nodes, the gateway and oha all shared the
4 vCPUs, so these numbers are limited by CPU. "Direct" is the same request sent straight to the node.

| Measure | Direct to a node | Through the gateway |
| --- | --- | --- |
| GET 4 KB, 64 connections | 24,800 requests/s, p99 5.4 ms | 11,100 requests/s, p99 10.6 ms |
| HEAD, 64 connections | 33,600 requests/s, p99 4.1 ms | 12,000 requests/s, p99 9.5 ms |
| GET 10 MB, 8 connections | 3.4 GiB/s | 2.0 GiB/s |
| PUT 4 KB, 1 connection | 745 requests/s, median 1.2 ms | 572 requests/s, median 1.6 ms |
| PUT 4 KB, 16 connections | 4,750 requests/s, p99 6.6 ms | 3,500 requests/s, p99 10.8 ms |
| PUT 10 MB, 4 connections | 720 MB/s | 620 MB/s |

The gateway itself used 5.3 MB of memory idle and 15.6 MB at peak, and about 110 µs of CPU per small GET or
HEAD (a lookup on both nodes plus the forwarded request), 150 µs per small PUT, and about 6 ms per 10 MB GET
or PUT (0.6 ms per MB streamed).

## How it's tested

CI runs all of this on every push; see [.github/workflows/ci.yml](.github/workflows/ci.yml).

```sh
cargo test                                   # unit tests, AWS SigV4 examples, randomized no-panic tests

# Integration tests against a running node (they expect tests/node.toml):
cp tests/node.toml /tmp/node.toml && chmod 600 /tmp/node.toml
./target/release/tinys3 serve --config /tmp/node.toml &
python3 tests/s3_compat.py http://127.0.0.1:9100   # boto3 and the AWS CLI; needs boto3, awscrt, awscli
node tests/js_compat.mjs http://127.0.0.1:9100     # needs @aws-sdk/client-s3, @aws-sdk/lib-storage, @aws-sdk/s3-request-presigner, aws4fetch
tests/recovery.sh target/release/tinys3 python3    # kill -9 mid-upload and mid-part, orphans, lost index
tests/gateway.sh target/release/tinys3 python3     # two nodes and a gateway, over HTTP and HTTPS
tests/tls.sh target/release/tinys3 python3         # HTTPS, protocol versions, slow handshakes, reload
tests/rclone.sh target/release/tinys3              # rclone copy, check, sync, moves, ranges; node and gateway
python3 tests/ops.py target/release/tinys3         # health, readiness, metrics, JSON logs
python3 tests/diskfull.py target/release/tinys3 /mnt/full   # a full file system (a small tmpfs)
python3 tests/soak.py target/release/tinys3 12 gateway      # long mixed load with crashes (node or gateway)
cargo test --release -- --ignored                  # long randomized tests (about 3 minutes)
```

CI also checks formatting and Clippy warnings, builds with the oldest supported Rust (1.90), checks
dependencies against the RustSec advisory database and a licence policy with cargo-deny, and builds the
container image.

What the integration tests cover: the AWS CLI (including multipart uploads, server-side multipart copies and
`mv`), boto3 (including managed copies), the AWS SDK for JavaScript v3, aws4fetch and rclone; every checksum
algorithm; signed and unsigned chunked uploads with trailers; presigned URLs, including expired and tampered
ones; access control; tampered signatures, bodies and checksums (nothing is stored); odd keys; ranges and
conditional requests; pagination; DeleteObjects limits and XML entity attacks; server-side copies within and
between nodes; full-node refusal and space reuse; a full disk (507, nothing acknowledged is lost, recovery
once space is back); 64 parallel uploads; racing writers on one key (readers always see a whole object);
`kill -9` during an upload; rebuilding a lost index; and node failure behind a gateway.

## FAQ

**Is tinys3 a MinIO alternative?** For applications that store, read, list and delete objects through the
operations in [S3 support](#s3-support), yes, with a much smaller footprint. It has no versioning,
replication, IAM policies, lifecycle rules or web console.

**Does it keep more than one copy of my data?** No. Each object lives on one node. Use RAID or backups.

**Can I add a server later?** Yes. Add a node to the end of the gateway's `[[nodes]]` list and restart the
gateway. Existing objects stay where they are, and new objects go to the first node with room. There is no
automatic rebalancing or draining of a node.

**What happens when every node is full?** Uploads get 507 InsufficientStorage. Deleting objects frees space at
once.

**How large can an object be?** Up to `max_object_size` (5 GiB by default), sent as one PUT or as a multipart
upload of up to 10,000 parts. Raise the setting for larger objects.

**How do I monitor it?** Point your load balancer or orchestrator at `/-/ready`, and Prometheus at
`/-/metrics` with `metrics = true`. See [Health checks and monitoring](#health-checks-and-monitoring).

**Can objects expire automatically?** Not yet; lifecycle rules return 501. Delete them from your application
or a scheduled job.

**Which platforms does it run on?** It is built and tested on Linux. It uses Unix file APIs, so Windows isn't
supported.

**Does it support virtual-hosted bucket URLs or SigV2?** No. Use path-style addressing (`forcePathStyle`) and
SigV4, which current AWS SDKs use by default.

## Status

Done:

- [x] Storage node: S3 API above, SigV4, checksums, capacity limit with 507 when full
- [x] Crash safety: synced writes, orphan cleanup, `rebuild-index`, crash tests including mid-part
- [x] Multipart uploads, including the AWS CLI and SDK upload helpers
- [x] Batched index commits for concurrent writes
- [x] TLS with certificate reload; optional post-quantum key exchange
- [x] Gateway that fills nodes in order, over HTTP or HTTPS to the nodes
- [x] Dependency audit, randomized tests, 12-minute soak tests of node and gateway with crashes
- [x] Measurements of size, memory, CPU and throughput
- [x] Published on crates.io
- [x] Server-side copies (CopyObject, UploadPartCopy), also across nodes
- [x] Health, readiness and Prometheus metrics endpoints; JSON logs
- [x] Disk-full handling; rclone, dependency audit and oldest-Rust checks in CI

Next:

- [ ] A trial on real servers and disks
- [ ] Prebuilt binaries on each tagged release (the workflow is ready) and a published container image

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) (also read by coding agents such as Claude
Code). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Changes are listed in
[CHANGELOG.md](CHANGELOG.md).

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your option.
