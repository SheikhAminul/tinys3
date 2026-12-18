# fillstore

A small, S3-compatible object store written in Rust. Each node has a fixed capacity (for example 50 GB).
A gateway fills one node before using the next, and sends new writes back to a node as soon as deletes or
expiry free space on it.

> **Status: feature-complete and tested; not yet proven in production.** The node, gateway, multipart uploads
> and TLS pass the test suites, randomized tests and 12-minute soak tests with crashes. Try it on your own
> servers before relying on it. See [Status](#status).

## Why

The existing small S3 servers either don't place data by filling nodes in order, need hundreds of MB of
RAM, or carry licences and security records that don't fit. fillstore aims to be:

1. **Secure:** SigV4 only, every byte checked, no `unsafe` code, strict input limits.
2. **Fast:** async I/O, one copy per byte on reads, small objects read and written in one disk trip.
3. **Light on CPU and RAM:** about 7 MB of memory when idle.
4. **Small:** one 4.3 MB binary (node and gateway), no runtime dependencies beyond the C library.

## Quick start

Install with Cargo (Rust 1.90 or newer), or build from a clone with `cargo build --release`:

```sh
cargo install --locked --git https://github.com/SheikhAminul/fillstore
```

Then write a config from [fillstore.example.toml](fillstore.example.toml) and start a node:

```sh
cp fillstore.example.toml fillstore.toml   # set capacity, buckets and keys
chmod 600 fillstore.toml                   # required: the file holds secrets
fillstore serve --config fillstore.toml
```

For several nodes behind one endpoint, run a gateway too (see [Gateway](#gateway)):

```sh
fillstore gateway --config gateway.toml
```

Any S3 client works with path-style addressing:

```sh
aws --endpoint-url http://127.0.0.1:9000 s3 cp photo.jpg s3://tare/photos/photo.jpg
```

```js
// AWS SDK for JavaScript v3
new S3Client({ endpoint: "http://127.0.0.1:9000", region: "us-east-1", forcePathStyle: true, credentials });
```

Other commands:

```sh
fillstore rebuild-index --data /var/lib/fillstore   # rebuild a lost or damaged index from the object files
fillstore --version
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
| CopyObject, UploadPartCopy, versioning, ACLs, tagging, lifecycle | Not yet. Returns 501 NotImplemented rather than silently ignoring |
| SigV2, virtual-hosted bucket names | No. SigV4 and path-style only |

`HeadBucket` also returns `x-fillstore-used` and `x-fillstore-capacity` to keys that can write.

## Gateway

`fillstore gateway --config gateway.toml` (see [gateway.example.toml](gateway.example.toml)) serves the same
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
- **HeadBucket** sums `x-fillstore-used` and `x-fillstore-capacity` over all nodes. Other `x-fillstore-*`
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
- **Code:** `#![forbid(unsafe_code)]` in fillstore itself. Dependencies are well-known crates (tokio, hyper,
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
| Binary size | 4.3 MB (4,329,976 bytes) with the gateway and TLS, stripped, links only libc, libm and libgcc_s |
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

## Testing

```sh
cargo test                                   # unit tests, AWS SigV4 examples, randomized no-panic tests

# Integration tests against a running node (they expect tests/node.toml):
cp tests/node.toml /tmp/node.toml && chmod 600 /tmp/node.toml
./target/release/fillstore serve --config /tmp/node.toml &
python3 tests/s3_compat.py http://127.0.0.1:9100      # needs boto3 and awscrt
node tests/js_compat.mjs http://127.0.0.1:9100        # needs @aws-sdk/client-s3, @aws-sdk/s3-request-presigner, aws4fetch
tests/recovery.sh target/release/fillstore python3    # kill -9 mid-upload, orphans, lost index
tests/gateway.sh target/release/fillstore python3     # two nodes and a gateway, over HTTP and HTTPS
tests/tls.sh target/release/fillstore python3         # HTTPS, protocol versions, slow handshakes, reload
python3 tests/soak.py target/release/fillstore 12 gateway  # long mixed load with crashes (node or gateway)
cargo test --release -- --ignored                     # long randomized tests (about 3 minutes)
```

What the integration tests cover: the AWS CLI, boto3, the AWS SDK for JavaScript v3 and aws4fetch;
every checksum algorithm; signed and unsigned chunked uploads with trailers; presigned URLs, including
expired and tampered ones; access control; tampered signatures, bodies and checksums (nothing is stored);
odd keys; ranges and conditional requests; pagination; DeleteObjects limits and XML entity attacks;
full-node refusal and space reuse; 64 parallel uploads; racing writers on one key (readers always see a
whole object); `kill -9` during an upload; and rebuilding a lost index.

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

Next:

- [ ] A trial on real servers and disks
- [ ] CopyObject
- [ ] Release binaries and packaging

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your option.
