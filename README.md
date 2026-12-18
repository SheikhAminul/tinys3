# fillstore

A small, S3-compatible object store written in Rust. Each node has a fixed capacity (for example 50 GB).
A gateway (not built yet) will fill one node before using the next, and send new writes back to a node as
soon as deletes or expiry free space on it.

> **Status: early development, not production-ready.** The storage node works and is tested, but there is
> no TLS, no multipart upload and no gateway yet. See [Status](#status) for what's done and what's left.

## Why

The existing small S3 servers either don't place data by filling nodes in order, need hundreds of MB of
RAM, or carry licences and security records that don't fit. fillstore aims to be:

1. **Secure:** SigV4 only, every byte checked, no `unsafe` code, strict input limits.
2. **Fast:** async I/O, one copy per byte on reads, small objects read and written in one disk trip.
3. **Light on CPU and RAM:** about 4 MB of memory when idle.
4. **Small:** one 2.2 MB binary, no runtime dependencies beyond libc.

## Quick start

```sh
cargo build --release
cp fillstore.example.toml fillstore.toml   # set capacity, buckets and keys
chmod 600 fillstore.toml                   # required: the file holds secrets
./target/release/fillstore serve --config fillstore.toml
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
| Multipart upload, CopyObject, versioning, ACLs, tagging, lifecycle | Not yet. Returns 501 NotImplemented rather than silently ignoring |
| SigV2, virtual-hosted bucket names | No. SigV4 and path-style only |

`HeadBucket` also returns `x-fillstore-used` and `x-fillstore-capacity` to keys that can write, which the
gateway will use to place new objects.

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
  Slow senders are dropped after 30 s waiting for headers or 60 s between body chunks.
- **Parsing:** XML is parsed without DTDs or entity expansion. Parsers are covered by randomized tests that
  check they never panic, because a panic would stop the server.
- **Code:** `#![forbid(unsafe_code)]` in fillstore itself. Dependencies are well-known crates (tokio, hyper,
  redb, RustCrypto).
- **Not yet:** TLS. Until then, run nodes on a private network or behind a TLS proxy.

## Durability

Each upload is written to a temporary file, synced, renamed into place, its folder synced, and only then
recorded in the index (a [redb](https://github.com/cberner/redb) database, which is crash-safe). Each object
file ends with a footer holding its bucket, key and metadata, so `rebuild-index` can recreate the index
from the files alone. After a crash, the next start removes temporary and orphaned files. A replaced or
deleted object's space is reusable as soon as the request returns.

`capacity` counts object bytes. File systems use at least one block (usually 4 KiB) per file, so many tiny
objects take more disk than their total size. `min_free` guards the real free space on the disk.

## Measured performance

Measured on 18 December 2026 on a 4-vCPU Xeon (2.1 GHz) cloud VM with 16 GB of RAM, using the release
build. The load generator ([oha](https://github.com/hatoo/oha)) ran on the same machine, so it competed
for CPU. Treat these as a first baseline, not a benchmark.

| Measure | Result |
| --- | --- |
| Binary size | 2.2 MB (2,251,872 bytes), stripped, links only libc |
| Memory, idle | 4.4 MB resident (0.4 MB private) |
| Memory, peak under load | 24 MB (64 connections) |
| Memory with 100,000 objects | 29 MB peak while writing; index file 16 MB |
| Start-up | 31 ms after a clean stop; 0.4 to 2.9 s after a crash with 100,000 objects (orphan scan) |
| GET 4 KB, 64 connections | 23,400 requests/s, p99 5.6 ms, about 110 µs of server CPU per request |
| HEAD, 64 connections | 38,000 requests/s, p99 3.6 ms |
| GET 10 MB, 8 connections | 4.0 GiB/s |
| PUT 4 KB, 16 connections | 2,600 requests/s, p99 14 ms |
| PUT 4 KB, 1 connection | 690 requests/s, median 1.3 ms |
| PUT 10 MB, 4 connections | 650 MB/s |
| List 997 common prefixes from 100,000 keys | 10 ms |
| `rebuild-index`, 100,000 objects | 6 s, 31 MB peak |

Every PUT syncs its file, its folder and the index to disk, so small-write speed depends mostly on the disk.

## Testing

```sh
cargo test                                   # unit tests, AWS SigV4 examples, randomized no-panic tests

# Integration tests against a running node (they expect tests/node.toml):
cp tests/node.toml /tmp/node.toml && chmod 600 /tmp/node.toml
./target/release/fillstore serve --config /tmp/node.toml &
python3 tests/s3_compat.py http://127.0.0.1:9100      # needs boto3 and awscrt
node tests/js_compat.mjs http://127.0.0.1:9100        # needs @aws-sdk/client-s3, @aws-sdk/s3-request-presigner, aws4fetch
tests/recovery.sh target/release/fillstore python3    # kill -9 mid-upload, orphans, lost index
```

What the integration tests cover: the AWS CLI, boto3, the AWS SDK for JavaScript v3 and aws4fetch;
every checksum algorithm; signed and unsigned chunked uploads with trailers; presigned URLs, including
expired and tampered ones; access control; tampered signatures, bodies and checksums (nothing is stored);
odd keys; ranges and conditional requests; pagination; DeleteObjects limits and XML entity attacks;
full-node refusal and space reuse; 64 parallel uploads; racing writers on one key (readers always see a
whole object); `kill -9` during an upload; and rebuilding a lost index.

## Status

Built so far (step 1 of the design):

- [x] Storage node: S3 API above, SigV4, checksums, capacity limit with 507 when full
- [x] Crash safety: synced writes, orphan cleanup, `rebuild-index`
- [x] Tests with AWS CLI, boto3, AWS SDK for JavaScript v3 and aws4fetch
- [x] First measurements of size, memory, CPU and throughput

Next:

- [ ] Gateway: one endpoint in front of the nodes that fills them in order (step 2)
- [ ] Multipart upload. The AWS CLI and SDK upload helpers switch to multipart above 8 MB by default, so
      large uploads from those tools fail with 501 until this lands. Single PUTs, which TareAI uses, work.
- [ ] TLS (step 4)
- [ ] Batch index commits from concurrent uploads, to raise small-write throughput
- [ ] Longer soak tests, fuzzing with cargo-fuzz, a dependency audit, and tests on real disks
- [ ] Release binaries and packaging

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your option.
