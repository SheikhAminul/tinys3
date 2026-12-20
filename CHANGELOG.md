# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-20

### Changed

- README: installation from crates.io with `cargo install tinys3 --locked`, a step-by-step quick start,
  and setup as a systemd service, with HTTPS and in a container.
- crates.io page links to the README for documentation.

## [0.1.0] - 2026-12-20

First release.

### Added

- Storage node with an S3-compatible API: PutObject, GetObject, HeadObject, DeleteObject, DeleteObjects,
  ListObjectsV2, ListObjects, ListBuckets, HeadBucket, GetBucketLocation, ranges and conditional requests.
- AWS Signature V4 in headers, presigned URLs and `aws-chunked` uploads with chunk signatures and trailing
  checksums; CRC32, CRC32C, CRC64NVME, SHA-1 and SHA-256 checksums.
- Multipart uploads with COMPOSITE and FULL_OBJECT checksums and expiry of abandoned uploads.
- Per-node capacity with 507 InsufficientStorage when full, and a disk free-space floor.
- Crash safety: synced writes, orphan cleanup after an unclean stop, and `rebuild-index`.
- Group commit: concurrent writes share one index commit.
- TLS 1.2 and 1.3 with rustls, certificate reload on SIGHUP, and an optional `post-quantum` build feature.
- Gateway that serves several nodes from one endpoint and fills them in order, over HTTP or HTTPS.
- Randomized tests, crash tests, soak tests, and integration suites for the AWS CLI, boto3, the AWS SDK for
  JavaScript v3 and aws4fetch.

### Fixed during hardening

- Concurrent uploads could overrun a node's capacity.
- Listing unfinished uploads for one key could skip uploads across pages.
- XML text limits now count CDATA and entities.
- Line ends after an `aws-chunked` body are bounded.
- The gateway times out a node that doesn't answer after a streamed upload.
- A delete through the gateway could leave an old copy on a node that was down; deletes now wait until every
  node answers.

[Unreleased]: https://github.com/SheikhAminul/tinys3/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/SheikhAminul/tinys3/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/SheikhAminul/tinys3/commits/v0.1.0
