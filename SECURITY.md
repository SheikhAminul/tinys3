# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue. Use GitHub's private reporting:
the repository's **Security** tab, then **Report a vulnerability**. Include the version or commit, your
configuration with secrets removed, and the steps or request that show the problem.

You should get a first answer within 7 days. Fixes for confirmed problems are released as soon as they are
ready, with a note in `CHANGELOG.md` and credit to the reporter unless you'd rather not be named.

## Supported versions

fillstore is before 1.0. Only the latest release gets security fixes.

## Scope

In scope: anything that lets a request read, write, delete or list data it isn't allowed to; signature or
checksum checks that can be bypassed; crashes, hangs or unbounded memory or disk use caused by requests;
data loss or corruption; TLS problems; and secrets appearing in logs.

Out of scope: attacks that need the config file or the server's account, and the gateway limits listed in
the README under "Known limits of the gateway".

## How fillstore is hardened

See the Security section of the README: SigV4 only, no `unsafe` code, strict input limits, randomized tests
of every parser, `cargo audit` in development, and TLS 1.2 and 1.3 through rustls.
