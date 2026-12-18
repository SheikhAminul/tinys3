# Contributing to fillstore

Bug reports, fixes and S3 compatibility reports are welcome. For security problems, follow
[SECURITY.md](SECURITY.md) instead of opening an issue.

## Before you start

fillstore stays small on purpose. Its priorities, in order, are security, speed, low CPU and memory use,
and a small binary. Features that need a big dependency, background jobs or extra state usually won't fit;
open an issue to talk it over before writing a large change. The README lists what is left out on purpose.

## Building and testing

[AGENTS.md](AGENTS.md) has the full list of commands, the code layout and the rules the code keeps (write
order, no `unsafe`, nothing visible before it's verified). In short:

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cargo build --release
```

Then run the integration suites in `tests/` that touch your change. Pull requests run all of them in CI.

## Pull requests

- One change per pull request, with tests.
- Explain why in the description and the commit message.
- Add a line to `CHANGELOG.md` under "Unreleased" for anything users would notice.
- If you change performance, include before and after numbers and how you measured them.

By contributing you agree that your work is dual-licensed under MIT and Apache-2.0, like the rest of the
project.
