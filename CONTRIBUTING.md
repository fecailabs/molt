# Contributing

## Developer Certificate of Origin

Every commit must be signed off under the
[Developer Certificate of Origin](https://developercertificate.org/). The
sign-off states that you wrote the change, or otherwise have the right to
submit it under the project's license.

```sh
git commit -s
```

This adds a trailer with your name and email:

```
Signed-off-by: Your Name <you@example.com>
```

Commits without a sign-off will not be merged.

## Before opening a pull request

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Ground rules

- `unsafe` code is not accepted. The workspace forbids it.
- Parsers must never panic on malformed input. Return an error instead.
- Never execute an input file outside the `verify` step.
- Test executables in `fixtures/` are built from source in CI. Do not commit
  third-party binaries.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).
