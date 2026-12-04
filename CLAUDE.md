# glpi-agent-rs: rulebook

- Answer the maintainer in French; code, comments, docs, commits in English.
- **Security invariant: zero arbitrary remote execution.** Server commands are a closed,
  typed, read-only set (`inventory_now`, `telemetry_snapshot`, `drift_check`,
  `service_check` on the admin's allowlist). Never add a command that spawns a process
  or takes a path/command string from the server. A change here needs a test showing the
  new probe cannot be abused.
- Never log the agent token (`Secret` type redacts it). TLS by default; plain `http`/`ws`
  only for loopback.
- Pinned dependency versions at least two weeks old; CI actions pinned to a commit.
- Never push to `master` once the project has users: branch, pull request, CI green.
- A bug fix comes with a test that fails without it.
- Verify by running: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  `cargo test`. Report actual output.
- Never write system configuration; ship examples in `deploy/examples/`.
- Never without the maintainer: tags/releases, secrets, repository settings, force pushes.
