# Handoff: Rust standards pass

## Goal

Apply the user's Rust standards to the whole fork, not only to new lines (user instruction, 2026-12-14). The standards are rust-practices.md (doc-version 6), formal-verification.md, clippy.toml and anti-ai-slop.md. They live in `.local/rust-standards/` in the user's checkout, which git excludes, so they are not in this repository. Existing code is brought up in small `refactor(<crate>): ...` commits, one crate and one rule each.

The pass only changes structure. Behaviour bugs it finds are written down in [BUGS.md](BUGS.md), not fixed; each needs a decision and its own `fix:` commit with docs/, CHANGELOG.md and a test.

## State on develop-3.x

| Step | Units | Commits | develop-3.x after |
| --- | --- | --- | --- |
| Pilot: ferron-fmt, ferron-tls-local, ferron-http-fcgi | 3 crates | 22 | 6b7dec9e |
| Batch 1: small crates, entrypoint, config-ferronconf, http-ratelimit, http-abuseban, http-replace, http-response, tls-http | 14 | 167 | 5afd63ba |
| Batch 2: ferron-core, tls-acme, observability-prometheus, observability-otlp, http-fproxy, http-fauth, admin-api, ocsp-stapler, observability-statsd, http-static (part 1) | 14 | 140 | 09052aec (then this handoff commit) |

Checks run on each pushed tree: `cargo fmt --check`, clippy (default, `--all-features`, and the `x86_64-pc-windows-gnu` target), `cargo test --workspace`, `cargo doc` with `-D warnings`, `cargo shear`, fuzz clippy, the doctest crate, `rumdl`, `npx aislop scan`, and the e2e suite.

- Workspace tests after batch 2: 1541 passed, 0 failed.
- e2e after batch 2: 314 passed, plus the 2 known failures listed below.

## e2e baseline

314 passed, 2 known failures. The failures also happen on the tree before the pass started:

- `test_fcgiwrap_cgi_hello_world` (e2e/tests/fcgi.rs:193)
- `test_config_reload` (e2e/tests/reload.rs:123)

Docker Hub rate-limits anonymous pulls (HTTP 429). In the cloud container, `/etc/docker/daemon.json` sets `{"registry-mirrors": ["https://mirror.gcr.io"]}`; without it about 30 e2e tests fail on image pulls. Treat 429 failures as infrastructure and rerun those test files.

## Remaining units (32)

Unit boundaries keep each unit under about 4,000 lines. The full list with file paths is in [units.json](units.json) (indices 21 to 52). The file lists were made before batch 1. Refresh them before a run, because the pass has added files (for example `modules/config-ferronconf/src/error.rs`), and a unit must list every file of its crate part.

| Index | Unit | Index | Unit |
| --- | --- | --- | --- |
| 21 | http-static part 2 | 37 | http-proxy part 3 |
| 22-25 | http-cache (4 parts) | 38 | http-proxy part 4 |
| 26 | http-basicauth | 39 | http-proxy part 5 |
| 27-31 | http-server (5 parts) | 40 | observability |
| 32-33 | http-compression (2 parts) | 41 | ferron-http |
| 34 | http-canary | 42 | ferron-tls |
| 35 | http-proxy part 1 | 43 | compression-dictionary |
| 36 | http-proxy part 2 | 44 | kdl2ferron |
| | | 45 | precompress |
| | | 46-52 | e2e test crate (7 parts) |

Suggested batches: 21-34 (14 units), 35-45 (11 units), 46-52 (7 units). Each batch of 14 took about 2 to 3 hours of agent time and 4 to 7 million subagent tokens, plus 1 to 2 hours for reviewer fixes, checks and e2e.

## How a batch runs

[standards-wf.js](standards-wf.js) is the workflow script (Claude Code Workflow tool). Its constants at the top point at paths in the cloud container: the worktree `/home/user/ferron-strict` on branch `standards`, the standard at `/home/user/ferron/.local/rust-standards/rust-practices.md`, a commit helper `cm.sh` and a message directory in the session scratchpad. Adjust them for a new session. Pass `{"units": [...]}` with entries from units.json.

Per unit, the script runs three agents:

1. **Find** (read-only): reads the standard and the unit's files and reports findings. Each finding is `mechanical`, `redesign` or `behaviour`.
2. **Fix** (serialized across units, one worktree): applies confirmed non-behaviour findings, one commit per crate and standard section. It runs clippy and tests for the crate before each commit and ends with a clean tree.
3. **Verify** (fresh agent, high effort, read-only): reviews each commit for behaviour changes, misapplied rules, new violations, lost contracts, weakened tests and inaccurate messages.

After the workflow:

1. Collect the verifier problems and hand them to one fixer agent. It writes `git commit --fixup=<sha>` commits, writes corrected messages for inaccurate ones, and does a trial autosquash in a throwaway worktree to confirm it applies cleanly with an unchanged tree.
2. Autosquash on `standards`. Reword with an `exec git commit --amend -F <file>` after each target. Every reworded message must keep the `Assisted-by: Claude:Opus-5.5` footer.
3. Check that the tree is identical to the pre-squash tree, that every commit has the footer, and that no commit has a `Co-Authored-By` or `Claude-Session` trailer.
4. Build `ferron`, run every check above on that exact tree, then run e2e.
5. Fast-forward develop-3.x: `git push origin standards:develop-3.x` after confirming `origin/develop-3.x` is an ancestor. Never force-push it.
6. Add the batch's behaviour findings to BUGS.md.

## Lessons from the reviewers

The fixer prompt in standards-wf.js already carries these. They are the mistakes verifiers caught in earlier batches:

- Do not move a value out of an owning guard or pool item across an `.await`; it changes what a cancelled request does.
- Match workspace enums exhaustively. `matches!(self, ...)` and `_` arms hide a wildcard.
- When deleting a doc comment that states a unit, an order or a meaning, put that fact into a name or a type.
- Keep doc comments attached to their item when inserting new items.
- A known open problem gets a `// FIXME:` at the code, not only a line in the commit message.
- Never delete a test without a replacement; never pin wrong behaviour in a test.
- An error type whose `Display` prints the wrapped error returns that error's own `source()`, so chains print each message once. Check the wrapped type: `redis::RedisError` prints its own source.
- Commit messages must be accurate, including claims about dependencies. Check the dependency's source before asserting how it behaves.
- A partial fix must not leave a hand-kept duplicate (for example a validator list next to a shared table).

## Practical notes

- The cloud container's disk allowance is small. Clean up after each run: `find target/debug/build -mindepth 2 -maxdepth 2 -type d -mmin +300 -exec rm -rf {} +`, remove `target/debug/incremental`, and run `docker builder prune -af`. Build with `CARGO_INCREMENTAL=0`.
- A container restart stops a running workflow. Resume it with the run id; finished agents are served from cache. A fixer that was cut off leaves partial commits and edits: reset the branch to the last finished fixer's final commit before resuming.
- The e2e image build in the cloud container needs the proxy CA inside the image. That CA must never be committed (`e2e/images/*/ccr-ca.crt`); revert it after every run.

## Open decisions for the user

1. Which behaviour bugs in BUGS.md to fix, and in what order. Candidates with security or data impact: tls-local CA overwrite and key-file mode, `ferron-passwd --stdin` hashing an empty password on a read error, `ferron-serve` config interpolation of `{{...}}` in paths, and the http-map and http-jsonerror layer-precedence reversals.
2. The `redesign` findings that the fixers skipped (per-configuration caches that the Stage API cannot hold, global statics with no owner, typed error classes across crates). They are listed in the workflow results, not in BUGS.md; most need a change to the Stage or loader API first.
