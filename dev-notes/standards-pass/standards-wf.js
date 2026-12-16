export const meta = {
  name: 'rust-standards-batch',
  description: 'Apply rust-practices v6 review rules to a batch of Ferron code units: find, fix (serialized, one commit per crate and rule), adversarially verify',
  phases: [
    { title: 'Find', detail: 'read-only finder per unit' },
    { title: 'Fix', detail: 'one fixer at a time in /home/user/ferron-strict' },
    { title: 'Verify', detail: 'fresh read-only reviewer per unit at high effort' },
  ],
}

const REPO = '/home/user/ferron-strict'
const STD = '/home/user/ferron/.local/rust-standards/rust-practices.md'
const CM = '/tmp/claude-0/s/072262639398/scratchpad/cm.sh'
const MSGDIR = '/tmp/claude-0/s/072262639398/scratchpad/msgs'
const REG = '/root/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f'

const FINDINGS = {
  type: 'object',
  properties: {
    doc_version: { type: 'string' },
    findings: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          crate: { type: 'string' },
          section: { type: 'string' },
          file: { type: 'string' },
          line: { type: 'integer' },
          code: { type: 'string' },
          problem: { type: 'string' },
          fix: { type: 'string' },
          kind: { type: 'string', enum: ['mechanical', 'redesign', 'behaviour'] },
          confidence: { type: 'string', enum: ['high', 'medium', 'low'] },
        },
        required: ['crate', 'section', 'file', 'line', 'code', 'problem', 'fix', 'kind', 'confidence'],
      },
    },
  },
  required: ['doc_version', 'findings'],
}

const FIXED = {
  type: 'object',
  properties: {
    commits: { type: 'array', items: { type: 'object', properties: { sha: { type: 'string' }, crate: { type: 'string' }, section: { type: 'string' }, summary: { type: 'string' } }, required: ['sha', 'crate', 'section', 'summary'] } },
    skipped: { type: 'array', items: { type: 'object', properties: { file: { type: 'string' }, line: { type: 'integer' }, section: { type: 'string' }, reason: { type: 'string' } }, required: ['file', 'section', 'reason'] } },
    tree_clean: { type: 'boolean' },
  },
  required: ['commits', 'skipped', 'tree_clean'],
}

const VERDICTS = {
  type: 'object',
  properties: {
    verdicts: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          sha: { type: 'string' },
          ok: { type: 'boolean' },
          problems: { type: 'array', items: { type: 'object', properties: { file: { type: 'string' }, line: { type: 'integer' }, kind: { type: 'string', enum: ['behaviour-change', 'misapplied-rule', 'new-violation', 'lost-contract', 'weakened-test', 'bad-message', 'other'] }, detail: { type: 'string' } }, required: ['kind', 'detail'] } },
        },
        required: ['sha', 'ok', 'problems'],
      },
    },
  },
  required: ['verdicts'],
}

const T = 'CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=/home/user/ferron/target'
const checksFor = c => {
  if (c.dir === 'e2e') return [`cd ${REPO}/e2e && ${T} cargo clippy --all-targets -- -D warnings`, `cd ${REPO}/e2e && ${T} cargo test --no-run`]
  if (c.dir === 'fuzz') return [`cd ${REPO}/fuzz && ${T} cargo clippy --all-targets -- -D warnings; git checkout -q Cargo.lock`]
  if (c.dir === 'doctest') return [`cd ${REPO}/doctest && ${T} cargo clippy --all-targets -- -D warnings`]
  return [`cd ${REPO} && ${T} cargo clippy -p ${c.name} --all-targets --all-features -- -D warnings`, `cd ${REPO} && ${T} cargo test -p ${c.name}`]
}
const crateList = u => u.crates.map(c => `${c.name} (${REPO}/${c.dir})`).join(', ')

const findPrompt = u => `You are auditing part of the Ferron Rust web server against the user's Rust standard. Read-only: do not edit files, do not run cargo, do not run git commands that change state.

1. Read ${STD} in full and report its doc-version line.
2. Read every one of these files (crates: ${crateList(u)}):
${u.files.map(f => `   ${REPO}/${f}`).join('\n')}
   Read other files of the same crates only as needed to understand these.
3. Report every place these files break a rule of the standard that clippy does NOT already enforce. The workspace passes cargo clippy -D warnings with pedantic, nursery and the section 8 restriction lints, so skip what those lints catch. Focus on the review-only rules, for example:
   - 7.1 comments: shadow doc comments that restate the name or signature, edit narration, comments that carry a rule that belongs in a type or test. Keep # Errors / # Panics / # Safety, external quirks, RFC or protocol constraints, test requirement comments.
   - 2.3 catch-all _ arms, let-else and if-let over enums this workspace owns, where a new variant should force a decision.
   - 2.1/2.5 bool or Option fields that encode a state or mode; implicit state machines.
   - 5.1 untyped errors on expected failures where callers need to tell failures apart; panic paths on input-derived values.
   - 5.2 mut flag or Option set before break and read after a loop; index loops that only walk input; unwrap_or_default or .ok() that hides a wrong value; malformed input decoded as Default.
   - 3.2 convenience clones; 3.5 resources not owned by a value; 4.x locks held across waits, drop-to-detach JoinHandles, values taken out of a slot across an await; 4.4 #[async_trait] where no dyn is needed.
   - 6/6a parsers that do not cover the grammar they claim; unflushed BufWriter; child processes not killed and waited; absolute path joins.
   - 7 names; 8 replaced stable features (assert!(matches!(..)) -> std::assert_matches!, lazy_static/once_cell, itoa, cfg-if).
   - every #[expect(...)]: is the reason real, and is a real fix now possible?
   - 10 tests that assert tautologies, use is_err() where the error class matters, or pin wrong behaviour.
Rules for findings:
- Quote the code exactly. Do not invent findings to fill the list; an empty list is a valid answer.
- When a finding depends on how an external crate behaves, read that crate's source under ${REG} and cite file:line. Do not guess.
- kind=behaviour for anything whose fix changes observable behaviour (output, log or error text, accepted config, timing, on-disk names, cancellation or drop behaviour), so a human decides. Real bugs you find go here too, with a clear failure scenario.
- Set crate to the package name the file belongs to.`

const fixPrompt = (u, f) => `You are bringing part of the Ferron Rust web server up to the user's Rust standard ${STD}. Read that standard first. Work only in ${REPO}, on its current branch \`standards\`. Never push, never switch branches, never rewrite or amend existing commits.

Crates in this unit: ${crateList(u)}.

Findings from a read-only audit. Verify each against the code before acting; some are wrong:
${JSON.stringify(f.findings.filter(x => x.kind !== 'behaviour'), null, 1)}

Rules:
- Apply the findings you confirm. Skip any you judge wrong, with the reason. Skip anything whose fix would change observable behaviour: outputs, log, error or message text, accepted or rejected config, ordering, timing, on-disk names, or what happens when a future is cancelled or a value is dropped. In particular, do not move a value out of an owning guard or pool item across an .await: if it was owned across the await before, it stays owned.
- Internal APIs may change (no API freeze); update every call site in the same commit, even in other crates.
- Over enums this workspace owns, write an exhaustive match with one arm per variant; never let-else, if-let or _ that would silently absorb a new variant.
- Do not write doc comments that restate a name or signature. Do not put edit history in names, comments or test names ("as before", "today", "now", "previously", "new", "old"). Do not link from public docs to private items.
- An error type whose Display already prints a wrapped error returns that error's own source() from source(), not the wrapped error, so chains print each message once.
- Never write a test that asserts behaviour you believe is wrong. Leave that case out, add a short "// FIXME: <what is wrong>" at the code, and report it in skipped with section "bug".
- matches!(self, ...) over a workspace enum hides a wildcard; match on the enum exhaustively instead.
- When you delete a doc comment that states a unit, an order or a meaning not visible in the signature (seconds, which bool is which), move that fact into a name or a type in the same commit.
- When you insert an item, keep each existing doc comment attached to the item it documents.
- A known open problem you leave in place gets a "// FIXME: ..." at the code, not only a note in the commit message.
- Never delete an existing test without a replacement that checks the same requirement. Use std::assert_matches! or assert_eq! where the type has Debug.
- Commit messages must be accurate: every claim about the old code, the new code or an external crate must hold; check crate source under the registry before asserting how it behaves.
- A partial fix to a rule must not leave the old hand-kept copy behind (for example a validator list duplicating a shared table).
- Do not use #[allow]. A suppression is only a single-item #[expect(lint, reason = "...")] when a real fix is worse.
- Commits: one commit per crate and standard section (e.g. 7.1 comments for one crate). Message: first line \`refactor(<crate package name>): <what changed>\` (lowercase, no period, at most 72 chars), blank line, then a short accurate body: what was wrong, the general fix, and whether it is the correct way or a workaround. No em dashes. The body must describe the final diff exactly; do not claim anything the diff does not do. Write the message to a new file under ${MSGDIR}/ (mkdir -p it) and commit with: bash ${CM} <absolute path to msgfile>. It stages all changes and adds the only allowed footer; never add Co-Authored-By or Claude-Session lines.
- Before each commit run cargo fmt --all in ${REPO} (and in e2e/ or fuzz/ when you touched them), then these checks for every crate you touched, and fix any failure or revert that change with git checkout:
${u.crates.map(c => checksFor(c).map(x => `    ${x}`).join('\n')).join('\n')}
  If you touched another crate, run clippy -p and test -p for it too. Do not run e2e tests or workspace-wide gates. Do not delete or rename tests except to remove edit history from a name; you may add tests.
- End with a clean tree (git status --porcelain empty). Report each commit's sha, crate, section and summary, and every skipped finding.`

const verifyPrompt = (u, fixed) => `You are a fresh, skeptical reviewer. Read-only: do not edit files and do not run cargo. In ${REPO}, review these commits, made to bring crates ${crateList(u)} up to the Rust standard ${STD}. Read the standard first.
${fixed.commits.map(x => `${x.sha} (${x.crate}, section ${x.section}): ${x.summary}`).join('\n')}

Use git show <sha> on each. For each commit, look for:
- behaviour-change: anything observable that changed: outputs, log, error or message text, accepted or rejected config, ordering, timing, panics, on-disk names, or what happens when a future is cancelled mid-await or a value is dropped (for example a value moved out of a guard or pool item across an .await). These commits had to preserve behaviour.
- misapplied-rule: a change the standard does not ask for, or applies wrongly.
- new-violation: new code that itself breaks the standard: shadow doc comments, edit history in names or comments, let-else/if-let/_ over a workspace enum, clones, unwraps, untyped errors, rustdoc links from public docs to private items, error types that return a wrapped error from source() while also printing it in Display.
- lost-contract: removed # Errors/# Panics/# Safety text, RFC or protocol notes, or comments that stated a true external constraint. When the commit states something about an external crate, check it in ${REG}.
- weakened-test: a test that asserts less than before, or a new test that pins behaviour that is wrong.
- bad-message: a commit message that is not \`refactor(<crate>): ...\` or whose body claims something the diff does not do.
Be concrete with file and line. If a commit is fine, return ok=true with no problems. Do not invent problems.`

let fixChain = Promise.resolve()
const serialFix = (u, f) => {
  const run = fixChain.then(() => agent(fixPrompt(u, f), { label: `fix:${u.label}`, phase: 'Fix', schema: FIXED }))
  fixChain = run.catch(() => null)
  return run
}

const results = await pipeline(
  args.units,
  u => agent(findPrompt(u), { label: `find:${u.label}`, phase: 'Find', schema: FINDINGS }),
  (f, u) => {
    const actionable = f.findings.filter(x => x.kind !== 'behaviour')
    log(`${u.label}: ${f.findings.length} findings (${actionable.length} actionable)`)
    if (!actionable.length) return { u, f, fixed: { commits: [], skipped: [], tree_clean: true } }
    return serialFix(u, f).then(fixed => ({ u, f, fixed }))
  },
  r => {
    if (!r || !r.fixed || !r.fixed.commits.length) return { ...r, verdicts: { verdicts: [] } }
    return agent(verifyPrompt(r.u, r.fixed), { label: `verify:${r.u.label}`, phase: 'Verify', schema: VERDICTS, effort: 'high' })
      .then(v => ({ ...r, verdicts: v }))
  },
)
const out = results.filter(Boolean).map(r => ({
  unit: r.u.label,
  findings: r.f.findings,
  commits: r.fixed.commits,
  skipped: r.fixed.skipped,
  tree_clean: r.fixed.tree_clean,
  verdicts: r.verdicts ? r.verdicts.verdicts : null,
}))
const dropped = args.units.length - out.length
if (dropped) log(`${dropped} unit(s) returned no result`)
return out
