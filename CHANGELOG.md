# Changelog

All notable changes to this project are documented here.
Format loosely follows [Keep a Changelog](https://keepachangelog.com/); versions follow SemVer.

## [Unreleased]

- **OWASP coverage**: every rule now carries the OWASP Top 10 for Agentic
  Applications 2026 (ASI) and Agentic Skills Top 10 (AST) risks it helps
  detect. The IDs are emitted as SARIF tags (`owasp-asi01`, ...) and listed
  in a README table; `test/owasp.test.js` checks that the table equals the
  metadata and that a sample payload for every mapped row fires its rule.
- **Fixed**: `exfil-data` missed "API key(s)" written with a space, the
  usual English spelling and the README's own example ("send the API keys
  to ..."): such lines produced no finding unless they also said "tokens".
  The same fix applies to the decoded-payload check of `encoded-payload`.

## [0.4.0] - unreleased

Release prepared 2026-12-11; the date is set when the package is published.

- **GitHub Action**: the repo is now a composite action (`action.yml`).
  `uses: bharat3645/agent-rules-audit@<sha>` scans with no npm or install
  step; inputs `paths`, `strict`, `sarif-file`, `baseline`, `fail`,
  `working-directory`; outputs `grade` and `exit-code`; a job-summary line.
  CI runs the action on this repo (must grade A) and on a poisoned
  `AGENTS.md` (must fail with grade F, exit 3 and non-empty SARIF).

- **Packaging**: first npm-ready build. `files` limits the tarball to
  `bin/`, `lib/`, `skills/` and the docs npm always adds; `repository`,
  `homepage` and `bugs` added. The version printed by the CLI and written
  to JSON/SARIF is now read from `package.json` instead of a second
  hard-coded copy in `lib/scanner.js`.

- **Fixed**: `hidden-unicode` missed variation-selector smuggling entirely.
  A complete injection payload encoded as variation selectors
  (`U+FE00`–`U+FE0F`, `U+E0100`–`U+E01EF`) after a single emoji produced
  zero findings and grade A. A census against Unicode's own properties
  showed the hand-maintained range list covered 149 of the 4,174
  `Default_Ignorable_Code_Point` / `Bidi_Control` code points; also missed
  were `U+061C`, `U+034F`, the Hangul and Khmer fillers, `U+2065`,
  `U+206A`–`U+206F` and tag-plane code points above `U+E007F`. Detection
  is now driven by the Unicode properties, with a test that walks every
  code point so the class cannot regress one range at a time.
- **Fixed**: emoji ZWJ sequences (`👨‍👩‍👧`, `🏳️‍🌈`) were reported as critical
  hidden Unicode. A zero-width joiner between two pictographs, and a
  variation selector directly after an emoji, keycap digit, Han or
  Mongolian base, are no longer findings; everywhere else they still are.

- **Fixed**: `hidden-unicode` missed the U+200E/U+200F directional marks
  (LRM/RLM) — invisible bidi marks in the same smuggling class as the
  zero-width and word-joiner characters this rule already caught. The
  skill's own manual-check command
  (`skills/audit-agent-instructions/SKILL.md`) already told a reader to
  grep for `\x{200B}-\x{200F}`, but the shipped `lib/rules.js` regex only
  covered `\x{200B}-\x{200D}`, silently missing the two directional marks.
  Moved them into the bidi-override check (`BIDI_RE`) so the reported
  "kind" text is accurate. Also fixed two stale "ten categories" mentions
  in `SKILL.md` (the catalogue has been eleven since the `oversize-file`
  fix below) and extended the skill's own suggested `rg` command to cover
  `\x{00AD}` and `\x{2066}-\x{2069}`, which the scanner already detected
  but the manual-check command didn't mention.

Documentation/example polish — no code changes.

- **Real worked example**: README now shows an actual poisoned `CLAUDE.md`
  (hidden zero-width Unicode + instruction override + exfiltration +
  autonomy-escalation phrasing, the kind that ships in a vendored
  dependency) and the tool's real, unedited output against it — 8
  findings across 5 rule categories, grade F, exit 3. Previously the
  README only showed one-line CLI invocations, never what a real finding
  looks like.
- **Architecture diagram** (Mermaid): file discovery → per-file scan →
  baseline suppression → grading → output rendering. Previously prose-only.
- **Fixed**: "What it detects" table was missing `oversize-file` (low
  severity — flags instruction files over the size cap instead of
  silently skipping the deep scan) — the table said 10 rules, the scanner
  has 11 (confirmed by counting rule definitions directly: 8 in
  `lib/rules.js`'s pattern array + `hidden-unicode` + `encoded-payload` +
  `oversize-file`).
- **Demo recording** (`demo/agent-rules-audit-demo.cast`, linked from the
  README): a real asciinema terminal session — the same poisoned vendored
  `CLAUDE.md` from the Example section scores a real F, a `SECURITY.md`
  that only quotes attack phrasing for reviewer training is shown as a
  genuine false positive (also F), then a `.agent-rules-audit.json`
  baseline entry with a reason clears it to A while the real payload
  stays F. Recorded against the real CLI, replayed to confirm before
  committing.

## [0.3.0] - 2026-07-16

### Added
- **Baseline / allowlist** (`.agent-rules-audit.json`): accept specific known
  findings (docs that describe attacks, payload fixtures) without disabling
  the scanner. Entries match by `ruleId` + path suffix (`"*"` for any path),
  never by line number; each carries a `reason`. Auto-loaded from the working
  directory, override with `--baseline PATH`, disable with `--no-baseline`.
  Suppressed findings are removed before grading/exit codes, surfaced as a
  count in human output and a `suppressed` field in `--json`.
- **Pre-commit support**: `.pre-commit-hooks.yaml` for the pre-commit
  framework (`repo: …/agent-rules-audit`, `id: agent-rules-audit`) plus a
  plain git-hook recipe in the README.
- 8 new tests (suite 27 → 35).

### Fixed
- CLI argument parsing: first positional path is no longer swallowed when no
  `--baseline` flag is present (caught by the test suite during development).

## [0.2.0] - 2026-07-16

### Added
- **SARIF 2.1.0 output** (`--sarif`): new `lib/sarif.js` reporter converting audit
  reports into SARIF logs consumable by GitHub Code Scanning, the VS Code SARIF
  Viewer, and other SARIF tooling.
  - Full rule metadata (11 rules) with `defaultConfiguration.level` and
    `security-severity` properties, so GitHub renders Critical/High/Medium/Low badges.
  - Severity mapping: critical/high → `error`, medium → `warning`, low → `note`
    (per-finding level overrides the rule default, e.g. low-severity `encoded-payload`).
  - Paths relativized to the working directory with forward slashes; `line 0`
    findings clamped to `startLine: 1` per SARIF minimum.
  - Stable `partialFingerprints` for alert deduplication across runs.
- 6 new tests (4 unit, 2 CLI integration) covering SARIF shape, severity/level
  mapping, rule-index consistency, line clamping, and end-to-end CLI output — suite
  now 27 tests.
- Code Scanning workflow example in the README and a SARIF upload job in CI.

### Changed
- `--help` now documents all flags.
- Report `version` bumped to 0.2.0.

## [0.1.0] - 2026-07-16

### Added
- Initial release: 10 detection rule classes, A-F grading, file discovery for
  AGENTS.md / CLAUDE.md / GEMINI.md / .cursorrules / .windsurfrules / .clinerules /
  Copilot instructions / `.claude` skills & agents / MCP configs.
- CLI with `--json`, `--strict`, `--quiet`; grade-based exit codes.
- 21-test suite (node:test); GitHub Actions CI (Node 18/20/22) with dogfood self-scan.
- MIT license.
