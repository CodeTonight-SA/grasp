# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **`tools/grasp-tmif-evaluate` 0.4.1 names every node in a signed result.** A
  component whose identifier was not text vanished from
  `unattested_or_opaque_components`, and a missing or an empty one was listed
  without a usable name. Each is now listed by its place in the endorsement's
  JSON, such as `#/components/2` (§5.1 item 3).
- **The check in `docs/tmif.md` now tests both signatures.** A reader verifies
  the claims with the Claimant's key and the result with the Verifier's key, and
  compares the two keys. Before, a result about a document that nobody had signed
  passed the check. The page also says what the check cannot show: whose keys
  they are, and whether the Verifier's work is right.

- **`docs/tmif.md` says where the replayed chain file is now.** The
  decision-chain repository's git history was restarted on 17 December 2026, so
  GitHub no longer serves the commit that the replay table names. The file is
  unchanged, and the page now names the commit that holds the same bytes. It
  also says that the signed Claimant's `component_version` text names the old
  commit, and that no check depends on that text.

- **A missing crypto backend now refuses to sign instead of falling back to the
  shared-key HMAC-SHA256 scheme in silence** (GRASP#20). `signing_scheme()` raises
  `SigningBackendUnavailable`, naming the remedy (`pip install 'cryptography>=48'`)
  and the opt-in; the `grasp` command turns it into one stderr line and exit code 2.
  `GRASP_ALLOW_HMAC_FALLBACK=1` restores the fallback and announces once on stderr
  that the records are not stranger-verifiable. An explicit `GRASP_SIGNING_SCHEME`
  or `GRASP_SIGNING_KEY` is unchanged: asking for the symmetric scheme is not a
  fallback. The default was chosen by the operator on 2026-10-18.

- **`tools/grasp-tmif-evaluate` 0.3.0 follows revision 01 of the RATS draft**
  (`draft-laurie-rats-tmif-01`). Table 1 has no record route, and a new
  `record_replay_tier` follows Table 2 (§3.2), so the public decision chain
  now reads L2 and record-replay tier 2 where it read L4 ([the
  derivation](docs/tmif.md#how-the-decision-chain-reads-under-revision-01)).
  By default it fails revision 00 forms: a text `alg` with a hex `val` (§4.3,
  §4.3.1) and a role in another spelling such as `application-logic` (§5.2).
  The sequence-4 Claimant uses both, so it passes only with the new switch
  `--accept-revision-00-forms`, which says so in the output. `dimension_basis`
  is renamed `verification_basis_by_dimension` (§4.4), and
  `verification_basis` now covers the dimensions of both tiers (§3.3). Nested
  submodules are appraised like components and reported under `submodules`
  (§4.3, §5.1 item 3), and every appraisal lists its two `readings`. A role
  must be a string (§4.2.2) and either a defined role or a URI or URN (§5.2),
  and no badly shaped field crashes the tool. `tmif_version` must be "0.3.0",
  and the plain fields the tool reads must have the types Figure 3 gives them
  (§4.3).

- **`docs/tmif.md` says that a tier is per component.** The decision chain
  derives L2 and record-replay tier 2, the engine and the verifier derive L0,
  and no node is attested. The page names the open question of §5.1 item 3: a
  full Verifier may have to treat data paths through all three components as L0.

- **Sequence 5 of the TMIF Claimant is signed and replaces sequence 4.** It is
  written for revision 01 (issued 2026-12-17, valid until 2027-03-17) and
  passes the Evaluator with no switch. Sequence 4 is kept, byte for byte, in
  `docs/tmif/superseded/`.

### Fixed

- **`tools/grasp-tmif-evaluate` fails an identifier or a version that is not
  valid Unicode text.** JSON can carry a lone surrogate, and the `tstr` of §4.3
  cannot. Such a document passed before.

- **The README and the threat model no longer say that a GRASP record proves
  its root lies outside the AI's control.** `grasp.idr_forest` admits a root
  id by its prefix (`ci:`, `human:`, `council:`, `hypo:`), which is a check of
  the id's form. Nothing in GRASP looks up the evidence that the id names, and
  the root ids that GRASP's own tools write by default are placeholders. With
  no root configured, `grasp verify` reports `anchored: true` for a decision
  ledger that starts at such a placeholder. Both pages and the module's
  docstring now say so, and the threat model lists the point under "What it
  does not prove". No behaviour changed: in the code, only docstrings changed.
  The entry for 0.1.0 below keeps its
  wording, "rooted at exogenous anchors only", as the record of what that
  release said.

- **`tools/grasp-tmif-evaluate` no longer labels a whole component
  `mechanically_verified` because its record roots replayed.** Todd Kirton
  showed on the IETF RATS list (9 December 2026) that two endorsements
  differing only in their declared `verification_rigor` both passed, one
  derived L5, and both read `mechanically_verified`, although nothing had
  checked a proof. The appraisal now reports one basis per vector dimension,
  in `verification_basis_by_dimension`: only `refval_reproducibility` can read
  `mechanically_verified`, and only for a declared deterministic replay whose
  every named root re-derived in that run. A component's `verification_basis`
  is the weakest basis among the dimensions that its two tiers read, which
  `basis_dimensions` names. That is always `self_asserted` today, because
  every tier above 0 reads two dimensions the tool cannot check. A failed
  appraisal reports `not_appraised`. The output also carries the tool's own
  `tool_version`, which is separate from the package version, and
  `not_checked`, the list of what the tool never checks. A consumer that read
  `verification_basis == "mechanically_verified"` now reads
  `verification_basis_by_dimension.refval_reproducibility`. Tool version
  0.2.0 first carried this fix, under the field name `dimension_basis`.

### Added

- **`tools/grasp-tmif-evaluate` 0.4.0 signs its result with `--sign-with`.**
  The signed result is an EAT Attestation Result (`draft-ietf-rats-ear-07`)
  with the TMIF extension of §4.4, made with the key of whoever runs the tool.
  It names the endorsement by digest and its key by thumbprint, carries the
  weakest `verification_basis` per component, and lists every check that was
  not made. Its status is always `incomplete`, because the tool appraises no
  running system. A pass expires with the endorsement, and a failed appraisal
  reads `not_appraised`. The key that signed the endorsement is refused, and
  nothing is signed about an endorsement whose signature does not verify.
  [How to sign a result and
  check one](docs/tmif.md#sign-the-result).

- **`tools/grasp-amep-verdict-check` (Apache-2.0) and
  `docs/amep-verdict-examples.md`: two signed AMEP verdicts as worked
  examples, with a stand-alone check of their signature and bindings.** On
  issue 48 Staford Titus (AMEP) posted two verdicts, d1 (`preserved`) and d2
  (`violated`), as possible roots for a GRASP record. The page pins his eight
  files by SHA-256 at AMEP commit `962f932`, shows the tool's output for each,
  and labels both "example, not an anchor: signature valid under a published
  test key, so the signer is not identified; packet and key set bound; verdict
  not re-derived". The tool checks the root id, every Ed25519 signature over
  the DSSE pre-authentication encoding, and that the statement names this
  packet and this key set, and every output ends with what it does not check.
  Its tests include the opposite-verdict control: a statement with the
  opposite verdict, signed with the same key, passes the same checks, and only
  the root id differs. No AMEP file is copied here, and GRASP admits no new
  kind of root.

- **`docs/tmif.md` names an outside replay of the public decision chain, the
  first that anyone has reported to us.** On 15 December 2026 Staford Titus
  (AMEP) re-derived both record roots that the Claimant names with his own
  reader, written, by his account, without GRASP's code. He posted the script
  and its digests on issue 48. The page pins the inputs by digest, shows the
  four output lines, and says what the replay shows and what it does not.

- **TMIF record-replay vectors** in `docs/tmif/vectors/` (Apache-2.0): four
  small synthetic chains, four signed endorsements, eleven cases with their
  expected results, and the leaf rule in prose, so a reader can be written
  without GRASP's code. They include a hash-preserving redacted bundle and the
  declared-rigor case. `generate.py --check` confirms the bytes.

- **Signed support attestations: a caller's machine reading, sealed with the
  receipt.** A citation can carry a `SupportAttestation` (`Citation.support_attestation`):
  the provider, the versioned model, the SHA-256 of the exact question, the
  verdict (`supports`, `contradicts` or `says_nothing`), the probabilities,
  whether they are calibrated, and a reference to their measured precision.
  GRASP validates it, seals it into the receipt's signed decision record
  (`decision.support_attestations_sha256`), re-checks it offline with
  `grasp.legal_receipt.verify_receipt`, and draws it in the artifact as a
  machine reading with an amber "review" flag when the reading is unsure. The
  quote check stays sovereign: a red citation stays red, and "never file a red"
  is unchanged. A receipt without readings is written and sealed exactly as
  before. GRASP still never calls a model.
- **Continuity receipts — VERIFIED now means complete-or-fail** (#13). `grasp
  anchor` (CLI and MCP `grasp_anchor`) stamps the current Merkle root via
  OpenTimestamps **and** writes a receipt of the exact leaf set that root
  commits to. `grasp verify` then checks every anchored leaf is still present:
  a ledger truncated or rewritten since its last anchor fails loudly
  (`VERIFY FAILED: CONTINUITY`), instead of the smaller, internally consistent
  history reading VERIFIED. Found by internal red-team, 2026-08-13.
- **Malformed ledger lines are counted, never silent** (#13). `grasp verify`
  reports `malformed_lines`; with a receipt present, a corrupted line surfaces
  as a missing anchored leaf and breaks the verdict.
- **`grasp anchor` refuses a chain that does not verify** (#13) — you cannot
  anchor yourself an alibi.
- **Threat model published** — [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md):
  the six adversaries considered, what the arithmetic defeats vs merely
  bounds (the symmetric-key custody boundary, the Bitcoin clock vs eIDAS),
  and the ordered hardening roadmap. Linked from the README.
- **Ed25519 + ML-DSA-65 signing** — first-class asymmetric schemes (Ed25519,
  ML-DSA-65 FIPS 204, dual hybrid) over the canonical entry hash; `grasp keygen`
  generates + publishes verification keys; the verifier resolves `GRASP_*_PUB` /
  `GRASP_VERIFY_KEYS` / `<home>/keys/<scheme>.pub` and stays monotone DEGRADED.
  Optional `cryptography>=44` via the `pqc` extra; the core stays zero-dep.
- **Timestamp-aware anchored leaves (leaf v2)** — new anchors commit to content
  address + recorded timestamp; a key-holder rewriting a timestamp moves the
  leaf and continuity fails (roadmap item 2).
- **Expected-root pinning + refuse-on-gap** — `--expected-root` /
  `GRASP_EXPECTED_ROOT` and `--refuse-on-gap` / `GRASP_REFUSE_ON_GAP=1` close
  the deleted-receipts residual (roadmap items 3-4).
- **Output-hash binding** — `build_idr(output_hash=...)` signs a delivered
  artifact's hash into the record (roadmap item 5).
- **Strict scheme mode** — `grasp verify --strict` refuses unverifiable records
  and reports a per-scheme histogram (F4).

### Security

- **`grasp_prove_claim`'s `source_path` argument is now confined and off by
  default.** Previously it opened any path readable by the MCP server
  process, which is harmless over stdio with one trusted local caller but
  is a file-read oracle once the server sits behind a network bridge
  (`docs/install/claude-for-work.md`). `source_path` now requires
  `GRASP_SOURCE_ROOTS` (an `os.pathsep`-separated list of absolute
  directories) to name a confinement boundary; a resolved path outside
  those roots, a non-regular file (a FIFO, a device such as `/dev/zero`),
  or a file over `GRASP_SOURCE_MAX_BYTES` (default 32 MiB) is refused with
  the same message regardless of the reason, so a refusal reveals nothing
  about the file. **Migration:** a caller that relied on `source_path`
  working unconditionally must now either pass `source_text` directly, or
  have the deployment set `GRASP_SOURCE_ROOTS` to cover the files it needs.
- **`GRASP_GENESIS_ANCHOR` lets a deployment override the decision chain's
  genesis anchor.** The default, `human:mcp-operator`, is a placeholder, not
  a claim that a human started this process — false for a shared,
  long-lived bridge serving many callers. Set `GRASP_GENESIS_ANCHOR` to the
  admissible anchor (`human:` / `ci:` / `council:` / `hypo:`) a deployment
  actually roots at; an inadmissible value is rejected rather than silently
  accepted.

## [0.2.0] - 2026-08-01

Closes the loop on the anchor. GRASP could stamp a Merkle root into Bitcoin,
but could not tell you whether that root ever actually **landed in a block**.
Anchoring and confirming are different questions, and the second is the one a
skeptic cares about.

### Added

- **`BitcoinOTSAdapter.verify(merkle_root)`** — did this root reach a block?
  Returns an `AnchorVerdict` carrying the block height, block hash, block
  time, *which tier answered*, and *what that verdict trusts*. Symmetric with
  `anchor()`: it locates the proof by the same deterministic rule.
- **`grasp verify --anchor`** and **`grasp_verify {"anchor": true}`** (MCP) —
  the same check from the CLI and from any MCP host. Opt-in, because plain
  `verify` promises an offline re-check and this is the one step that uses the
  network.
- **Tiered verification, with the tier always reported.** A reachable Bitcoin
  node (`GRASP_BITCOIN_NODE`) needs no trust at all. Failing that, two or more
  independent block-header sources must return the *identical* header, and the
  result states plainly that those operators would have to collude — so header
  agreement can never be mistaken for a full node. With neither available the
  verdict is *not confirmed*; one is never manufactured.

### Why not simply require a Bitcoin node

`prune=` caps what a node **retains**, not what it downloads — a pruned node
still performs a full initial block download, 758 GB as of 2026-08-01. And a
node you run convinces only you: whoever you are proving something to checks
the anchor against theirs. The lighter tier is sound because the cryptography
stays local — `ots --no-bitcoin verify` binds your digest and *computes* the
merkle root from it, so only the block lookup is outsourced and a forged proof
fails before any lookup. Moving up to the node tier needs no code change.

### Honesty properties, each with a test that fails without it

- One responding source is not agreement; two or more, or no verdict.
- Sources that disagree are refused outright rather than out-voted.
- A merkle root the real block does not carry is a **disproof**: reported as
  such, and it takes `ok` away even on an otherwise untampered chain.
- A proof still waiting on a block is ordinary and does **not** take `ok`
  away — "not yet" is not failure.
- `grasp verify` without `--anchor` makes no network call at all.
- A source that renamed its fields is distinguishable from one that is down.
- One deadline budgets the whole check, so a slow source cannot multiply total
  latency across attestations and sources.

## [0.1.0] - 2026-07-03

Initial public release of **GRASP — Governed Reasoning And Signable
Provenance**, a reference implementation of cryptographic causation for AI
systems: tamper-evident, replayable, externally-anchorable records that let a
skeptic independently refute or confirm what an AI decided, what it believed
when it decided, and whether every claim it made checks out against its source.

### Added

- **The three legs of cryptographic causation.**
  - *Decision record* — `grasp.idr`: signed Intent Decision Records
    (flat-JSON envelopes, HMAC-SHA256 over a canonical body digest,
    predecessor hash-chaining, content addressing that excludes volatile
    metadata, POSIX-locked JSONL persistence).
  - *Belief record* — `grasp.context_chain` / `grasp.context_head`: an
    append-only signed memory/belief chain with an atomic HEAD pointer,
    two-axis verification (per-node signatures + content-addressed blob
    presence), and a signed cross-reference into the decision chain.
  - *Claim record* — `grasp.prove_it`: the deterministic citation floor —
    every claim carries a verbatim quote and the engine verifies each quote
    exists in its cited source (exact → whitespace/typographic-flexible →
    not found), records exact character offsets, and renders a self-contained
    HTML artifact where a fabricated citation renders red.
- **`cite.verify` + HAPPI twin** — `grasp.cite_verify`: the protocol twin of
  the citation floor, the same ladder as the `cite.verify` verb of the
  [HAPPI](https://happi.md) protocol (`happi/1.3`), pinned byte-compatible by
  a cross-implementation agreement test.
- **Merkle forest** — `grasp.idr_forest` + `grasp.merkle`: IDRs organised into
  a provenance graph rooted at exogenous anchors only (CI runs, human commits,
  cross-provider verdicts, pre-registered hypotheses), with an RFC-6962
  (Certificate Transparency) Merkle root, `O(log N)` inclusion proofs,
  tamper-detecting verification, and deterministic replay.
- **Signed legal receipt** — `grasp.legal_receipt`: a signed filing gate built
  on the citation floor. A legal deliverable is SAFE TO FILE only when every
  quote is provably present in its cited source; any fabricated citation makes
  the CLI exit 1. Never file a red.
- **Composition** — `grasp.provenance`: one prove-it run writes an IDR leaf
  into the decision chain **and** a cross-referencing node into the memory
  chain, fail-open so recording problems never block the artifact.
- **CLI entry points** — `grasp-prove-it` and `grasp-legal-receipt`.
- **116 hermetic, mutation-sensitive conformance tests** — run green in
  isolation against a throwaway `GRASP_HOME` and a fixed test signing key,
  with no external dependencies. They are deliberately falsifiable: mutate the
  verifier to always-pass and the fabricated-quote tests fail; skip signature
  verification and the tamper tests fail.

[0.1.0]: https://github.com/CodeTonight-SA/grasp/releases/tag/v0.1.0
