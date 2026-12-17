# TMIF record-replay vectors

Small test cases for a Verifier of `draft-laurie-rats-tmif-01` that replays a
runtime record chain. Everything here is synthetic, and the signing key
protects nothing. Licence: Apache-2.0 (the files in this folder only).

The endorsements use the encoding of revision 01. Each digest entry has `alg`
-16, which is SHA-256 in the IANA COSE Algorithms registry, and `val` in
unpadded base64url (section 4.3.1). The role is spelled `application_logic`
(section 4.2.2). `expected.json` gives the roots in hexadecimal.

`tools/grasp-tmif-evaluate` follows revision 01 by default. A document that
uses a text `alg` with a hex `val`, or a role in another spelling such as
`application-logic`, fails (sections 4.3, 4.3.1 and 5.2). The switch
`--accept-revision-00-forms` reads the two revision 00 forms and says so in
its output. These vectors use only revision 01 forms, so every case runs
without the switch.

The cases answer four questions:

1. Does your reader derive the same Merkle roots from a record chain?
2. Does a chain with privacy-redacted rows still derive those roots?
3. Does your appraisal keep a verified replay apart from a declared value?
4. Do your two tiers of section 3.2 agree with ours?

The third question comes from Todd Kirton's reproduction on the RATS list
(9 December 2026). He ran the first release of `tools/grasp-tmif-evaluate`
(commit 653b391) on two endorsements that differed only in their declared
`verification_rigor`. Both passed, one derived L5, and both read
`mechanically_verified`, although nothing had checked a proof. The cases
`baseline` to `invalid_rigor` follow his nine cases by name.

## The leaf rule, in prose

Write your own reader from this section. Do not read ours first.

- A chain is a text file of JSON objects, one per line. Each line ends with
  one LF byte (0x0A).
- A **row** is the exact bytes of one line, without its LF.
- The **leaf** of a row is 32 bytes:
  - if the row parses as a JSON object with a member `leaf_sha256` whose
    value is a string of 64 hexadecimal characters, the leaf is the 32 bytes
    that string encodes;
  - otherwise the leaf is SHA-256 of the byte 0x00 followed by the row.
- The **root over the first n rows** is the RFC 6962 Merkle Tree Hash over
  those n leaves, with each leaf used as it is and not hashed again:
  - for one leaf, the root is that leaf;
  - for n leaves, with k the largest power of two smaller than n, the root is
    SHA-256 of the byte 0x01, then the root of the first k leaves, then the
    root of the other leaves.
- If the file has fewer than n rows, there is no root over n rows.

A redacted row can be counted but not read. Its `leaf_sha256` is the leaf of
the row it replaced, so the roots stay the same.

## Files

| File | What it is |
|---|---|
| `chain-full.jsonl` | Five public rows |
| `chain-redacted.jsonl` | The same chain; rows 2 and 4 are redacted and keep `leaf_sha256` |
| `chain-altered-leaf.jsonl` | The redacted chain with one `leaf_sha256` changed |
| `chain-row-removed.jsonl` | The full chain without row 3 |
| `endorsement-rigor-1.json`, `.jws` | A standalone `tmif-endorsement` (section 4.3, Figure 3) with the vector (2,3,3,3,1) and the roots over 3 and 5 rows |
| `endorsement-rigor-1-redacted.json`, `.jws` | The same, declaring `record_bundle_redacted: true` (section 3.1.1), for the redacted chain |
| `endorsement-rigor-4.json`, `.jws` | The same as rigor 1, with a declared `verification_rigor` of 4 |
| `endorsement-rigor-4.bad-signature.jws` | The same header and payload under a signature that cannot verify |
| `endorsement-rigor-5.json`, `.jws` | The same, with a `verification_rigor` of 5, which is out of range |
| `test-key.jwk.json` | The public test key (EdDSA, Ed25519) |
| `expected.json` | The roots and, for each case, the inputs and the expected result |
| `generate.py` | Writes every file above; `--check` compares them with the disk |
| `SHA256SUMS` | Digests of every other file in this folder |

The vector values are declarations made for the test. Nothing anchors this
chain, and no proof stands behind the rigor of 4. That is the point of the
`rigor_4` case.

The key's Ed25519 seed is SHA-256 of the ASCII text
`grasp-tmif-vectors test-only key v1 -- protects nothing`, so you can sign
your own variants. Anyone can sign with this key. A Verifier must never accept
it outside these tests.

## What each case expects

`expected.json` gives, for each case: the endorsement, the JWS, the chain (or
none), the row counts `3,5`, the clock (`now`), and the result.

| Case | Verdict | Tier | Record-replay tier | Root status | Basis of `refval_reproducibility` | Component basis |
|---|---|---|---|---|---|---|
| `baseline` | pass | L2 | 2 | matched, matched | mechanically_verified | self_asserted |
| `rigor_4` | pass | L2 | 3 | matched, matched | mechanically_verified | self_asserted |
| `baseline_no_chain` | pass | L2 | 2 | not_checked, not_checked | self_asserted | self_asserted |
| `rigor_4_no_chain` | pass | L2 | 3 | not_checked, not_checked | self_asserted | self_asserted |
| `baseline_root_mismatch` | fail | L2 | 2 | unmatched, unmatched | not_appraised | not_appraised |
| `rigor_4_root_mismatch` | fail | L2 | 3 | unmatched, unmatched | not_appraised | not_appraised |
| `bad_signature` | fail | L2 | 3 | matched, matched | not_appraised | not_appraised |
| `expired` | fail | L2 | 3 | matched, matched | not_appraised | not_appraised |
| `invalid_rigor` | fail | none | none | matched, matched | not_appraised | not_appraised |
| `redacted_bundle` | pass | L2 | 2 | matched, matched | mechanically_verified | self_asserted |
| `row_removed` | fail | L2 | 2 | matched, unmatched | not_appraised | not_appraised |

The tiers follow the two tables of section 3.2. The vector (2,3,3,3,1) meets
L2 by `public_binary`; L3 needs `public_source`, so Table 1 stops at L2. Table
2 gives tier 2, deterministic replay. A declared `formal_impl_proof` (rigor 4)
gives tier 3. Under revision 00 the same vectors derived L4 and L5 by a
record-layer route that revision 01 removed (the note under Table 2).

The result fields are those of `tools/grasp-tmif-evaluate` 0.3, with the
names of section 4.4 where it has one. Two rules stand behind them:

- **One basis per dimension**, in `verification_basis_by_dimension`. A replay
  can demonstrate `refval_reproducibility`, and nothing else. This tool checks
  no anchor proof, Receipt, witness signature, publication, audit or formal
  proof, so the other four dimensions stay `self_asserted`. This is our
  reading of section 3.3, which lists the check behind each dimension.
- **The weakest basis stands for both tiers.** Section 3.3 asks for the
  weakest basis across every dimension that the tier and the record-replay
  tier rely on. `tier_dimensions` and `record_replay_tier_dimensions` name
  them. L2 reads `log_assurance` and `artifact_visibility`; record-replay tier
  2 reads those and `disclosure_timing` and `refval_reproducibility`; tier 3
  also reads `verification_rigor`. The tool can check one of those, so no case
  reads `mechanically_verified` as a whole. A component at L0 and
  record-replay tier 0 reads no dimension. It demonstrates nothing, so it
  reads `self_asserted` too. A failed appraisal reports `not_appraised`, as
  section 3.3 requires.

`record_bundle_redacted` is passed through from the endorsement, as section
3.1.1 requires of a Verifier, and reads null when the endorsement does not
declare it.

A Verifier with other rules can still use the chains, the roots and the
signed endorsements.

## Run them

```bash
python3 tools/grasp-tmif-evaluate \
  docs/tmif/vectors/endorsement-rigor-4.json \
  docs/tmif/vectors/endorsement-rigor-4.jws \
  --jwk docs/tmif/vectors/test-key.jwk.json \
  --chain docs/tmif/vectors/chain-full.jsonl --prefixes 3,5 \
  --now 2026-12-12T12:00:00Z
```

Check the digests with `shasum -a 256 -c SHA256SUMS` in this folder.
`python3 docs/tmif/vectors/generate.py --check` confirms that the generator
still writes the same bytes. `SHA256SUMS` also covers this README and the
generator, so run `generate.py` again after any edit in this folder. The other
files come out with the same bytes.

## If you find a fault

Tell us in public: the RATS list, or an issue on this repository. A case
whose expected result is wrong is a finding, and we will credit it.
