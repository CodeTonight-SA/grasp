# GRASP as a TMIF reference Claimant

TMIF (Transparency Metadata Interchange Format) is a JSON/CBOR interchange format
in which a system declares, per component, a transparency posture and, per
threat, a mitigation claim; signs the declaration; and points Evaluators at
artifacts they can verify. TMIF produces no provenance records itself; it is a
**declaration layer**.

TMIF now comes as two orthogonal IETF Internet-Drafts, split along the RATS
(RFC 9334) / SCITT (RFC 9943) boundary:

- [`draft-laurie-rats-tmif-00`](https://datatracker.ietf.org/doc/draft-laurie-rats-tmif/),
  *Transparency Metadata Endorsements and Appraisal Claims for Remote
  Attestation*, Laurie et al. (Google), 30 November 2026, expires 3 June 2027.
- [`draft-laurie-scitt-tmif-profile-00`](https://datatracker.ietf.org/doc/draft-laurie-scitt-tmif-profile/),
  *A SCITT Profile for Falsifiable System Transparency and Software Provenance*,
  same authors, same date, expires 3 June 2027.

Both replace the earlier `draft-laurie-tmif-02` (now Replaced in the
Datatracker), which used a single self-asserted transparency level from 1 to 5.
This re-issue follows the standalone `tmif-endorsement` structure of
`draft-laurie-rats-tmif-00` §4.2 / §4.2.1.

## Engine, not format

GRASP is **not** an implementation of TMIF. GRASP is the
falsifiable-by-construction engine — signed decision records, Merkle
commitment, deterministic replay, receipt-bound citations. TMIF is a
format for *declaring* what an engine mitigates. The two compose: this
directory publishes GRASP's claims **as** a TMIF Claimant document, so a
TMIF Evaluator can consume them without reading our docs.

Earlier issues of this document self-asserted one transparency level per
claim, 1 to 5. `draft-laurie-rats-tmif-00` §3 replaces that single scalar
with a **5-dimension transparency vector** per component —
`log_assurance`, `artifact_visibility`, `disclosure_timing`,
`refval_reproducibility` and `verification_rigor` (§3.1) — plus an optional
*derived tier* that a Verifier MAY compute once every predicate for that
tier holds (§3.2, Table 1). The vector is normative; the tier is a
convenience a Verifier derives, not something a Claimant is required to
assert.

**This re-issue claims no derived tier**, for two separate reasons:

1. Under GRASP's own exogenous-anchor rule, a level is only worth what a
   third party can re-derive. GRASP under-claims by policy rather than
   round up a predicate that is genuinely unsettled.
2. For the `grip-public-decision-chain` component below specifically, the
   record-layer visibility question is **open with the drafts' authors**.
   52 of the first 501 publicly posted rows were redacted for privacy after
   this bundle's anchor was stamped. Each keeps `leaf_sha256`, the hash of its
   original line, so the root still re-derives, but those 52 originals can be
   checked only by hash, not read. Whether a Verifier may still treat that
   component's `artifact_visibility` as `public_binary` for a tier
   computation is exactly the open question V>> raised with the authors on
   2026-12-02. Until the authors or a Verifier settle it,
   this document states the five raw dimension values per component (see
   [`tmif/grasp-tmif-claimant.json`](tmif/grasp-tmif-claimant.json)) and
   leaves any tiering to the Verifier.

## Files

| File | What it is |
|---|---|
| [`tmif/grasp-tmif-claimant.json`](tmif/grasp-tmif-claimant.json) | The TMIF document (standalone `tmif-endorsement`, schema per `draft-laurie-rats-tmif-00` §4.2/§4.2.1; carries `issued_at`, `valid_until`, `endorsement_id`, `supersedes` and `sequence_number`) |
| [`tmif/grasp-tmif-claimant.jws`](tmif/grasp-tmif-claimant.jws) | The same bytes, signed — RFC 7515 compact JWS, alg `EdDSA` (Ed25519, RFC 8037) |
| [`tmif/claimant-public-key.jwk.json`](tmif/claimant-public-key.jwk.json) | The verifying key (JWK), `kid: grasp-tmif-claimant-2026` |
| [`tmif/anchor/`](tmif/anchor/README.md) | The replay bundle behind the anchor claim: manifest, upgraded OpenTimestamps proof (Bitcoin blocks 956991 and 956992), the 501 leaf hashes, and a standard-library `verify.py` |

## Verify the signature and the payload (no trust in us needed for that step)

Requires only Python and the `cryptography` package
(`pip install cryptography`). Run from the repo root:

```python
import base64, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

pad = lambda s: s + "=" * (-len(s) % 4)
jws = open("docs/tmif/grasp-tmif-claimant.jws").read().strip()
jwk = json.load(open("docs/tmif/claimant-public-key.jwk.json"))
h, p, s = jws.split(".")

Ed25519PublicKey.from_public_bytes(
    base64.urlsafe_b64decode(pad(jwk["x"]))
).verify(base64.urlsafe_b64decode(pad(s)), f"{h}.{p}".encode())

payload = json.loads(base64.urlsafe_b64decode(pad(p)))
assert payload == json.load(open("docs/tmif/grasp-tmif-claimant.json"))
print("signature OK:", payload["system_identifier"])
```

A forged or altered document fails the `verify` call; a `.jws` whose
payload drifts from the published `.json` fails the assert.

`draft-laurie-rats-tmif-00` §6.1.1 is explicit that co-hosting a signed
Endorsement and its verifying key is not enough on its own: *"co-hosting a
verifying public key alongside a signed TMIF Endorsement in the same source
repository or origin is insufficient to establish an independent Root of
Trust, because an attacker who compromises the repository can replace both
the Endorsement and the verifying key simultaneously."* GRASP now uses the
first of the four ways §6.1.1 names to bind a key out-of-band: the same key
is published at
[`https://codetonight.co.za/.well-known/jwks.json`](https://codetonight.co.za/.well-known/jwks.json),
on CodeTonight's own domain, served over HTTPS under the WebPKI, whose
publicly trusted certificates are logged in Certificate Transparency. That
file lives in a different repository and is served from a different origin,
so a change to this repository alone cannot also change it.

To check the binding, confirm that the JWK in that file and the JWK beside
the JWS here carry the same `kid`, `grasp-tmif-claimant-2026`, and the same
RFC 7638 JWK thumbprint, `JCFPsokLQlGwrvkymyA4X8ZGzRTngLqqBV9y-opAD0w`. The
binding is only as strong as control of the codetonight.co.za domain and of
the CodeTonight-SA GitHub organisation, which holds both repositories: it
protects against a compromise of this repository, not of the organisation.
The other three mechanisms §6.1.1 names, a DNSSEC-signed DANE record,
registration with a SCITT Transparency Service and an Independent Evaluator
countersignature, are not in place.

The claims inside point at artifacts you can check the same way — the public
verifier at [grasp.codetonight.co.za/try](https://grasp.codetonight.co.za/try),
this source tree, and the production decision chain whose Merkle root is
attested in Bitcoin blocks 956991 and 956992: [`tmif/anchor/`](tmif/anchor/README.md)
holds the manifest, the OpenTimestamps proof and the 501 leaf hashes, and
`python3 docs/tmif/anchor/verify.py --explorer` re-derives the root, has the
upstream OpenTimestamps client parse the proof, and confirms the attested
blocks' merkle roots against blockstream.info; without `--explorer` it stops
short and reports INCOMPLETE, because the Bitcoin step is yours to run against
a view of the chain you trust.

## Check it yourself

The snippet above checks the JWS and the payload bytes. For the full
Verifier-side appraisal — freshness, anti-rollback, Table 1 tiers per
component, and a replay of the `runtime_record_root` claims against the
public chain — run the stand-alone
[`tools/grasp-tmif-evaluate`](../tools/grasp-tmif-evaluate) (Apache-2.0; see
the repository [Licence](../README.md#licence) section). It needs only
Python and `cryptography` (`pip install cryptography`) — no GRIP runtime, no
account, and no network beyond the `https://` sources you give it:

```bash
python3 tools/grasp-tmif-evaluate \
  docs/tmif/grasp-tmif-claimant.json \
  docs/tmif/grasp-tmif-claimant.jws \
  --jwks https://codetonight.co.za/.well-known/jwks.json \
  --chain https://raw.githubusercontent.com/CodeTonight-SA/grip-decision-chain/main/idr-public.jsonl \
  --prefixes 501,3996
```

`--jwks` fetches the out-of-band key set described above instead of trusting
the JWK committed beside the signature in this repository. `--chain`
recomputes the two `runtime_record_root` claims (§3.3) from the public
`idr-public.jsonl` at the row counts those claims name — including the leaf
rule for the 52 redacted rows (`leaf_sha256`) — so a tampered or truncated
chain fails that check loudly rather than passing silently. Pass
`--jwk tmif/claimant-public-key.jwk.json` instead of `--jwks` to verify the
signature without any network call at all.

Exit 0 means every check passed; exit 1 prints the same JSON appraisal with a
`reasons` list naming what failed; exit 2 means an input could not even be
loaded (a bad path, an unreachable URL), which is a usage problem, not a
finding about the document. This Claimant expires `2027-03-02` — pass
`--now <RFC3339>` to check it against a different clock, or expect the
freshness check to fail after that date until a refreshed `.jws` is
published.

## What the Evaluator verifies, and what it only reports

The Evaluator checks the signature, the key binding, freshness, rollback (with
`--previous`), the vector ranges and the Table 1 tier. With `--chain` it also
re-derives every `runtime_record_root` from the published records. It checks
nothing else: not an OpenTimestamps proof or a Bitcoin block, not a SCITT
Receipt or a witness signature, not when or where the records were published,
not an audit and not a formal proof. Every appraisal lists those limits under
`not_checked`.

So the appraisal reports a basis **for each vector dimension**, in
`dimension_basis`. §3.3 of the draft separates a self-asserted claim from a
mechanically demonstrable one, and this is where the appraisal shows it:

- `refval_reproducibility` reads `mechanically_verified` when the component
  declares `deterministic_replay` and every root it names re-derived from
  `--chain` in that run.
- The other four dimensions read `self_asserted`. The Evaluator reports the
  values the Claimant declared, and has no check that bears on them.

A component's `verification_basis` is the weakest basis among the dimensions
that its Table 1 tier reads, and `tier_dimensions` names them. For this
Claimant's decision chain the derived tier is L4, which reads `log_assurance`,
`artifact_visibility`, `disclosure_timing` and `refval_reproducibility`. The
replay verifies one of those four, so the component reads `self_asserted`.
Every tier above L0 reads `log_assurance` and `artifact_visibility`, and the
Evaluator checks neither. So in this version no component as a whole can read
`mechanically_verified`. L0 reads no dimension, demonstrates nothing, and
reads `self_asserted` too. The Claimant states that its roots are anchored in
Bitcoin with OpenTimestamps, and
[`tmif/anchor/`](tmif/anchor/README.md) holds the proof and a checker for the
501-row root. That check is a separate step, and it is not part of this tool.
When an appraisal fails, every basis reads `not_appraised`.

The first release of the Evaluator (commit 653b391) set one basis for the
whole component from the replay alone. Todd Kirton ran it on two synthetic
endorsements that differed
only in their declared `verification_rigor`. He reported on the RATS list on
9 December 2026 that both passed, that one derived L5, and that both read
`mechanically_verified` although nothing had checked a proof
([his message](https://mailarchive.ietf.org/arch/msg/rats/2DbKdVB_uEQjiNFr_LOxRjHzzcw/)).
He was right. His nine cases are now tests. They are published as vectors in
[`tmif/vectors/`](tmif/vectors/README.md), with a redacted bundle and a chain
that lost a row, beside the leaf rule in prose, so that a reader can be
written without this code.

## Falsifier

This positioning is wrong — and this document gets re-examined — if TMIF
(or a successor) begins producing tamper-evident agent-runtime records
itself: that would make it a competing engine, not a declaration format.
The claimant document expires `2027-03-02`; both underlying drafts expire
3 June 2027. Stale declarations are worse than none — if you are
reading this after expiry and no refreshed `.jws` exists, treat the
declaration (not the engine) as lapsed.
