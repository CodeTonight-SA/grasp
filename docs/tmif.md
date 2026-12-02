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
   52 of the first 501 publicly posted rows carry a kept hash
   (`leaf_sha256`) in place of their original line, redacted for privacy
   after this bundle's anchor was stamped. Whether a Verifier may still
   treat that component's `artifact_visibility` at the level needed for a
   tier computation — given that a minority of its rows are hash-only
   rather than full content — is exactly the open question V>> raised with
   the authors on 2026-10-20. Until the authors or a Verifier settle it,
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

**This re-issue is an unsigned draft, not a published update.** The `.json`
above has been rewritten to the new schema; the `.jws` beside it still
signs the *previous*, `draft-laurie-tmif-02`-shaped payload, because
re-signing is a human step that follows review, not something this change
does for itself. Run the verification snippet below against the current
files today and it will correctly report a payload mismatch — that is the
`.jws` not yet matching the new `.json`, not a forged signature. Treat this
page, until V>> re-signs, as describing a pending re-issue.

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
the Endorsement and the verifying key simultaneously."* GRASP has not yet
closed this gap. §6.1.1 names four ways to bind a key out-of-band —
`/.well-known/jwks.json` under WebPKI/Certificate Transparency or a
DNSSEC-signed DANE record, registration with a SCITT Transparency Service,
a `did:web` or key-event-log identifier anchored to an external witness,
or an Independent Evaluator countersignature — and none of the four is
published yet. `https://codetonight.co.za/.well-known/jwks.json` and
`https://grasp.codetonight.co.za/.well-known/jwks.json` both returned
HTTP 404 when checked on 2026-12-02. An out-of-band binding is pending;
until one exists, the paragraph below is the honest state of the key's
binding.

What this step does **not** establish is whose key that is: the JWK is published beside the
JWS in this repository, and nothing outside the repository binds it to
CodeTonight yet. An Evaluator who needs the key's
identity, not just its consistency, should treat control of this repository
as the only root of trust for `kid: grasp-tmif-claimant-2026` until an
out-of-band binding is published. To make such a binding checkable when it
appears, the key's RFC 7638 JWK thumbprint is `JCFPsokLQlGwrvkymyA4X8ZGzRTngLqqBV9y-opAD0w`;
any statement from CodeTonight on another channel that names that thumbprint
binds the key to the organisation, and this repository alone does not.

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

## Falsifier

This positioning is wrong — and this document gets re-examined — if TMIF
(or a successor) begins producing tamper-evident agent-runtime records
itself: that would make it a competing engine, not a declaration format.
The claimant document expires `2027-03-02`; both underlying drafts expire
3 June 2027. Stale declarations are worse than none — if you are
reading this after expiry and no refreshed `.jws` exists, treat the
declaration (not the engine) as lapsed.
