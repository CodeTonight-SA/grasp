# GRASP as a TMIF reference Claimant

TMIF (Transparency Metadata Interchange Format) is a JSON/CBOR interchange format
in which a system declares, per component, a transparency posture and, per
threat, a mitigation claim; signs the declaration; and points Evaluators at
artifacts they can verify. TMIF produces no provenance records itself; it is a
**declaration layer**.

TMIF now comes as two orthogonal IETF Internet-Drafts, split along the RATS
(RFC 9334) / SCITT (RFC 9943) boundary:

- [`draft-laurie-rats-tmif`](https://datatracker.ietf.org/doc/draft-laurie-rats-tmif/),
  *Transparency Metadata Endorsements and Appraisal Claims for Remote
  Attestation*, Laurie et al. (Google).
- [`draft-laurie-scitt-tmif-profile`](https://datatracker.ietf.org/doc/draft-laurie-scitt-tmif-profile/),
  *A SCITT Profile for Falsifiable System Transparency and Software Provenance*,
  same authors.

Both first appeared as revision 00 on 30 November 2026. They replace the
earlier `draft-laurie-tmif-02` (now Replaced in the Datatracker), which used a
single self-asserted transparency level from 1 to 5.

Both drafts are now at revision 01, dated 15 December 2026 and expiring
18 June 2027, as the header of each states. The RATS draft is
[`draft-laurie-rats-tmif-01`](https://www.ietf.org/archive/id/draft-laurie-rats-tmif-01.txt).
The signed Claimant here is **sequence 5**, written for that revision: a standalone
`tmif-endorsement` of §4.3 and §4.3.1, issued on 2026-12-17 and valid until
2027-03-17. Sequence 4, written for revision 00, is kept in
[`tmif/superseded/`](tmif/superseded/grasp-tmif-claimant-seq4.json). The
Evaluator follows revision 01 from version 0.3.0.

## Engine, not format

GRASP is **not** an implementation of TMIF. GRASP is the
falsifiable-by-construction engine — signed decision records, Merkle
commitment, deterministic replay, receipt-bound citations. TMIF is a
format for *declaring* what an engine mitigates. The two compose: this
directory publishes GRASP's claims **as** a TMIF Claimant document, so a
TMIF Evaluator can consume them without reading our docs.

Earlier issues of this document self-asserted one transparency level per
claim, 1 to 5. `draft-laurie-rats-tmif-01` §3 replaces that single scalar
with a **5-dimension transparency vector** per component —
`log_assurance`, `artifact_visibility`, `disclosure_timing`,
`refval_reproducibility` and `verification_rigor` (§3.1) — plus an optional
*derived tier* and *record-replay tier* that a Verifier MAY compute once
every predicate for that tier holds (§3.2, Tables 1 and 2). The vector is
normative; a tier is a convenience a Verifier derives, not something a
Claimant is required to assert.

**Sequence 4 claimed no derived tier**, for two separate reasons:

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
   2026-12-02. Until the authors or a Verifier settled it, sequence 4
   stated the five raw dimension values per component (see
   [`tmif/superseded/grasp-tmif-claimant-seq4.json`](tmif/superseded/grasp-tmif-claimant-seq4.json))
   and left any tiering to the Verifier.

Revision 01 answers the second point. Its §3.1.1 says that a bundle whose
redacted rows keep the leaf hash of the original row satisfies
`deterministic_replay` and `public_binary` with respect to chain integrity
and root re-derivation, and that the Endorser MUST then set
`record_bundle_redacted` to true. Sequence 5 does that, and it states the
two tiers that the Evaluator derives from its vectors. A stated tier is
still a declaration: §3.3 says a Verifier MUST NOT treat it as verified on
the strength of the signature alone.

## Files

| File | What it is |
|---|---|
| [`tmif/grasp-tmif-claimant.json`](tmif/grasp-tmif-claimant.json) | The TMIF document, sequence 5 (standalone `tmif-endorsement`, schema per `draft-laurie-rats-tmif-01` §4.3/§4.3.1; carries `issued_at` 2026-12-17T01:27:50Z, `valid_until` 2027-03-17T01:27:50Z, `endorsement_id`, `supersedes` and `sequence_number`) |
| [`tmif/grasp-tmif-claimant.jws`](tmif/grasp-tmif-claimant.jws) | The same bytes, signed — RFC 7515 compact JWS, alg `EdDSA` (Ed25519, RFC 8037) |
| [`tmif/claimant-public-key.jwk.json`](tmif/claimant-public-key.jwk.json) | The verifying key (JWK), `kid: grasp-tmif-claimant-2026` |
| [`tmif/anchor/`](tmif/anchor/README.md) | The replay bundle behind the anchor claim: manifest, upgraded OpenTimestamps proof (Bitcoin blocks 956991 and 956992), the 501 leaf hashes, and a standard-library `verify.py` |
| [`tmif/superseded/`](tmif/superseded/grasp-tmif-claimant-seq4.json) | Sequence 4, written for revision 00 and superseded by sequence 5: its JSON and JWS, byte for byte as published (valid until 2027-03-02) |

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

`draft-laurie-rats-tmif-01` §6.1.1, like revision 00, is explicit that co-hosting a signed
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
The first mechanism also allows a DNSSEC-signed DANE record, and that is
not in place. Neither are the other three mechanisms §6.1.1 names:
registration of the key with a SCITT Transparency Service, a self-certifying
or decentralised key identifier, and an Independent Evaluator
countersignature.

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
Verifier-side appraisal — freshness, anti-rollback, the two tiers of
revision 01 §3.2 per component, and a replay of the `runtime_record_root`
claims against the public chain — run the stand-alone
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

To check the superseded sequence 4, add the switch. It was issued against
revision 00, so the Evaluator rejects its forms without it:

```bash
python3 tools/grasp-tmif-evaluate \
  docs/tmif/superseded/grasp-tmif-claimant-seq4.json \
  docs/tmif/superseded/grasp-tmif-claimant-seq4.jws \
  --jwks https://codetonight.co.za/.well-known/jwks.json \
  --chain https://raw.githubusercontent.com/CodeTonight-SA/grip-decision-chain/main/idr-public.jsonl \
  --prefixes 501,3996 \
  --accept-revision-00-forms
```

Add `--previous docs/tmif/superseded/grasp-tmif-claimant-seq4.jws` to the
first command to check that sequence 5 supersedes sequence 4.

`--jwks` fetches the out-of-band key set described above instead of trusting
the JWK committed beside the signature in this repository. `--chain`
recomputes the two `runtime_record_root` claims (§4.3, Figure 3) from the public
`idr-public.jsonl` at the row counts those claims name — including the leaf
rule for the 52 redacted rows (`leaf_sha256`) — so a tampered or truncated
chain fails that check loudly rather than passing silently. §3.3 names this
re-derivation as the check for `refval_reproducibility`. Pass
`--jwk docs/tmif/claimant-public-key.jwk.json` instead of `--jwks` to verify
the signature without any network call at all.

Exit 0 means every check passed; exit 1 prints the same JSON appraisal with a
`reasons` list naming what failed; exit 2 means an input could not even be
loaded (a bad path, an unreachable URL), which is a usage problem, not a
finding about the document. This Claimant expires `2027-03-17` — pass
`--now <RFC3339>` to check it against a different clock, or expect the
freshness check to fail after that date until a refreshed `.jws` is
published.

## Sign the result

The appraisal is unsigned JSON, so a reader has only the sender's word for it.
With `--sign-with` the Evaluator also signs its result, as a RATS Verifier
does, with the key of whoever runs it:

```bash
openssl genpkey -algorithm ed25519 -out verifier.pem
python3 tools/grasp-tmif-evaluate \
  docs/tmif/grasp-tmif-claimant.json \
  docs/tmif/grasp-tmif-claimant.jws \
  --jwks https://codetonight.co.za/.well-known/jwks.json \
  --chain https://raw.githubusercontent.com/CodeTonight-SA/grip-decision-chain/main/idr-public.jsonl \
  --prefixes 501,3996 \
  --sign-with verifier.pem > appraisal.json
jq -r .signed_result.jws appraisal.json > result.jwt
jq .signed_result.verifier_key appraisal.json > verifier.jwk.json
```

Keep `verifier.pem` private. Publish `verifier.jwk.json` at a place you
control, so that a reader gets your key from you and not from the result.

`result.jwt` is an EAT Attestation Result
([draft-ietf-rats-ear-07](https://datatracker.ietf.org/doc/draft-ietf-rats-ear/07/))
with the TMIF extension of §4.4. It says:

| Claim | Meaning |
|---|---|
| `https://codetonight.co.za/grasp/tmif-appraisal` | What was appraised. `endorsement` is the SHA-256 of the `.jws` file, the rule `supersedes` follows (§4.3.1). `endorsement_key_thumbprint` names the key that its signature was checked with (RFC 7638). `not_checked` lists every check that was not made, for programs. The rollback check and the chain replay are optional, and each is listed when it did not run |
| `ear_status` | Always `incomplete`. This tool appraises no running system, so it can call none trustworthy or untrustworthy. For a vector without assertions the draft forbids `none` and names no other status. One of its authors answers `incomplete` in [an open issue](https://github.com/ietf-rats-wg/draft-ietf-rats-ear/issues/91) |
| `ear_status_details` | The same for people: the reasons for a failure, what was not checked, the two readings of the draft that the result depends on, and every note |
| `effective_guardrail_vector` | The vector that the Claimant declared. `verification_basis_by_dimension` says which of its values were re-derived |
| `verification_basis` | The weakest basis of each component (§3.3). For this Claimant it is `self_asserted`, with or without the replay. After a failed appraisal it is `not_appraised` |
| `unattested_or_opaque_components` | The component and every submodule below it, because this tool attests none (§5.1 item 3). One without a usable name is listed by its place, such as `#/components/2` |
| `record_bundle_redacted` | Only present when the Claimant declares a redaction (§3.1.1). Its absence proves nothing, because the tool does not look for redactions |
| `all_tcb_nodes_attested`, `foundational_tcb_transparent` | Always `false`. §4.4 makes both mandatory, and this tool attests no node |
| `exp` | The endorsement's own `valid_until`. Only a pass has one, and that is how a program tells a pass from a failure. A failure says what was true at `iat`, and nothing more |
| `ear_verifier_id` | The software that made the result, and who builds it. It does not say who signed: only the key does |

Each `submods` label is a JSON Pointer (RFC 6901) into the endorsement's JSON,
such as `/components/2`. A failed appraisal has one entry, for the whole document,
and the pointer of the whole document is the empty string.

Nothing is signed about an endorsement whose own signature does not verify.
Such a document is nobody's claim, so there is nobody to answer.
`signed_result` is then `null`, and a note says why.

A reader needs no GRASP code to check a result. They need two public keys: the
Verifier's, fetched from the place where the Verifier publishes it and never
taken from the result, and the Claimant's, which [the first section on this
page](#verify-the-signature-and-the-payload-no-trust-in-us-needed-for-that-step)
says how to compare with the published one:

```python
import base64, hashlib, json, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

unb64 = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def signed_by(jwk, token):
    head, body, signature = token.decode().strip().split(".")
    Ed25519PublicKey.from_public_bytes(unb64(jwk["x"])).verify(unb64(signature), f"{head}.{body}".encode())
    return json.loads(unb64(body))

verifier = json.load(open("verifier.jwk.json"))  # fetched from the Verifier's own site
claimant = json.load(open("docs/tmif/claimant-public-key.jwk.json"))
endorsement = open("docs/tmif/grasp-tmif-claimant.jws", "rb").read()
signed_by(claimant, endorsement)
claims = signed_by(verifier, open("result.jwt", "rb").read())
about = claims["https://codetonight.co.za/grasp/tmif-appraisal"]

assert unb64(verifier["x"]) != unb64(claimant["x"]), "one party speaking twice"
assert unb64(about["endorsement"]["val"]) == hashlib.sha256(endorsement).digest(), "about another document"
assert time.time() < claims.get("exp", float("inf")), "expired"
assert claims["ear_status"] == "incomplete", "says more than this tool can know"

print("not checked:", ", ".join(about["not_checked"]))
for pointer, entry in claims["submods"].items():
    print(pointer, entry["ear_tmif_appraisal"]["verification_basis"])
```

What a signed result does not say:

- **The check above does not repeat the appraisal.** It shows which key signed
  which statement about which document. Whose key that is rests on where you
  got it. A Verifier who signs a false `verification_basis` still passes. To
  test the Verifier's work, run the same version of the Evaluator on the same
  files, with the same options. That does not test whether the Claimant told
  the truth.
- **It attests no running system.** The tool appraises an endorsement and a
  published record, not Evidence from an Attester. So all eight claims of the
  AR4SI vector read 0, which means that no claim is being made.
- **It gives no tier for a data path.** It leaves out
  `effective_guardrail_tier`, because §5.1 item 3 may cap that tier at L0.
  Whether it does here is [an open
  question](#a-tier-is-per-component-and-no-node-is-attested).
- **Another key is not another party.** The tool refuses the key that signed
  the endorsement, because one party speaking twice is not a second opinion.
  It cannot see that a different key has the same owner, so the reader decides
  whose key to trust. This repository publishes no signed result about its own
  Claimant: that would be CodeTonight vouching for CodeTonight.
- **It answers no challenge.** It carries no nonce. A reader who needs a
  fresh result compares `iat` with the clock, or asks for a new one.

`--sign-with` takes neither `--now` nor `--accept-revision-00-forms`, because
a signed result carries the real time and follows revision 01.

## What the Evaluator verifies, and what it only reports

From version 0.3.0 the Evaluator follows `draft-laurie-rats-tmif-01`. It checks the signature,
the key binding, freshness, the format version (`tmif_version` is "0.3.0"),
the type of each plain field it reads (§4.3, Figure 3), the role of each
component, the digest entries, rollback (with `--previous`), the vector
ranges, and two tiers per component: the Table 1 tier and the Table 2
record-replay tier of §3.2. With `--chain` it also re-derives every SHA-256
`runtime_record_root` from the published records. It checks nothing else: not
an OpenTimestamps proof or a Bitcoin block, not a SCITT Receipt or a witness
signature, not when or where the records were published, not an audit, not a
formal proof, and not the attestation of a TCB node or of the channels between
nodes. It is not a full schema validator: it reads no `claims`, no
`governance_claims` and no extension field, and it ignores every field it does
not read. Every appraisal lists those limits under `not_checked`.

By default it follows revision 01, and a document in a revision 00 form
fails, with a reason that cites the section:

- **Digest entries.** Revision 01's form has `alg` as an integer from the
  IANA COSE Algorithms registry, -16 for SHA-256, and `val` in unpadded
  base64url. A text `alg` such as `sha-256` does not match the schema of
  §4.3 (Figure 3 types `alg` as an integer), and §4.3.1 says `alg` MUST be
  an integer and `val` MUST be unpadded base64url. A digest under any other
  COSE algorithm is reported and not compared.
- **Roles.** In JSON a role is a string (§4.2.2), so a role that is not a
  string fails. A string equal to one of the six defined roles, spelled with
  underscores such as `application_logic`, is read as that role. A string
  that equals a defined role once case-folded and stripped of every
  character that is not a letter or a digit, such as `applicationLogic` or
  `application-logic`, is another casing or spelling of it, and §5.2 says a
  Verifier MUST reject it. Any other string is a private role: it passes,
  with a note, when it starts with a URI scheme, and fails otherwise,
  because §5.2 says a private role MUST be a URI or URN in JSON.

One switch, `--accept-revision-00-forms`, reads exactly the two revision 00
forms that the superseded sequence 4 uses: a text `alg` with a hex `val`, and
a role spelled as a hyphenated label. The tiers stay those of revision 01.
With the switch the output sets `revision_00_forms_accepted` to true, and a
note says that a Verifier following revision 01 rejects the document. Every
other casing or spelling of a defined role fails with or without the switch,
and so do a role that is not a string and a private role that is not a URI or
URN. `forms_read` says which forms the document uses, in both modes.

It also says plainly, in `notes`, when `total_tcb_node_count` is absent on a
document with more than one TCB node, or disagrees with its own count (§5.1
item 3). It never fails on that. It attests no node, so it cannot say that all
nodes are attested, and it prints no `all_tcb_nodes_attested`. What a full
Verifier does with unattested nodes is stated under [A tier is per component,
and no node is attested](#a-tier-is-per-component-and-no-node-is-attested). It
prints no other EAR field of §4.4 that it does not compute. A [signed
result](#sign-the-result) has to carry `all_tcb_nodes_attested`, and there it is
always `false`.

Nested submodules (§4.3, Figure 3) are appraised exactly like components, to
eight levels below the top, and each result is reported under `submodules` in
its parent's, as §5.1 item 3 asks a Verifier to walk them all.

Every appraisal also lists, in `readings`, two readings of the draft that its
results depend on. Table 2 tier 1 is derived when its two vector predicates
hold and the component names a `runtime_record_root`. The Evaluator does not
check that the root is logged (§3.2, Table 2). Each component or submodule,
except one whose role is `untrusted_host`, counts as one TCB node
(§5.1 item 3).

The appraisal reports a basis **for each vector dimension**, in
`verification_basis_by_dimension`, the name §4.4 gives it. §3.3 of the draft
separates a self-asserted claim from a mechanically demonstrable one, and
this is where the appraisal shows it:

- `refval_reproducibility` reads `mechanically_verified` when the component
  declares `deterministic_replay` and every root it names re-derived from
  `--chain` in that run.
- The other four dimensions read `self_asserted`. The Evaluator reports the
  values the Claimant declared, and has no check that bears on them.

A component's `verification_basis` is the weakest basis across every
dimension that its tier and its record-replay tier read, as §3.3 requires.
`tier_dimensions` and `record_replay_tier_dimensions` name them, and
`basis_dimensions` names the union. `record_bundle_redacted` is passed
through from the component's vector (§3.1.1). When an appraisal fails, every
basis reads `not_appraised` (§3.3).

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
written without this code. Under revision 01 his declared-rigor case lifts
the record-replay tier from 2 to 3 instead of the tier from L4 to L5, and it
still lifts no basis.

### How the decision chain reads under revision 01

The decision chain declares the vector (2, 3, 3, 3, 1). In the names of §3.1
that is `witnessed_log`, `public_binary`, `pre_deployment`,
`deterministic_replay` and `dynamic_testing`.

- **Table 1 gives L2** (code 3). L1b holds and the bundle is public, but L3
  needs `public_source`, which is 4, and the chain declares 3 (§3.2, Table 1).
  Under revision 00 the same vector derived L4 by a record-layer route;
  revision 01 removed it, so that Table 1 is strictly monotonic (§3.2, the
  note under Table 2). That note counts 4 vectors at L4 and 16 at
  deterministic replay over the 1,200 possible vectors. The test suite sweeps
  all 1,200 and finds the same two counts, and no vector in both sets.
- **Table 2 gives record-replay tier 2**, deterministic replay: a witnessed
  log, a public bundle, a disclosure timing of 3 and a replay of 3. Tier 3
  would need `verification_rigor` 4, `formal_impl_proof` (§3.2, Table 2). The
  draft calls a record-replay tier of 2 or more an unambiguous signal of
  mechanical falsifiability (§3.2).
- **The basis stays `self_asserted`.** With `--chain`, the replay verifies
  `refval_reproducibility`. L2 and record-replay tier 2 also read
  `log_assurance`, `artifact_visibility` and `disclosure_timing`, which the
  Evaluator does not check. Every tier above 0 reads `log_assurance` and
  `artifact_visibility`, so in this version no component as a whole can read
  `mechanically_verified`.

The engine and the verifier declare `log_assurance` 0, so both stay at L0 and
record-replay tier 0. The Claimant states that its roots are anchored in
Bitcoin with OpenTimestamps, and [`tmif/anchor/`](tmif/anchor/README.md) holds
the proof and a checker for the 501-row root. That check is a separate step,
and it is not part of this tool.

### A tier is per component, and no node is attested

The tiers above are per component. The decision chain derives L2 and
record-replay tier 2. The engine and the verifier derive L0. The Evaluator
derives no tier for the system as a whole.

None of the three components is attested: this endorsement carries no Evidence
and no attested channels, and it declares `total_tcb_node_count` 3. §5.1 item
3 says that when any TCB node is unattested a Verifier MUST set
`all_tcb_nodes_attested` to false, and that effective transparency for a data
path through such a node drops to L0. So if that item applies to a
software-only endorsement like this one, a full Verifier must treat data paths
through all three components as L0, whatever tiers their vectors derive.

Whether it applies is an open question with the draft's authors, raised on 17
December 2026: [issue 5 on the draft's
repository](https://github.com/AMathur20/draft-laurie-rats-tmif/issues/5). The
item opens with the case where plaintext user data crosses several nodes, and
its examples are a TEE host with an accelerator and a composite subsystem with
nested components. The Evaluator does not decide the question. It lists node
attestation under `not_checked`, and a signed result leaves out
`effective_guardrail_tier`. Leaving the count out would not change the
reading. The same item says: *"If total_tcb_node_count is omitted on a
multi-node or nested endorsement, disagrees with the recursive TCB node count,
or if any TCB node (including any recursive submodule) is omitted, unattested,
or reachable over an unattested link, the Verifier MUST set
all_tcb_nodes_attested = false"*.

### What sequence 5 changed

Sequence 5 keeps sequence 4's components, vectors, roots and claims. It
writes every digest in revision 01's form (§4.3.1), spells the role
`application_logic` (§4.2.2), and declares `record_bundle_redacted` for the
decision chain (§3.1.1). Its `supersedes` names the SHA-256 of the
sequence-4 `.jws`, the rule sequence 4 followed for its predecessor
(§4.3.1). It adds `total_tcb_node_count` (3) and, per component, the
`derived_tier` and `record_replay_tier` that the Evaluator derives. It has a
new `endorsement_id`.

## Replays by others

On 15 December 2026 Staford Titus (AMEP) replayed the public decision chain
with his own reader. By his account, he wrote it from the prose leaf rule in
[`tmif/vectors/README.md`](tmif/vectors/README.md), without opening our
Evaluator or the anchor checker. He re-derived both record roots that the
Claimant names:

| Rows | Root he re-derived | Redacted rows |
|---|---|---|
| The first 501 | `0bba0792bf9f71caa815d0c42daf27f45baf07ef9749523be666f103a7f1bcb4` | 52 |
| All 3,996 | `6b2b6692ea60b24f6b7da46a7a40314500f61d299a815c428d7b4d1ffd5d6014` | 199 |

His script and his figures are in [his comment on issue
48](https://github.com/CodeTonight-SA/grasp/issues/48#issuecomment-7720207787).
A comment can change, so the inputs and the script are pinned here by SHA-256,
as he posted them:

| What | SHA-256 | From |
|---|---|---|
| `idr-public.jsonl`, 3,996 rows | `a10d0fdd13775281c5664f23383229f9b0e6ee61fb248062e662792f3541ebff` | `grip-decision-chain` at commit `14757966e044e824fc22b786ee239f9f67e6cb86` (see the note below) |
| The 501 leaf hashes | `e68ba64e257bd385a38bfb6231224f443c0ec523f2cc6980d4f633180b648a9a` | this repository at commit `78872c3`, `docs/tmif/anchor/decision-chain-501-2026-07-06.leaf-hashes.txt` |
| `replay_roots.py`, his script | `df860debc04e5fc5c697d0ea2ffe6823333f420d0251a58420b0a255435ecbe5` | his comment |

The decision-chain repository's git history was restarted on 17 December 2026,
so GitHub no longer serves the commit `14757966`. The file did not change: the
same bytes, with the SHA-256 above, are at commit
`5cea00a3d495b961e0c82a923d666f310c5ce4b7` (checked on 17 December 2026). The
signed Claimant names the old commit in its `component_version` text. The
Evaluator checks that this text is a string and repeats it, and no tier and no
root depends on it.

We ran his script from a clean folder on those inputs and got the same four
lines as he did:

```text
rows 3996
root over 501: 0bba0792bf9f71caa815d0c42daf27f45baf07ef9749523be666f103a7f1bcb4  (redacted rows: 52)
root over 3996: 6b2b6692ea60b24f6b7da46a7a40314500f61d299a815c428d7b4d1ffd5d6014  (redacted rows: 199)
leaf-hash file: 501 lines, 0 differ from the derived leaves
```

This is the first replay of the real log that anyone outside CodeTonight has
reported to us. It shows that the roots re-derive from the published rows and
the published leaf rule. It does not check the OpenTimestamps proofs or the
Bitcoin blocks. So it supports `refval_reproducibility`, and it says nothing
about `log_assurance`.

## Falsifier

This positioning is wrong — and this document gets re-examined — if TMIF
(or a successor) begins producing tamper-evident agent-runtime records
itself: that would make it a competing engine, not a declaration format.
The Claimant, sequence 5, expires `2027-03-17`; revision 01 of both drafts
expires 18 June 2027, as the header of each states. Stale declarations are worse than none — if you are
reading this after expiry and no refreshed `.jws` exists, treat the
declaration (not the engine) as lapsed.

A signed result with any status but `incomplete`, or one that verifies under
the key of the endorsement it names, shows that [Sign the
result](#sign-the-result) is wrong.
