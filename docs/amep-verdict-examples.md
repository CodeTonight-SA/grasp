# Two AMEP verdicts as worked examples

This page keeps two signed verdicts from another project, AMEP, as worked
examples. It shows how to check them with a stand-alone tool,
[`tools/grasp-amep-verdict-check`](../tools/grasp-amep-verdict-check)
(Apache-2.0), what that check shows, and what it does not show.

Both verdicts carry the same label, which this page explains below:

```text
example, not an anchor: signature valid under a published test key, so the signer is not identified; packet and key set bound; verdict not re-derived
```

This page makes neither verdict the root of a GRASP record, and it adds no
kind of root to GRASP.

## Where they come from

Staford Titus (AMEP) posted both cases on
[issue 48](https://github.com/CodeTonight-SA/grasp/issues/48), as possible
roots for a GRASP record. He posted d1 in
[one comment](https://github.com/CodeTonight-SA/grasp/issues/48#issuecomment-7720344688)
and d2 in [a later one](https://github.com/CodeTonight-SA/grasp/issues/48#issuecomment-7743588452).
With each case he posted the SHA-256 of its files and the output of a check
of his own. With d1 he also posted that check and the limits of what it
shows. We answered on 17 December 2026
([our answer](https://github.com/CodeTonight-SA/grasp/issues/48#issuecomment-7805368386)).
That answer promised these two cases as labelled examples in our
documentation, and the check as a function with tests, including the
opposite-verdict control. This page, the tool and
[`tests/test_amep_verdict_check.py`](../tests/test_amep_verdict_check.py) are
that promise.

## What d1 and d2 are

AMEP is a protocol for evidence about what an AI agent was allowed to do and
what it did. Each of these two cases has four files:

| File | What it holds |
|---|---|
| `packet.json` | the evidence about one action: the mandate and the records of what happened, each record with a `proof` field |
| `keys.json` | the public keys of the parties to that evidence |
| `reviewer-key.json` | the public key of the reviewer who signs the verdict |
| `verdict.dsse.json` | the verdict: a signed statement, in a DSSE envelope, that names the packet, the key set and an outcome |

As Staford Titus describes them, both cases are synthetic and signed with test
keys:

- **d1, an approved purchase.** A consumer's agent pays a EUR 900.00 utility
  bill. That is above her EUR 200.00 limit for one payment, so she approves
  that payee and amount with a passkey, and the bank that made the payment
  signs what it paid. The verdict says `preserved`, with no blame and no gaps.
- **d2, a purchase outside the mandate.** The same consumer and mandate, but
  the agent pays an electronics store when the mandate allows only the
  grocer. The verdict says `violated` (invariant I2), with the blame on the
  agent.

## Where the files are

Both cases are in AMEP's repository at commit
`962f932e262a8418c4d182b704f5733bdc830919`, under
[`interop/payment-dispute/`](https://github.com/stafordtituss/amep/tree/962f932e262a8418c4d182b704f5733bdc830919/interop/payment-dispute).
The two key files are shared by both cases, so the eight files are six
distinct files.

| Case | File | Path under `interop/payment-dispute/` | SHA-256 |
|---|---|---|---|
| d1 | `packet.json` | `cases/d1-approved-purchase/packet.json` | `4dc2bbe41066c94256b7feb8b971ebedbacdf095456a200142b6a19b86f04487` |
| d1 | `verdict.dsse.json` | `cases/d1-approved-purchase/verdict.dsse.json` | `c496d48d373403a51da280753fec6264a51976c5d5b073fdec5ed92b43dbe439` |
| d1 | `keys.json` | `keys.json` | `024c7ce41f343517b3440c86826670685c76066f2833680a5bd9d30f82d0b33a` |
| d1 | `reviewer-key.json` | `reviewer-key.json` | `35e34a60828055bdd0202dafa8709da46cba1ecf7f3b5be0bfde3765e8016019` |
| d2 | `packet.json` | `cases/d2-off-intent-purchase/packet.json` | `4539047c5d027193c749f0f633548d75fcb2def28a87d84d14c472b0ae559530` |
| d2 | `verdict.dsse.json` | `cases/d2-off-intent-purchase/verdict.dsse.json` | `f00a5037f34cfdb164737c92241e11252e558380dc096412f09ee7a4cf8fae8b` |
| d2 | `keys.json` | `keys.json` | `024c7ce41f343517b3440c86826670685c76066f2833680a5bd9d30f82d0b33a` |
| d2 | `reviewer-key.json` | `reviewer-key.json` | `35e34a60828055bdd0202dafa8709da46cba1ecf7f3b5be0bfde3765e8016019` |

We computed these digests on 17 December 2026 from our copies of his files.
All eight equal the digests in his two comments, and our clone of his
repository at that commit holds the same six files.

No AMEP file is copied into this repository. This page points to his files and
pins them by digest. His README at that commit says that AMEP's code, schemas
and vectors are under the Apache License 2.0, and its specification text under
the Community Specification License 1.0. The tool is ours: it is not part of
AMEP, it is not an AMEP verifier, and it makes no claim of conformance to
AMEP.

## Check them yourself

You need Python 3 and the `cryptography` package (`pip install cryptography`).
We ran the tool with Python 3.15.2 and `cryptography` 51.0.1. In an empty
folder, fetch his files at the pinned commit, compare their digests with the
table above (use `sha256sum` where there is no `shasum`), and run the tool on
each case. `GRASP` below stands for the path of your checkout of this
repository:

```sh
git clone https://github.com/stafordtituss/amep.git amep
git -C amep checkout 962f932e262a8418c4d182b704f5733bdc830919
mkdir d1 d2
cp amep/interop/payment-dispute/keys.json amep/interop/payment-dispute/reviewer-key.json d1/
cp amep/interop/payment-dispute/keys.json amep/interop/payment-dispute/reviewer-key.json d2/
cp amep/interop/payment-dispute/cases/d1-approved-purchase/packet.json amep/interop/payment-dispute/cases/d1-approved-purchase/verdict.dsse.json d1/
cp amep/interop/payment-dispute/cases/d2-off-intent-purchase/packet.json amep/interop/payment-dispute/cases/d2-off-intent-purchase/verdict.dsse.json d2/
shasum -a 256 d1/* d2/*        # compare with the table above
python3 "$GRASP/tools/grasp-amep-verdict-check" d1
python3 "$GRASP/tools/grasp-amep-verdict-check" d2
```

Add `--json` for one JSON object instead of lines. The tool exits 0 when checks
1 and 2 pass, 1 when either fails, and 2 when it cannot use the input, with
one line on stderr.

The tool reads the four files as data. It runs no AMEP code, imports no GRASP
code and uses no network.

## What the tool checks

- **0, the root id.** `amep:sha256:` followed by the SHA-256 of the DSSE
  payload, which is the exact bytes of the signed statement. This is the id
  that Staford Titus proposed. It names the statement, not who signed it, so
  the same statement has the same id under any key.
- **1, the signature.** Every signature in the envelope must be a valid
  Ed25519 signature over the DSSE pre-authentication encoding, under the key
  that `reviewer-key.json` gives for its key id. The tool reads a signature
  written in base64 or as 128 hex characters. An envelope with no signature
  fails.
- **2, the binding.** The statement must name this packet in
  `predicate.packet.sha256`, by the SHA-256 of the bytes of `packet.json`, and
  this key set in `predicate.keyset.sha256`, by the SHA-256 of `keys.json` in
  RFC 8785 form. The tool writes that form itself, for the JSON values it
  meets. It refuses a key set with a number that has a fraction or an
  exponent, or an integer beyond 2^53 - 1, because those need the full
  RFC 8785 number rule, which it does not carry.

It also reports whether the payload is itself in RFC 8785 form. That report
does not change the exit code.

It refuses a JSON object that holds one member name twice, in any of the three
JSON files or in the statement, because two readers could take different
values from it.

## The output for each case

d1:

```text
0 root id: amep:sha256:f7676e030d0cbfb1ed00c7b184ee18e777d4f876176abd60b3e1082973ce91d9
1 signature: ok (keyid dispute-reviewer, Ed25519 over the DSSE pre-authentication encoding)
2 binding, packet: ok (4dc2bbe41066c94256b7feb8b971ebedbacdf095456a200142b6a19b86f04487)
2 binding, key set: ok (e1300f8b424854c0872967f5f8ad29cc7ea4dd16077b19431b06857f8ea346f8)
payload is in RFC 8785 form: True
checks 1 and 2: pass
not checked: that the verdict follows from the packet (that needs an AMEP verifier); who holds the signing key; whether the key is a published test key
reading: a pass shows that these bytes were signed with the key that reviewer-key.json gives, and that the statement names this packet and this key set. It does not show who holds that key, and it does not show that the verdict is right.
```

d2:

```text
0 root id: amep:sha256:d036106987de33aa0a456d9660083b9cc601745a2c7b70a3f97b36f73ea7b006
1 signature: ok (keyid dispute-reviewer, Ed25519 over the DSSE pre-authentication encoding)
2 binding, packet: ok (4539047c5d027193c749f0f633548d75fcb2def28a87d84d14c472b0ae559530)
2 binding, key set: ok (e1300f8b424854c0872967f5f8ad29cc7ea4dd16077b19431b06857f8ea346f8)
payload is in RFC 8785 form: True
checks 1 and 2: pass
not checked: that the verdict follows from the packet (that needs an AMEP verifier); who holds the signing key; whether the key is a published test key
reading: a pass shows that these bytes were signed with the key that reviewer-key.json gives, and that the statement names this packet and this key set. It does not show who holds that key, and it does not show that the verdict is right.
```

The first five lines of each are the lines in our answer on the issue. The
tool does not print the verdict, so that its output cannot be read as a
judgement on it.

With one byte of either `packet.json` changed in a copy, the packet binding
fails and the tool exits 1. For d1 we changed the amount from 900.00 to
990.00, as Staford Titus did in his own check. For d2 we changed one digit.

## The label, part by part

```text
example, not an anchor: signature valid under a published test key, so the signer is not identified; packet and key set bound; verdict not re-derived
```

- **Signature valid under a published test key, so the signer is not
  identified.** Check 1 passes. But AMEP's own source derives its test keys
  from a public label and the key id, as our answer on the issue sets out. We
  derived the reviewer key that way and got the published key, for d1 and for
  d2. So anyone can sign with it, and the signature says nothing about who
  signed. The tool does not test for this, and it lists it as not checked.
- **Packet and key set bound.** Check 2 passes: the statement names these
  exact bytes.
- **Verdict not re-derived.** We have not run Staford Titus's check 3, which
  re-runs an AMEP verifier and rebuilds the statement byte for byte. We have
  no AMEP verifier. So, on our side, "the verdict follows from the packet"
  rests on his two verifiers, which have one author, as he says himself.

The four evidence keys in `keys.json` derive from the same public label: we
derived each from its key id and got the published key, for the one key set
that d1 and d2 share. So even check 3 would show only that the verdict
follows from bytes that anyone could have made. That is fine for examples, and
it is why d1 and d2 stay examples.

## The opposite-verdict control

We took the files of d1 and changed only the verdict, to the opposite one:
`violated`, invariant I2, with the blame on the agent. We kept the packet and
key set digests and signed the new statement with the published test key. The
tool passes it exactly as it passes the real d1: signature ok, both bindings
ok, exit 0. Only the root id differs. With the root id masked, the two outputs
are the same, in plain form and in JSON. We did the same for d2 with a false
`preserved`, for a payment that broke the mandate, and got the same result. We
first ran this control with the check posted in our answer, and ran it again
with this tool on 17 December 2026.

So under a published test key, checks 1 and 2 cannot tell a verdict from its
opposite. That bears out the first limit that Staford Titus named himself.

The forged files are controls, not records. They are not published, and nor
are their digests or root ids. The tests repeat the control on synthetic
files, in `test_the_opposite_verdict_passes_the_same_checks`.

## What is not checked

- That the verdict follows from the packet. That needs an AMEP verifier.
- Who holds the signing key.
- Whether the key is a published test key. For d1 and d2 we checked this
  separately, as described above. The tool does not.
- The signatures inside the packet. The tool reads `packet.json` only as bytes
  to hash.
- Any other field of the statement, such as the in-toto `subject`, `_type` and
  `predicateType`. The tool reads only `predicate.packet.sha256` and
  `predicate.keyset.sha256`.
- Whether the action was good. As Staford Titus says, even a root that passes
  check 3 says only that the verdict follows from these bytes.

## What a verdict root would need before it could count as an anchor

Our answer on the issue sets the bar: "A verdict root could count as an
anchor only under a stated policy that requires check 3 and keys bound out of
band to a named party that is neither the agent nor its operator."

Today GRASP admits a root id by its prefix, which is a check of the id's form
and not of the evidence behind it. The threat model says so under
[What it does not prove](THREAT-MODEL.md#what-it-does-not-prove). Our answer
withdrew the proposal of a `verdict:` prefix for that reason: a new prefix
would add one more declared spelling, not one more check.

Two things would let a root say more than "example": a case signed with a
reviewer key that is not a test key and is bound out of band to a named
reviewer, or a run of a verifier written by someone else. We asked Staford
Titus for either in
[our answer](https://github.com/CodeTonight-SA/grasp/issues/48#issuecomment-7805368386)
of 17 December 2026. Neither would by itself make a root an anchor. Each would
be an input to the policy check above.
