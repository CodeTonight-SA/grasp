#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 CodeTonight (Pty) Ltd
"""Write, or check, the TMIF record-replay vectors in this folder.

    python3 docs/tmif/vectors/generate.py            # write the files
    python3 docs/tmif/vectors/generate.py --check    # exit 1 if a file on disk differs

Everything here is synthetic. The signing key protects nothing: its Ed25519
seed is the SHA-256 of the ASCII label in ``SEED_LABEL``, so anyone can derive
it. Ed25519 signatures are deterministic, so a second run writes the same
bytes.

The expected results in ``expected.json`` are stated by hand in ``TIERS`` and
``CASES`` below, from the rules of draft-laurie-rats-tmif-01. They are not
copied from the Evaluator's output. ``tests/test_tmif_evaluate.py`` runs the
Evaluator against them, and re-derives the roots with a reader of its own.

The endorsements use the encoding of revision 01: each digest entry has
``alg`` -16 (SHA-256 in the IANA COSE Algorithms registry) and ``val`` in
unpadded base64url (section 4.3.1), and the role is spelled
``application_logic`` (section 4.2.2). ``expected.json`` gives the roots in
hexadecimal, for a reader to compare before encoding.

Needs Python and ``cryptography``. README.md in this folder states the leaf
rule in prose, for a reader written without this code.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
SEED_LABEL = b"grasp-tmif-vectors test-only key v1 -- protects nothing"
KID = "grasp-tmif-vectors-test-only"
NOW = "2026-12-12T12:00:00Z"
NOW_AFTER_EXPIRY = "2027-06-01T00:00:00Z"
PREFIXES = "3,5"
DIMENSIONS = (
    "log_assurance",
    "artifact_visibility",
    "disclosure_timing",
    "refval_reproducibility",
    "verification_rigor",
)

ROWS = [
    {"seq": 0, "kind": "decision", "body": "synthetic record zero"},
    {"seq": 1, "kind": "belief", "body": "synthetic record one"},
    {"seq": 2, "kind": "decision", "body": "synthetic record two, later redacted"},
    {"seq": 3, "kind": "claim", "body": "synthetic record three"},
    {"seq": 4, "kind": "decision", "body": "synthetic record four, later redacted"},
]
REDACTED = (2, 4)
REMOVED = 3


# ---------------------------------------------------------------------------
# The leaf rule and the RFC 6962 tree, as README.md states them
# ---------------------------------------------------------------------------

def row_bytes(row: dict) -> bytes:
    return json.dumps(row, separators=(",", ":"), sort_keys=True).encode("utf-8")


def leaf_of(line: bytes) -> bytes:
    try:
        obj = json.loads(line)
    except ValueError:
        obj = None
    claimed = obj.get("leaf_sha256") if isinstance(obj, dict) else None
    if isinstance(claimed, str) and len(claimed) == 64 and all(c in "0123456789abcdefABCDEF" for c in claimed):
        return bytes.fromhex(claimed)
    return hashlib.sha256(b"\x00" + line).digest()


def tree_hash(leaves: list[bytes]) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return hashlib.sha256(b"\x01" + tree_hash(leaves[:k]) + tree_hash(leaves[k:])).digest()


def chain_file(lines: list[bytes]) -> bytes:
    return b"\n".join(lines) + b"\n"


# ---------------------------------------------------------------------------
# The four chains
# ---------------------------------------------------------------------------

FULL = [row_bytes(row) for row in ROWS]


def redacted_line(index: int, leaf_hex: str) -> bytes:
    return row_bytes({"seq": index, "redacted": True, "leaf_sha256": leaf_hex})


REDACTED_LINES = [
    redacted_line(i, leaf_of(line).hex()) if i in REDACTED else line
    for i, line in enumerate(FULL)
]


def altered(leaf_hex: str) -> str:
    return ("1" if leaf_hex[0] == "0" else "0") + leaf_hex[1:]


ALTERED_LINES = list(REDACTED_LINES)
ALTERED_LINES[2] = redacted_line(2, altered(leaf_of(FULL[2]).hex()))
REMOVED_LINES = [line for i, line in enumerate(FULL) if i != REMOVED]

LEAVES = [leaf_of(line) for line in FULL]
ROOT_AT_3 = tree_hash(LEAVES[:3]).hex()
ROOT_AT_5 = tree_hash(LEAVES[:5]).hex()


# ---------------------------------------------------------------------------
# The key and the signed endorsements
# ---------------------------------------------------------------------------

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(SEED_LABEL).digest())
PUBLIC = KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
JWK = {"kty": "OKP", "crv": "Ed25519", "x": b64url(PUBLIC), "kid": KID, "use": "sig", "alg": "EdDSA"}


def root_entry(root_hex: str) -> dict:
    """A digest entry in the form of section 4.3.1: alg -16 is SHA-256, and val
    is the raw digest in unpadded base64url."""
    return {"alg": -16, "val": b64url(bytes.fromhex(root_hex)), "measurement_source": "runtime_record_root"}


def endorsement(rigor: int, redacted: bool = False) -> dict:
    vector = {
        "log_assurance": 2,
        "artifact_visibility": 3,
        "disclosure_timing": 3,
        "refval_reproducibility": 3,
        "verification_rigor": rigor,
    }
    if redacted:
        # Section 3.1.1: an Endorser publishing a hash-preserving redacted
        # bundle MUST set record_bundle_redacted.
        vector["record_bundle_redacted"] = True
    return {
        "tmif_version": "0.3.0",
        "system_identifier": "urn:example:system:tmif-record-replay-vectors",
        "system_version": "1.0.0",
        "issued_at": "2026-12-12T00:00:00Z",
        "valid_until": "2027-03-12T00:00:00Z",
        "sequence_number": 1,
        "components": [
            {
                "component_identifier": "urn:example:component:synthetic-record-chain",
                "component_version": f"chain-{'redacted' if redacted else 'full'}.jsonl @ 5 rows",
                "component_role": "application_logic",
                "transparency_vector": vector,
                "reference_measurements": [root_entry(ROOT_AT_3), root_entry(ROOT_AT_5)],
            }
        ],
    }


def signed(doc: dict) -> tuple[bytes, bytes]:
    payload = json.dumps(doc, indent=2).encode("utf-8") + b"\n"
    header = json.dumps({"alg": "EdDSA", "typ": "JOSE", "kid": KID}, separators=(",", ":")).encode("utf-8")
    signing_input = f"{b64url(header)}.{b64url(payload)}".encode("ascii")
    return payload, signing_input + b"." + b64url(KEY.sign(signing_input)).encode("ascii") + b"\n"


def broken_signature(jws: bytes) -> bytes:
    """The same header and payload under a signature that cannot verify."""
    head, _, signature = jws.strip().rpartition(b".")
    raw = bytearray(base64.urlsafe_b64decode(signature + b"=" * (-len(signature) % 4)))
    raw[0] ^= 0x01
    return head + b"." + b64url(bytes(raw)).encode("ascii") + b"\n"


# ---------------------------------------------------------------------------
# Expected results, stated by hand
# ---------------------------------------------------------------------------

def basis(**overrides: str) -> dict:
    out = {dim: "self_asserted" for dim in DIMENSIONS}
    out.update(overrides)
    return out


REPLAYED = basis(refval_reproducibility="mechanically_verified")
DECLARED = basis()
NOT_APPRAISED = {dim: "not_appraised" for dim in DIMENSIONS}

# For each declared rigor: (Table 1 code, its name, the dimensions it reads,
# Table 2 code, the dimensions that reads), stated by hand from section 3.2.
# The vector (2, 3, 3, 3, rigor) meets L2 by public_binary; L3 needs
# public_source, so the tier stops at L2 and reads log_assurance and
# artifact_visibility. Table 2 gives deterministic replay (2), which reads the
# first four dimensions; a declared formal_impl_proof (4) lifts it to 3, which
# reads all five. No tier is derived from an out-of-range vector.
TIERS = {
    1: (3, "L2", list(DIMENSIONS[:2]), 2, list(DIMENSIONS[:4])),
    4: (3, "L2", list(DIMENSIONS[:2]), 3, list(DIMENSIONS)),
    5: (None, None, None, None, None),
}


def case(name, why, rigor, *, redacted=False, chain=None, jws=None, now=NOW, exit_code,
         component_basis, per_dimension, roots):
    stem = f"endorsement-rigor-{rigor}" + ("-redacted" if redacted else "")
    tier, tier_name, reads, replay_tier, replay_reads = TIERS[rigor]
    return {
        "case": name,
        "why": why,
        "endorsement": f"{stem}.json",
        "jws": jws or f"{stem}.jws",
        "chain": chain,
        "prefixes": PREFIXES if chain else None,
        "now": now,
        "expect": {
            "exit": exit_code,
            "verdict": "pass" if exit_code == 0 else "fail",
            "derived_tier": tier,
            "derived_tier_name": tier_name,
            "tier_dimensions": reads,
            "record_replay_tier": replay_tier,
            "record_replay_tier_dimensions": replay_reads,
            "record_bundle_redacted": True if redacted else None,
            "verification_basis_by_dimension": per_dimension,
            "verification_basis": component_basis,
            "root_status": roots,
        },
    }


MATCHED = ["matched", "matched"]
UNMATCHED = ["unmatched", "unmatched"]
NOT_RUN = ["not_checked", "not_checked"]

CASES = [
    case("baseline", "Both roots re-derive. The replay is verified; the tiers still rest on declared values.",
         1, chain="chain-full.jsonl", exit_code=0,
         component_basis="self_asserted", per_dimension=REPLAYED, roots=MATCHED),
    case("rigor_4", "The declared-rigor case. A typed rigor of 4 lifts the record-replay tier to 3; "
         "nothing checked a proof.",
         4, chain="chain-full.jsonl", exit_code=0,
         component_basis="self_asserted", per_dimension=REPLAYED, roots=MATCHED),
    case("baseline_no_chain", "No chain given, so nothing is replayed and every dimension is declared.",
         1, exit_code=0,
         component_basis="self_asserted", per_dimension=DECLARED, roots=NOT_RUN),
    case("rigor_4_no_chain", "As above, with the declared rigor of 4.",
         4, exit_code=0,
         component_basis="self_asserted", per_dimension=DECLARED, roots=NOT_RUN),
    case("baseline_root_mismatch", "An altered leaf_sha256 changes both roots, so the appraisal fails.",
         1, chain="chain-altered-leaf.jsonl", exit_code=1,
         component_basis="not_appraised", per_dimension=NOT_APPRAISED, roots=UNMATCHED),
    case("rigor_4_root_mismatch", "As above, with the declared rigor of 4.",
         4, chain="chain-altered-leaf.jsonl", exit_code=1,
         component_basis="not_appraised", per_dimension=NOT_APPRAISED, roots=UNMATCHED),
    case("bad_signature", "The roots re-derive, but the signature fails, so no basis is reported.",
         4, chain="chain-full.jsonl", jws="endorsement-rigor-4.bad-signature.jws", exit_code=1,
         component_basis="not_appraised", per_dimension=NOT_APPRAISED, roots=MATCHED),
    case("expired", "The roots re-derive, but the endorsement has expired, so no basis is reported.",
         4, chain="chain-full.jsonl", now=NOW_AFTER_EXPIRY, exit_code=1,
         component_basis="not_appraised", per_dimension=NOT_APPRAISED, roots=MATCHED),
    case("invalid_rigor", "A rigor of 5 is out of range, so no tier is derived and no basis is reported.",
         5, chain="chain-full.jsonl", exit_code=1,
         component_basis="not_appraised", per_dimension=NOT_APPRAISED, roots=MATCHED),
    case("redacted_bundle", "Two rows are redacted and keep leaf_sha256. Both roots re-derive unchanged, "
         "and the endorsement declares record_bundle_redacted (section 3.1.1).",
         1, redacted=True, chain="chain-redacted.jsonl", exit_code=0,
         component_basis="self_asserted", per_dimension=REPLAYED, roots=MATCHED),
    case("row_removed", "One row is missing. The root over three rows holds; the root over five cannot be derived.",
         1, chain="chain-row-removed.jsonl", exit_code=1,
         component_basis="not_appraised", per_dimension=NOT_APPRAISED, roots=["matched", "unmatched"]),
]


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

def build() -> dict[str, bytes]:
    files = {
        "test-key.jwk.json": json.dumps(JWK, indent=2).encode("utf-8") + b"\n",
        "chain-full.jsonl": chain_file(FULL),
        "chain-redacted.jsonl": chain_file(REDACTED_LINES),
        "chain-altered-leaf.jsonl": chain_file(ALTERED_LINES),
        "chain-row-removed.jsonl": chain_file(REMOVED_LINES),
    }
    for rigor, redacted in ((1, False), (4, False), (5, False), (1, True)):
        stem = f"endorsement-rigor-{rigor}" + ("-redacted" if redacted else "")
        payload, jws = signed(endorsement(rigor, redacted))
        files[f"{stem}.json"] = payload
        files[f"{stem}.jws"] = jws
    files["endorsement-rigor-4.bad-signature.jws"] = broken_signature(files["endorsement-rigor-4.jws"])
    expected = {
        "draft": "draft-laurie-rats-tmif-01",
        "key": "test-key.jwk.json",
        "roots": {"3": ROOT_AT_3, "5": ROOT_AT_5},
        "cases": CASES,
    }
    files["expected.json"] = json.dumps(expected, indent=2).encode("utf-8") + b"\n"
    return files


def sums(files: dict[str, bytes]) -> bytes:
    """SHA256SUMS over the generated files, this script and README.md."""
    everything = dict(files)
    for name in ("generate.py", "README.md"):
        everything[name] = (HERE / name).read_bytes()
    lines = [f"{hashlib.sha256(data).hexdigest()}  {name}" for name, data in sorted(everything.items())]
    return ("\n".join(lines) + "\n").encode("ascii")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="write nothing; exit 1 if a file on disk differs")
    args = parser.parse_args(argv)

    files = build()
    files["SHA256SUMS"] = sums(files)
    if args.check:
        stale = [
            name for name, data in sorted(files.items())
            if not (HERE / name).is_file() or (HERE / name).read_bytes() != data
        ]
        for name in stale:
            print(f"differs: {name}", file=sys.stderr)
        return 1 if stale else 0
    for name, data in files.items():
        (HERE / name).write_bytes(data)
    print(f"wrote {len(files)} files to {HERE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
