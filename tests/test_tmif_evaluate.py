# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CodeTonight SA
"""Tests for ``tools/grasp-tmif-evaluate`` — a standalone TMIF endorsement
Verifier (draft-laurie-rats-tmif-01). The tool itself is Apache-2.0 (see its
own header and the README Licence section); these AGPL-3.0 tests exercise it
black-box, through ``subprocess``, parsing the single JSON appraisal on
stdout — no import of the tool's internals, so the test proves exactly what
a real Evaluator running the published command would see. The exceptions
are the last tests, which import the tool to sweep every vector.

Every synthetic fixture is signed with a throwaway Ed25519 key generated for
this module only — never a real GRASP signing key, never ``~/.grasp`` state.
The chain-replay fixtures cross-check their expected Merkle root against
``grasp.merkle.leaf_hash`` / ``node_hash`` (already covered by
``test_merkle.py``) rather than against this tool's own tree-reduction code,
so a bug shared between the two implementations would still be caught.

No network: the published-Claimant tests read ``docs/tmif/`` from disk, the
live sequence 5 and the superseded sequence 4, and every other test builds
its own local fixtures. ``--now`` is pinned in every case so nothing here
breaks when sequence 4 expires (2027-03-02) or sequence 5 does (2027-03-17).

The tool itself always requires the optional ``cryptography`` package — a
JWS/EdDSA verifier has no hermetic fallback the way GRASP's own HMAC-SHA256
signing core does — so, like ``test_signing.py``, this whole file is skipped
cleanly on a bare ``pip install -e .`` with no ``[pqc]`` extra, rather than
failing collection.
"""
from __future__ import annotations

import copy
import hashlib
import itertools
import json
import string
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "grasp-tmif-evaluate"
# The live Claimant is sequence 5, written for revision 01. Sequence 4,
# written for revision 00, is kept in docs/tmif/superseded/.
LIVE_JSON = ROOT / "docs" / "tmif" / "grasp-tmif-claimant.json"
LIVE_JWS = ROOT / "docs" / "tmif" / "grasp-tmif-claimant.jws"
SUPERSEDED_SEQ4_JSON = ROOT / "docs" / "tmif" / "superseded" / "grasp-tmif-claimant-seq4.json"
SUPERSEDED_SEQ4_JWS = ROOT / "docs" / "tmif" / "superseded" / "grasp-tmif-claimant-seq4.jws"
REAL_JWK = ROOT / "docs" / "tmif" / "claimant-public-key.jwk.json"

KID = "test-key-2026"
NOW = "2026-11-05T00:00:00Z"  # inside every synthetic doc's [issued_at, valid_until]


# ---------------------------------------------------------------------------
# Black-box invocation helpers
# ---------------------------------------------------------------------------

def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(TOOL), *args],
        capture_output=True, text=True, cwd=str(ROOT), timeout=60,
    )


def _appraise(*args: str) -> tuple[dict, int]:
    """Run the tool and parse its one JSON appraisal. Only for the 0/1-exit
    paths — an exit-2 usage/input error prints no JSON (see its own test)."""
    proc = _run(*args)
    assert proc.stdout, f"expected a JSON appraisal on stdout; stderr={proc.stderr!r}"
    return json.loads(proc.stdout), proc.returncode


# ---------------------------------------------------------------------------
# Synthetic-fixture signing helpers
# ---------------------------------------------------------------------------

def _b64url(data: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    import base64
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# The two digest-entry forms the tool reads: revision 01's (section 4.3.1: alg
# -16, val unpadded base64url) and the one sequence 4 of the Claimant uses,
# which revision 00 allowed and which needs the switch below.
COSE, TEXT_HEX = "cose_int_base64url", "text_name_hex"
ACCEPT = "--accept-revision-00-forms"


def _digest_entry(raw: bytes, form: str, **extra: str) -> dict:
    if form == COSE:
        return {"alg": -16, "val": _b64url(raw), **extra}
    return {"alg": "sha-256", "val": raw.hex(), **extra}


def _sign(doc: dict, key: Ed25519PrivateKey, kid: str) -> tuple[bytes, str]:
    """Returns (payload_bytes, compact_jws_text). ``payload_bytes`` is also
    the exact bytes a caller writes as the endorsement .json file, so check 1
    (JWS payload == file bytes) holds by construction unless a test
    deliberately breaks it."""
    payload_bytes = json.dumps(doc, indent=2).encode("utf-8") + b"\n"
    header = {"alg": "EdDSA", "typ": "JOSE", "kid": kid}
    header_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url(payload_bytes)
    signature = key.sign(f"{header_b64}.{payload_b64}".encode("ascii"))
    return payload_bytes, f"{header_b64}.{payload_b64}.{_b64url(signature)}"


def _write_endorsement(tmp_path: Path, stem: str, doc: dict, key: Ed25519PrivateKey, kid: str) -> tuple[Path, Path]:
    payload_bytes, jws_text = _sign(doc, key, kid)
    json_path = tmp_path / f"{stem}.json"
    jws_path = tmp_path / f"{stem}.jws"
    json_path.write_bytes(payload_bytes)
    jws_path.write_text(jws_text, encoding="utf-8")
    return json_path, jws_path


def _write_jwk(tmp_path: Path, name: str, jwk: dict) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(jwk), encoding="utf-8")
    return path


def _write_chain(tmp_path: Path, name: str, rows: list[str]) -> Path:
    path = tmp_path / name
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return path


@pytest.fixture(scope="module")
def keypair() -> tuple[Ed25519PrivateKey, dict]:
    key = Ed25519PrivateKey.generate()
    raw_pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64url(raw_pub), "kid": KID, "use": "sig", "alg": "EdDSA"}
    return key, jwk


@pytest.fixture
def jwk_path(tmp_path: Path, keypair: tuple[Ed25519PrivateKey, dict]) -> Path:
    _, jwk = keypair
    return _write_jwk(tmp_path, "key.jwk.json", jwk)


def _base_doc(**overrides) -> dict:
    """A minimal endorsement that, signed and left unmodified, passes every
    check. Each test mutates exactly one thing via ``overrides`` or by
    editing the returned dict before signing."""
    doc = {
        "tmif_version": "0.3.0",
        "system_identifier": "urn:test:system:tmif-evaluate",
        "system_version": "1.0.0",
        "issued_at": "2026-11-01T00:00:00Z",
        "valid_until": "2027-01-01T00:00:00Z",
        "sequence_number": 1,
        "components": [
            {
                "component_identifier": "urn:test:component:a",
                "component_version": "1.0.0",
                "component_role": "application_logic",
                "transparency_vector": {
                    "log_assurance": 1,
                    "artifact_visibility": 1,
                    "disclosure_timing": 0,
                    "refval_reproducibility": 0,
                    "verification_rigor": 0,
                },
            },
        ],
    }
    doc.update(copy.deepcopy(overrides))
    return doc


# ---------------------------------------------------------------------------
# 1. The published Claimant
# ---------------------------------------------------------------------------

def test_superseded_sequence_4_derives_l2_and_replay_tier_2_with_the_switch():
    """The superseded sequence 4 verifies end to end with the revision 00
    switch, because it was issued against revision 00. --now is pinned
    inside its validity window so this never breaks on 2027-03-02, when
    sequence 4 expires."""
    result, code = _appraise(
        str(SUPERSEDED_SEQ4_JSON), str(SUPERSEDED_SEQ4_JWS), "--jwk", str(REAL_JWK), "--now", "2026-12-15T00:00:00Z", ACCEPT,
    )
    assert code == 0
    assert result["verdict"] == "pass"
    assert result["signature"]["verified"] is True
    by_id = {c["component_identifier"]: c for c in result["components"]}
    # Grounded in the real document: grasp-engine/-verifier claim log_assurance 0
    # (L0, record-replay tier 0). The decision chain's (2, 3, 3, 3, 1) derives L2
    # under revision 01's Table 1, which needs public_source for L3, and
    # record-replay tier 2 under Table 2. The document states neither tier.
    engine = by_id["urn:codetonight:component:grasp-engine"]
    chain = by_id["urn:codetonight:component:grip-public-decision-chain"]
    assert (engine["derived_tier_name"], engine["record_replay_tier"]) == ("L0", 0)
    assert (chain["derived_tier"], chain["derived_tier_name"]) == (3, "L2")
    assert (chain["record_replay_tier"], chain["record_replay_tier_name"]) == (2, "deterministic_replay")
    assert all(c["stated_derived_tier"] is None for c in result["components"])
    assert all(c["stated_record_replay_tier"] is None for c in result["components"])


def test_superseded_sequence_4_without_a_chain_is_all_declared():
    """No --chain here (no network), so nothing is replayed: every dimension
    of every component is a declaration, and the appraisal says what the tool
    never checks."""
    result, _ = _appraise(
        str(SUPERSEDED_SEQ4_JSON), str(SUPERSEDED_SEQ4_JWS), "--jwk", str(REAL_JWK), "--now", "2026-12-15T00:00:00Z", ACCEPT,
    )
    assert {c["verification_basis"] for c in result["components"]} == {"self_asserted"}
    assert {
        b for c in result["components"] for b in c["verification_basis_by_dimension"].values()
    } == {"self_asserted"}
    assert result["tool_version"] == "0.3.0"
    assert "anchor_proofs" in result["not_checked"]
    reads = {c["component_identifier"]: c["tier_dimensions"] for c in result["components"]}
    assert reads["urn:codetonight:component:grasp-engine"] == []
    assert reads["urn:codetonight:component:grip-public-decision-chain"] == [_LG, _VIS]
    chain = result["components"][2]
    assert chain["record_replay_tier_dimensions"] == [_LG, _VIS, _TIM, _REP]
    assert chain["basis_dimensions"] == [_LG, _VIS, _TIM, _REP]


def test_superseded_sequence_4_passes_with_the_switch_and_says_so():
    """Sequence 4 predates revision 01: text-name hex digests and hyphenated
    roles, and no total_tcb_node_count. With the switch it passes, and the
    appraisal says that revision 00 forms were accepted, that a revision 01
    Verifier rejects the document, and that the node count is absent."""
    result, code = _appraise(
        str(SUPERSEDED_SEQ4_JSON), str(SUPERSEDED_SEQ4_JWS), "--jwk", str(REAL_JWK), "--now", "2026-12-15T00:00:00Z", ACCEPT,
    )
    assert code == 0
    assert result["revision_00_forms_accepted"] is True
    assert result["forms_read"] == {"digest_entries": [TEXT_HEX], "component_roles": ["hyphen"]}
    assert [entry["digest_form"] for entry in result["supersedes"]] == [TEXT_HEX]
    assert result["total_tcb_node_count"] == {"declared": None, "counted": 3, "status": "absent"}
    assert any("total_tcb_node_count is absent" in note for note in result["notes"])
    assert any(
        "Revision 00 forms were accepted" in note and "follows revision 01 rejects this document" in note
        for note in result["notes"]
    )


def test_superseded_sequence_4_fails_by_default_with_both_reasons():
    """Without the switch the tool follows revision 01, so sequence 4 fails:
    its roles break section 5.2 and its digest entries break sections 4.3 and
    4.3.1. forms_read still says what was read, and nothing was accepted."""
    result, code = _appraise(
        str(SUPERSEDED_SEQ4_JSON), str(SUPERSEDED_SEQ4_JWS), "--jwk", str(REAL_JWK), "--now", "2026-12-15T00:00:00Z",
    )
    assert (code, result["verdict"]) == (1, "fail")
    assert result["revision_00_forms_accepted"] is False
    assert result["forms_read"] == {"digest_entries": [TEXT_HEX], "component_roles": ["hyphen"]}
    role_reasons = [r for r in result["reasons"] if "'application-logic'" in r and "section 5.2" in r]
    digest_reasons = [r for r in result["reasons"] if "not a COSE integer" in r and "section 4.3.1" in r]
    assert (len(role_reasons), len(digest_reasons)) == (3, 3)
    assert all(ACCEPT in r for r in role_reasons + digest_reasons)
    assert {c["verification_basis"] for c in result["components"]} == {"not_appraised"}


def _appraise_live(*extra: str) -> tuple[dict, int]:
    """The live sequence 5 with the committed JWK, no switch, and --previous
    set to the superseded sequence 4. The clock is pinned inside sequence 5's
    validity, 2026-12-17T01:27:50Z to 2027-03-17T01:27:50Z."""
    return _appraise(
        str(LIVE_JSON), str(LIVE_JWS), "--jwk", str(REAL_JWK), "--previous", str(SUPERSEDED_SEQ4_JWS),
        "--now", "2026-12-18T00:00:00Z", *extra,
    )


def test_live_claimant_is_sequence_5_and_passes_by_default():
    """The signed sequence 5 passes with no switch, and it supersedes the
    signed sequence 4: a higher sequence number, and supersedes names the
    SHA-256 of sequence 4's JWS (section 4.3.1)."""
    result, code = _appraise_live()
    assert code == 0, result["reasons"]
    assert (result["verdict"], result["rollback"]) == ("pass", "ok")
    assert result["signature"] == {"verified": True, "kid": "grasp-tmif-claimant-2026"}
    assert result["freshness"]["issued_at"] == "2026-12-17T01:27:50Z"
    assert result["revision_00_forms_accepted"] is False


def test_live_claimant_reads_as_revision_01():
    """Sequence 5 uses only revision 01 forms, declares a node count that
    agrees with its three components, and states the tiers that the tool
    derives (section 3.2)."""
    result, _ = _appraise_live()
    assert result["forms_read"] == {"digest_entries": [COSE], "component_roles": ["underscore"]}
    assert result["total_tcb_node_count"] == {"declared": 3, "counted": 3, "status": "agrees"}
    tiers = [(c["derived_tier"], c["stated_derived_tier"], c["record_replay_tier"], c["stated_record_replay_tier"])
             for c in result["components"]]
    assert tiers == [(0, 0, 0, 0), (0, 0, 0, 0), (3, 3, 2, 2)]
    assert result["components"][2]["record_bundle_redacted"] is True


# The five dimensions, in vector order.
_LG, _VIS, _TIM, _REP, _RIG = (
    "log_assurance", "artifact_visibility", "disclosure_timing",
    "refval_reproducibility", "verification_rigor",
)
# (vector, tier, the dimensions that tier's Table 1 predicates read), stated by
# hand from revision 01's Table 1 (section 3.2): one row for each tier and for
# each branch of a tier. Revision 01 has no record route, so the last two rows,
# which revision 00 lifted to L4 and L5, stay at L2 and L3.
TIER_READ_CASES = [
    ((0, 0, 0, 0, 0), "L0", []),
    ((1, 1, 0, 0, 0), "L1a", [_LG, _VIS]),
    ((2, 1, 0, 0, 0), "L1b", [_LG, _VIS]),
    ((2, 3, 0, 0, 0), "L2", [_LG, _VIS]),
    ((2, 2, 0, 0, 2), "L2", [_LG, _VIS, _RIG]),
    ((2, 4, 3, 0, 0), "L3", [_LG, _VIS, _TIM]),
    ((2, 4, 3, 2, 0), "L4", [_LG, _VIS, _TIM, _REP]),
    ((2, 4, 3, 2, 4), "L5", [_LG, _VIS, _TIM, _REP, _RIG]),
    ((2, 3, 3, 3, 4), "L2", [_LG, _VIS]),
    ((2, 4, 3, 3, 0), "L3", [_LG, _VIS, _TIM]),
]


@pytest.mark.parametrize(
    "vector,tier_name,reads", TIER_READ_CASES,
    ids=[f"{tier}-{''.join(map(str, vector))}" for vector, tier, _ in TIER_READ_CASES],
)
def test_tier_dimensions_name_what_each_tier_reads(tmp_path, keypair, jwk_path, vector, tier_name, reads):
    """``verification_basis`` is the weakest basis among these dimensions. Each
    tier above L0 reads two that this tool cannot check, so a declaration alone
    never reads as verified."""
    key, _ = keypair
    doc = _base_doc()
    doc["components"][0]["transparency_vector"] = dict(zip((_LG, _VIS, _TIM, _REP, _RIG), vector))
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    comp = result["components"][0]
    assert code == 0
    assert comp["derived_tier_name"] == tier_name
    assert comp["tier_dimensions"] == reads
    assert comp["verification_basis"] == "self_asserted"


# (vector, whether the component names a runtime_record_root, the Table 2
# tier, the dimensions its predicates read), stated by hand from Table 2
# (section 3.2). Tier 1 is for a record-chain component whose root is logged,
# so the same vector without a root reads 0.
REPLAY_TIER_CASES = [
    ((0, 3, 3, 3, 1), True, 0, []),
    ((1, 1, 0, 0, 0), True, 1, [_LG, _VIS]),
    ((1, 1, 0, 0, 0), False, 0, []),
    ((1, 3, 3, 3, 1), True, 1, [_LG, _VIS]),
    ((2, 3, 3, 2, 1), True, 1, [_LG, _VIS]),
    ((2, 2, 3, 3, 4), True, 1, [_LG, _VIS]),
    ((2, 3, 3, 3, 1), True, 2, [_LG, _VIS, _TIM, _REP]),
    ((2, 4, 2, 3, 3), True, 2, [_LG, _VIS, _TIM, _REP]),
    ((2, 3, 3, 3, 4), True, 3, [_LG, _VIS, _TIM, _REP, _RIG]),
]


@pytest.mark.parametrize(
    "vector,names_root,tier,reads", REPLAY_TIER_CASES,
    ids=[f"rr{tier}-{''.join(map(str, v))}-{'root' if r else 'noroot'}" for v, r, tier, _ in REPLAY_TIER_CASES],
)
def test_record_replay_tier_follows_table_2(tmp_path, keypair, jwk_path, vector, names_root, tier, reads):
    """Table 2 (section 3.2), tiers 0 to 3, and the dimensions each one reads.
    ``verification_basis`` is the weakest basis across the dimensions of both
    tiers, so a declaration alone never reads as verified."""
    key, _ = keypair
    doc = _base_doc()
    comp_in = doc["components"][0]
    comp_in["transparency_vector"] = dict(zip((_LG, _VIS, _TIM, _REP, _RIG), vector))
    if vector[2] == 2:
        comp_in["transparency_vector"]["max_embargo_seconds"] = 7776000
    if names_root:
        comp_in["reference_measurements"] = [
            _digest_entry(b"\x11" * 32, COSE, measurement_source="runtime_record_root"),
        ]
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    comp = result["components"][0]
    assert code == 0, result["reasons"]
    assert comp["record_replay_tier"] == tier
    assert comp["record_replay_tier_dimensions"] == reads
    assert comp["verification_basis"] == "self_asserted"


def test_basis_covers_the_dimensions_of_both_tiers(tmp_path, keypair, jwk_path):
    """Section 3.3: the weakest basis is taken across every dimension that the
    tier AND the record-replay tier read. For (2, 3, 3, 3, 1), L2 reads two
    dimensions and record-replay tier 2 reads four."""
    key, _ = keypair
    doc = _base_doc()
    doc["components"][0]["transparency_vector"] = dict(zip((_LG, _VIS, _TIM, _REP, _RIG), (2, 3, 3, 3, 1)))
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    comp = result["components"][0]
    assert code == 0
    assert comp["tier_dimensions"] == [_LG, _VIS]
    assert comp["record_replay_tier_dimensions"] == [_LG, _VIS, _TIM, _REP]
    assert comp["basis_dimensions"] == [_LG, _VIS, _TIM, _REP]


def test_stated_record_replay_tier_that_disagrees_is_reported(tmp_path, keypair, jwk_path):
    """A stated record_replay_tier is a claim; the tool derives its own and
    never takes the claim's word (section 3.3)."""
    key, _ = keypair
    doc = _base_doc()
    doc["components"][0]["record_replay_tier"] = 2  # (1, 1, 0, 0, 0) with no root is tier 0
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    comp = result["components"][0]
    assert code == 1
    assert (comp["record_replay_tier"], comp["stated_record_replay_tier"]) == (0, 2)
    assert any("stated record_replay_tier 2 disagrees" in r for r in result["reasons"])


# ---------------------------------------------------------------------------
# 2-3. Signature (checks 1-2)
# ---------------------------------------------------------------------------

def test_flipped_payload_byte_fails_signature(tmp_path, keypair, jwk_path):
    key, _ = keypair
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _base_doc(), key, KID)
    header_b64, payload_b64, sig_b64 = jws_path.read_text(encoding="utf-8").split(".")
    chars = list(payload_b64)
    i = len(chars) // 2
    chars[i] = "A" if chars[i] != "A" else "B"
    flipped = tmp_path / "flipped.jws"
    flipped.write_text(f"{header_b64}.{''.join(chars)}.{sig_b64}", encoding="utf-8")

    result, code = _appraise(str(json_path), str(flipped), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 1
    assert result["verdict"] == "fail"
    assert result["signature"]["verified"] is False
    assert any("signature" in r.lower() for r in result["reasons"])


def test_wrong_key_fails(tmp_path, keypair, jwk_path):
    key, _ = keypair
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _base_doc(), key, KID)

    wrong_key = Ed25519PrivateKey.generate()
    wrong_pub = wrong_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    wrong_jwk_path = _write_jwk(tmp_path, "wrong.jwk.json", {"kty": "OKP", "crv": "Ed25519", "x": _b64url(wrong_pub), "kid": KID})

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(wrong_jwk_path), "--now", NOW)
    assert code == 1
    assert result["signature"]["verified"] is False
    assert any("does not verify" in r for r in result["reasons"])


# ---------------------------------------------------------------------------
# 4-5. Freshness (check 4)
# ---------------------------------------------------------------------------

def test_now_after_valid_until_fails(tmp_path, keypair, jwk_path):
    key, _ = keypair
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _base_doc(), key, KID)
    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", "2027-01-02T00:00:00Z")
    assert code == 1
    assert any("outside" in r for r in result["reasons"])


def test_issued_at_in_the_future_beyond_skew_fails(tmp_path, keypair, jwk_path):
    key, _ = keypair
    # issued_at is 2026-11-01T00:00:00Z; one hour earlier is far past the 300s skew.
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _base_doc(), key, KID)
    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", "2026-10-31T23:00:00Z")
    assert code == 1
    assert any("outside" in r for r in result["reasons"])


# ---------------------------------------------------------------------------
# 6-8. Anti-rollback (check 6)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("form", [COSE, TEXT_HEX])
def test_rollback_ok_passes(tmp_path, keypair, jwk_path, form):
    """Control: a correctly-superseding endorsement passes, proving the
    rollback mechanism accepts a genuinely valid chain, not just rejects bad
    ones, with supersedes in revision 01's form, or in revision 00's form
    with the switch."""
    key, _ = keypair
    _, prev_jws = _write_endorsement(tmp_path, "previous", _base_doc(sequence_number=1), key, KID)
    previous_digest = hashlib.sha256(prev_jws.read_bytes()).digest()
    current = _base_doc(sequence_number=2, supersedes=[_digest_entry(previous_digest, form)])
    cur_json, cur_jws = _write_endorsement(tmp_path, "current", current, key, KID)

    switch = [ACCEPT] if form == TEXT_HEX else []
    result, code = _appraise(
        str(cur_json), str(cur_jws), "--jwk", str(jwk_path), "--previous", str(prev_jws), "--now", NOW, *switch,
    )
    assert code == 0, result["reasons"]
    assert result["rollback"] == "ok"
    assert [entry["digest_form"] for entry in result["supersedes"]] == [form]


def test_rollback_sequence_not_greater_fails(tmp_path, keypair, jwk_path):
    key, _ = keypair
    _, prev_jws = _write_endorsement(tmp_path, "previous", _base_doc(sequence_number=1), key, KID)
    previous_digest = hashlib.sha256(prev_jws.read_bytes()).digest()
    current = _base_doc(sequence_number=1, supersedes=[_digest_entry(previous_digest, COSE)])
    cur_json, cur_jws = _write_endorsement(tmp_path, "current", current, key, KID)

    result, code = _appraise(
        str(cur_json), str(cur_jws), "--jwk", str(jwk_path), "--previous", str(prev_jws), "--now", NOW,
    )
    assert code == 1
    assert result["rollback"] == "fail"
    assert any("sequence_number" in r for r in result["reasons"])


def test_rollback_missing_supersedes_fails(tmp_path, keypair, jwk_path):
    key, _ = keypair
    _, prev_jws = _write_endorsement(tmp_path, "previous", _base_doc(sequence_number=1), key, KID)
    current = _base_doc(sequence_number=2, supersedes=[])
    cur_json, cur_jws = _write_endorsement(tmp_path, "current", current, key, KID)

    result, code = _appraise(
        str(cur_json), str(cur_jws), "--jwk", str(jwk_path), "--previous", str(prev_jws), "--now", NOW,
    )
    assert code == 1
    assert result["rollback"] == "fail"
    assert any("supersedes" in r for r in result["reasons"])


# ---------------------------------------------------------------------------
# 9. Transparency-vector range (check 7)
# ---------------------------------------------------------------------------

def test_out_of_range_vector_fails(tmp_path, keypair, jwk_path):
    key, _ = keypair
    doc = _base_doc()
    doc["components"][0]["transparency_vector"]["verification_rigor"] = 5  # max is 4
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 1
    assert any("verification_rigor" in r and "not an integer in" in r for r in result["reasons"])


# ---------------------------------------------------------------------------
# 10. max_embargo_seconds (check 8)
# ---------------------------------------------------------------------------

def test_max_embargo_seconds_required_when_embargoed(tmp_path, keypair, jwk_path):
    key, _ = keypair
    doc = _base_doc()
    doc["components"][0]["transparency_vector"]["disclosure_timing"] = 2  # embargoed_retrospective
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 1
    assert any("max_embargo_seconds" in r for r in result["reasons"])


# ---------------------------------------------------------------------------
# 11. A disagreeing stated derived_tier is reported, never trusted (check 9)
# ---------------------------------------------------------------------------

def test_disagreeing_derived_tier_is_reported(tmp_path, keypair, jwk_path):
    key, _ = keypair
    doc = _base_doc()
    # log_assurance=1, artifact_visibility=1, disclosure_timing=0, refval=0,
    # rigor=0 derives L1a (1) under Table 1; the document falsely states L4 (5).
    doc["components"][0]["derived_tier"] = 5
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 1
    comp = result["components"][0]
    assert comp["derived_tier"] == 1
    assert comp["derived_tier_name"] == "L1a"
    assert comp["stated_derived_tier"] == 5
    assert any("disagrees" in r for r in result["reasons"])


# ---------------------------------------------------------------------------
# 12. nonce >= 64 bits (check 5)
# ---------------------------------------------------------------------------

def test_nonce_too_short_fails(tmp_path, keypair, jwk_path):
    key, _ = keypair
    doc = _base_doc(nonce="ab")  # 2 hex chars = 8 bits
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 1
    assert any("nonce" in r and "64 bits" in r for r in result["reasons"])


# ---------------------------------------------------------------------------
# 13. Figure 3 required fields (check 3)
# ---------------------------------------------------------------------------

def test_missing_required_field_fails(tmp_path, keypair, jwk_path):
    key, _ = keypair
    doc = _base_doc()
    del doc["system_version"]
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 1
    assert any("system_version" in r and "missing required field" in r for r in result["reasons"])


# ---------------------------------------------------------------------------
# 14-15. Replay over a small synthetic chain (check 10)
# ---------------------------------------------------------------------------

def _build_chain_doc(tmp_path: Path, key: Ed25519PrivateKey, form: str = COSE) -> tuple[list[str], Path, Path]:
    """Five rows; row index 2 is "redacted" — its chain entry carries only
    leaf_sha256, the leaf hash of the original (unpublished) row. Expected
    roots are cross-checked against grasp.merkle, not this tool's own code.
    The two roots are written in the digest form ``form``."""
    from grasp.merkle import leaf_hash, node_hash

    plain_rows = [
        json.dumps({"i": 0, "body": "alpha"}),
        json.dumps({"i": 1, "body": "beta"}),
        json.dumps({"i": 2, "body": "gamma-private"}),
        json.dumps({"i": 3, "body": "delta"}),
        json.dumps({"i": 4, "body": "epsilon"}),
    ]
    redacted_leaf_hex = leaf_hash(plain_rows[2].encode("utf-8")).hex()
    published_rows = list(plain_rows)
    published_rows[2] = json.dumps({"i": 2, "redacted": True, "leaf_sha256": redacted_leaf_hex})

    leaves = [leaf_hash(r.encode("utf-8")) for r in plain_rows[:2]]
    leaves.append(bytes.fromhex(redacted_leaf_hex))
    leaves += [leaf_hash(r.encode("utf-8")) for r in plain_rows[3:5]]
    root_at_3 = node_hash(node_hash(leaves[0], leaves[1]), leaves[2])
    root_at_5 = node_hash(
        node_hash(node_hash(leaves[0], leaves[1]), node_hash(leaves[2], leaves[3])), leaves[4]
    )

    doc = _base_doc()
    doc["components"][0]["reference_measurements"] = [
        _digest_entry(root_at_3, form, measurement_source="runtime_record_root"),
        _digest_entry(root_at_5, form, measurement_source="runtime_record_root"),
    ]
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)
    return published_rows, json_path, jws_path


@pytest.mark.parametrize("form", [COSE, TEXT_HEX])
def test_chain_replay_matches_with_redacted_row(tmp_path, keypair, jwk_path, form):
    """Both digest forms re-derive, revision 00's with the switch, and the
    appraisal names the form it read (revision 01's, section 4.3.1, or the
    one of sequence 4)."""
    key, _ = keypair
    published_rows, json_path, jws_path = _build_chain_doc(tmp_path, key, form)
    chain_path = _write_chain(tmp_path, "chain.jsonl", published_rows)

    switch = [ACCEPT] if form == TEXT_HEX else []
    result, code = _appraise(
        str(json_path), str(jws_path), "--jwk", str(jwk_path),
        "--chain", str(chain_path), "--prefixes", "3,5", "--now", NOW, *switch,
    )
    assert code == 0, result["reasons"]
    assert result["verdict"] == "pass"
    comp = result["components"][0]
    assert {root["status"] for root in comp["runtime_record_roots"]} == {"matched"}
    assert {root["digest_form"] for root in comp["runtime_record_roots"]} == {form}
    assert result["forms_read"]["digest_entries"] == [form]
    # The roots re-derive, but this endorsement declares refval_reproducibility 0
    # (rvp_asserted), not deterministic_replay, so the replay verifies no
    # declared dimension and no basis rises.
    assert comp["verification_basis_by_dimension"]["refval_reproducibility"] == "self_asserted"
    assert comp["verification_basis"] == "self_asserted"


def test_mismatched_base64url_root_fails(tmp_path, keypair, jwk_path):
    """A well-formed revision 01 root that is not the chain's root, by one
    bit, is unmatched, and the appraisal fails."""
    key, _ = keypair
    published_rows, json_path, _ = _build_chain_doc(tmp_path, key, COSE)
    doc = json.loads(json_path.read_text(encoding="utf-8"))
    ref = doc["components"][0]["reference_measurements"][1]
    flipped = bytearray(_b64url_decode(ref["val"]))
    flipped[-1] ^= 0x01
    ref["val"] = _b64url(bytes(flipped))
    json_path, jws_path = _write_endorsement(tmp_path, "mismatch", doc, key, KID)
    chain_path = _write_chain(tmp_path, "chain.jsonl", published_rows)

    result, code = _appraise(
        str(json_path), str(jws_path), "--jwk", str(jwk_path),
        "--chain", str(chain_path), "--prefixes", "3,5", "--now", NOW,
    )
    comp = result["components"][0]
    assert code == 1
    assert [root["status"] for root in comp["runtime_record_roots"]] == ["matched", "unmatched"]
    assert any(ref["val"] in r and "did not re-derive" in r for r in result["reasons"])


@pytest.mark.parametrize("entry,switch,problem", [
    ({"alg": -16, "val": _b64url(b"\x22" * 32) + "="}, [], "is not unpadded base64url"),
    ({"alg": -16, "val": (b"\x22" * 32).hex()}, [], "decodes to 48 bytes"),
    ({"alg": "sha-256", "val": (b"\x22" * 32).hex()}, [], "is not a COSE integer"),
    ({"alg": "sha-256", "val": _b64url(b"\x22" * 32)}, [ACCEPT], "is not hexadecimal"),
], ids=["padded", "hex-under-cose-alg", "revision-00-form-by-default", "base64url-under-text-alg-switched"])
def test_malformed_digest_entries_fail(tmp_path, keypair, jwk_path, entry, switch, problem):
    """Section 4.3.1: val MUST be unpadded base64url beside a COSE integer,
    and Figure 3 of section 4.3 types alg as int, so by default a text alg
    fails. A digest that cannot be read is a finding, not a silent mismatch."""
    key, _ = keypair
    doc = _base_doc()
    doc["components"][0]["reference_measurements"] = [{**entry, "measurement_source": "runtime_record_root"}]
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW, *switch)
    assert code == 1
    assert [root["status"] for root in result["components"][0]["runtime_record_roots"]] == ["malformed"]
    assert any(problem in r for r in result["reasons"])


def test_another_hash_algorithm_is_reported_not_guessed(tmp_path, keypair, jwk_path):
    """SHA-512 (-44, section 4.3.1) is well formed but not what the chain's
    RFC 6962 roots use. The root is not compared, the note says so, and the
    replay does not count."""
    key, _ = keypair
    published_rows, json_path, _ = _build_chain_doc(tmp_path, key, COSE)
    doc = json.loads(json_path.read_text(encoding="utf-8"))
    doc["components"][0]["transparency_vector"]["refval_reproducibility"] = 3
    doc["components"][0]["reference_measurements"].append(
        {"alg": -44, "val": _b64url(b"\x33" * 64), "measurement_source": "runtime_record_root"},
    )
    json_path, jws_path = _write_endorsement(tmp_path, "sha512", doc, key, KID)
    chain_path = _write_chain(tmp_path, "chain.jsonl", published_rows)

    result, code = _appraise(
        str(json_path), str(jws_path), "--jwk", str(jwk_path),
        "--chain", str(chain_path), "--prefixes", "3,5", "--now", NOW,
    )
    comp = result["components"][0]
    assert code == 0, result["reasons"]
    assert [root["status"] for root in comp["runtime_record_roots"]] == ["matched", "matched", "unsupported_algorithm"]
    assert comp["verification_basis_by_dimension"]["refval_reproducibility"] == "self_asserted"
    assert any("SHA-512" in note and "did not compare" in note for note in result["notes"])


def test_tampered_chain_does_not_match(tmp_path, keypair, jwk_path):
    key, _ = keypair
    published_rows, json_path, jws_path = _build_chain_doc(tmp_path, key)
    tampered_rows = list(published_rows)
    tampered_rows[0] = json.dumps({"i": 0, "body": "ALPHA-TAMPERED"})
    chain_path = _write_chain(tmp_path, "chain-tampered.jsonl", tampered_rows)

    result, code = _appraise(
        str(json_path), str(jws_path), "--jwk", str(jwk_path),
        "--chain", str(chain_path), "--prefixes", "3,5", "--now", NOW,
    )
    assert code == 1
    assert result["verdict"] == "fail"
    comp = result["components"][0]
    assert comp["verification_basis"] == "not_appraised"
    assert set(comp["verification_basis_by_dimension"].values()) == {"not_appraised"}
    assert {root["status"] for root in comp["runtime_record_roots"]} == {"unmatched"}
    assert any("did not re-derive" in r for r in result["reasons"])


# ---------------------------------------------------------------------------
# Revision 01: the redaction flag, the role spelling, the node count
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("declared", [True, False, None], ids=["true", "false", "absent"])
def test_record_bundle_redacted_is_passed_through(tmp_path, keypair, jwk_path, declared):
    """Section 3.1.1: a Verifier MUST propagate record_bundle_redacted. The
    tool passes the declared value through, and prints null when none is
    declared."""
    key, _ = keypair
    doc = _base_doc()
    if declared is not None:
        doc["components"][0]["transparency_vector"]["record_bundle_redacted"] = declared
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 0
    assert result["components"][0]["record_bundle_redacted"] is declared


def test_record_bundle_redacted_that_is_not_a_boolean_fails(tmp_path, keypair, jwk_path):
    key, _ = keypair
    doc = _base_doc()
    doc["components"][0]["transparency_vector"]["record_bundle_redacted"] = "yes"
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 1
    assert any("record_bundle_redacted" in r and "not a boolean" in r for r in result["reasons"])


ROLE_CASES = [
    ("application_logic", "underscore", [], None),
    ("application-logic", "hyphen", [], "section 5.2"),
    ("application-logic", "hyphen", [ACCEPT], None),
    ("Application_Logic", "other_spelling", [], "section 5.2"),
    ("APPLICATION-LOGIC", "other_spelling", [ACCEPT], "section 5.2"),
    ("applicationlogic", "other_spelling", [], "section 5.2"),
    ("applicationLogic", "other_spelling", [ACCEPT], "section 5.2"),
    ("application logic", "other_spelling", [], "section 5.2"),
    ("urn:example:role:private", "private_uri", [], None),
    ("helper", "unrecognised", [], "section 5.2"),
    (4, "not_a_string", [], "section 4.2.2"),
    (None, "not_a_string", [], "section 4.2.2"),
]


@pytest.mark.parametrize(
    "role,form,switch,cites", ROLE_CASES,
    ids=[f"{json.dumps(role)}{'-switched' if switch else ''}" for role, _, switch, _ in ROLE_CASES],
)
def test_role_spellings_follow_section_5_2(tmp_path, keypair, jwk_path, role, form, switch, cites):
    """In JSON a role is a string (section 4.2.2): one of the six defined
    roles, or a private role written as a URI or URN (section 5.2). Another
    casing or spelling of a defined role fails (section 5.2); the switch
    reads revision 00's hyphen spelling, and no other. The appraisal names
    the form read in every case."""
    key, _ = keypair
    doc = _base_doc()
    doc["components"][0]["component_role"] = role
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW, *switch)
    assert code == (1 if cites else 0), result["reasons"]
    assert result["components"][0]["component_role_form"] == form
    assert result["forms_read"]["component_roles"] == [form]
    rejected = any(repr(role) in r and str(cites) in r for r in result["reasons"])
    assert rejected is bool(cites)
    assert result["revision_00_forms_accepted"] is (form == "hyphen" and bool(switch))
    assert any("no role rule" in note for note in result["notes"]) is (form == "private_uri")


def test_a_reference_measurements_value_that_is_not_a_list_is_one_reason(tmp_path, keypair, jwk_path):
    """A string there is one reason, not one for each of its characters."""
    key, _ = keypair
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _nested_doc(reference_measurements="abc"), key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 1
    assert result["reasons"] == [f"{SUB}: reference_measurements is present but is not a list (section 4.3, Figure 3)"]


PLAIN_FIELD_CASES = [
    ("top", "tmif_version", "9.9.9", "tmif_version '9.9.9' is not '0.3.0'"),
    ("top", "system_identifier", 5, "system_identifier 5 is not a string"),
    ("top", "system_version", [1], "system_version [1] is not a string"),
    ("top", "endorsement_id", 5, "endorsement_id 5 is not a string"),
    ("top", "sequence_number", "5", "sequence_number '5' is not an unsigned integer"),
    ("component", "component_identifier", 5, "component_identifier 5 is not a string"),
    ("component", "component_identifier", {"a": 1}, "component_identifier {'a': 1} is not a string"),
    ("component", "component_version", 5, "component_version 5 is not a string"),
]


@pytest.mark.parametrize(
    "where,field,value,expected", PLAIN_FIELD_CASES,
    ids=[f"{field}-{json.dumps(value)}" for _, field, value, _ in PLAIN_FIELD_CASES],
)
def test_format_version_and_plain_field_types_follow_figure_3(tmp_path, keypair, jwk_path, where, field, value, expected):
    """Figure 3 (section 4.3) fixes tmif_version to "0.3.0", types the plain
    identifier and version fields as text and sequence_number as uint. Each
    wrong value is one reason that names the field."""
    key, _ = keypair
    doc = _base_doc(endorsement_id="urn:test:endorsement:1")
    (doc if where == "top" else doc["components"][0])[field] = value
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 1
    assert len(result["reasons"]) == 1 and expected in result["reasons"][0], result["reasons"]


def test_empty_strings_in_plain_fields_pass(tmp_path, keypair, jwk_path):
    """Figure 3 types these fields as text and sets no minimum length."""
    key, _ = keypair
    doc = _base_doc(system_version="", endorsement_id="")
    doc["components"][0]["component_version"] = ""
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 0, result["reasons"]
    assert "claims_governance_claims_and_extension_fields" in result["not_checked"]


def _second_component(**overrides) -> dict:
    comp = copy.deepcopy(_base_doc()["components"][0])
    comp["component_identifier"] = "urn:test:component:b"
    comp.update(overrides)
    return comp


@pytest.mark.parametrize("declared,extra,status", [
    (None, [], "not_required"),
    (None, [_second_component()], "absent"),
    (2, [_second_component()], "agrees"),
    (3, [_second_component()], "disagrees"),
    (1, [_second_component(component_role="untrusted_host")], "agrees"),
], ids=["one-node", "absent", "agrees", "disagrees", "untrusted-host-left-out"])
def test_total_tcb_node_count_is_said_plainly(tmp_path, keypair, jwk_path, declared, extra, status):
    """Section 5.1 item 3: with more than one TCB node the count is required,
    and untrusted_host is not a TCB node. The tool reports, and never fails,
    because it attests no node and prints no all_tcb_nodes_attested."""
    key, _ = keypair
    doc = _base_doc()
    doc["components"] += extra
    if declared is not None:
        doc["total_tcb_node_count"] = declared
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 0
    assert result["total_tcb_node_count"]["status"] == status
    said = any(note.startswith("total_tcb_node_count") for note in result["notes"])
    assert said is (status in ("absent", "disagrees"))
    assert "all_tcb_nodes_attested" not in json.dumps({k: v for k, v in result.items() if k != "notes"})


def test_every_appraisal_states_its_two_readings(tmp_path, keypair, jwk_path):
    """Two readings of the draft travel in the output, each citing its
    section: how Table 2 tier 1 is derived, and what counts as a TCB node."""
    key, _ = keypair
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _base_doc(), key, KID)

    result, _ = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    tier_1, node = result["readings"]
    assert "section 3.2, Table 2" in tier_1 and "does not check that the root is logged" in tier_1
    assert "untrusted_host" in node and "section 5.1 item 3" in node


# ---------------------------------------------------------------------------
# Nested submodules (section 4.3, Figure 3; section 5.1 item 3)
# ---------------------------------------------------------------------------

SUB = "submodule urn:test:component:a-sub of component urn:test:component:a"


def _nested_doc(**sub_fields) -> dict:
    """The base document with one submodule nested in its component."""
    doc = _base_doc()
    sub = copy.deepcopy(doc["components"][0])
    sub["component_identifier"] = "urn:test:component:a-sub"
    sub.update(copy.deepcopy(sub_fields))
    doc["components"][0]["submodules"] = [sub]
    return doc


def _deep_doc(levels: int) -> dict:
    """The base document with ``levels`` submodules, each nested in the last."""
    doc = _base_doc()
    node = doc["components"][0]
    for level in range(1, levels + 1):
        sub = copy.deepcopy(_base_doc()["components"][0])
        sub["component_identifier"] = f"urn:test:component:level-{level}"
        node["submodules"] = [sub]
        node = sub
    return doc


@pytest.mark.parametrize("sub_fields,form_key,form", [
    ({"component_role": "application-logic"}, "component_roles", "hyphen"),
    ({"reference_measurements": [{"alg": "sha-256", "val": "22" * 32, "measurement_source": "runtime_record_root"}]},
     "digest_entries", TEXT_HEX),
], ids=["hyphen-role", "text-alg"])
def test_revision_00_form_in_a_submodule_fails_by_default(tmp_path, keypair, jwk_path, sub_fields, form_key, form):
    """A revision 00 form inside a submodule fails by default, with a reason
    that names the submodule, and passes with the switch, as at the top."""
    key, _ = keypair
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _nested_doc(**sub_fields), key, KID)

    strict, strict_code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    switched, switched_code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW, ACCEPT)
    assert (strict_code, switched_code) == (1, 0), switched["reasons"]
    assert any(r.startswith(SUB + ":") and ACCEPT in r for r in strict["reasons"])
    assert form in strict["forms_read"][form_key]
    assert switched["revision_00_forms_accepted"] is True


@pytest.mark.parametrize("sub_fields,fault", [
    ({"transparency_vector": {_LG: 3, _VIS: 1, _TIM: 0, _REP: 0, _RIG: 0}}, "is not an integer in"),
    ({"derived_tier": 5}, "stated derived_tier 5 disagrees"),
], ids=["out-of-range-vector", "stated-tier-disagrees"])
def test_a_fault_in_a_submodule_fails_and_names_it(tmp_path, keypair, jwk_path, sub_fields, fault):
    key, _ = keypair
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _nested_doc(**sub_fields), key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 1
    assert any(r.startswith(SUB + ":") and fault in r for r in result["reasons"])
    assert result["components"][0]["submodules"][0]["verification_basis"] == "not_appraised"


def test_a_clean_submodule_passes_and_reports_its_own_tiers(tmp_path, keypair, jwk_path):
    """The submodule's tiers and basis are its own, nested under submodules;
    the parent keeps its own, and both count as TCB nodes."""
    key, _ = keypair
    vector = dict(zip((_LG, _VIS, _TIM, _REP, _RIG), (2, 3, 3, 3, 1)))
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _nested_doc(transparency_vector=vector), key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 0, result["reasons"]
    parent = result["components"][0]
    sub = parent["submodules"][0]
    assert (sub["component_identifier"], sub["derived_tier_name"], sub["record_replay_tier"]) == (
        "urn:test:component:a-sub", "L2", 2,
    )
    assert (sub["basis_dimensions"], sub["verification_basis"]) == ([_LG, _VIS, _TIM, _REP], "self_asserted")
    assert parent["derived_tier_name"] == "L1a"
    assert result["total_tcb_node_count"]["counted"] == 2


@pytest.mark.parametrize("case,fault", [
    ("not-a-list", "submodules is present but is not a list"),
    ("not-an-object", "a submodule of component urn:test:component:a is not an object"),
    ("too-deep", "nest deeper than MAX_SUBMODULE_DEPTH (8)"),
])
def test_submodule_shape_guards_fail_with_a_reason(tmp_path, keypair, jwk_path, case, fault):
    """A malformed or too deep nesting is a reason in the JSON, never a crash."""
    key, _ = keypair
    doc = _deep_doc(9) if case == "too-deep" else _base_doc()
    if case == "not-a-list":
        doc["components"][0]["submodules"] = {"component_identifier": "urn:test:component:x"}
    if case == "not-an-object":
        doc["components"][0]["submodules"] = ["urn:test:component:x"]
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 1
    assert any(fault in r for r in result["reasons"])


def test_nesting_at_the_depth_bound_is_appraised(tmp_path, keypair, jwk_path):
    """Control for the bound: eight levels below the top are appraised."""
    key, _ = keypair
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _deep_doc(8), key, KID)

    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert code == 0, result["reasons"]
    assert result["total_tcb_node_count"]["counted"] == 9


# ---------------------------------------------------------------------------
# No wrong shape crashes the tool
# ---------------------------------------------------------------------------

# Every field of the endorsement and of a component in section 4.3 (Figure 3),
# and one wrong value of each JSON type.
TOP_FIELDS = (
    "tmif_version", "system_identifier", "system_version", "issued_at", "valid_until", "nonce",
    "total_tcb_node_count", "components", "governance_claims", "endorsement_id", "supersedes",
    "sequence_number", "inter_component_channels",
)
COMPONENT_FIELDS = (
    "component_identifier", "component_version", "component_role", "reference_measurements",
    "transparency_vector", "derived_tier", "claims", "supply_chain_receipts", "submodules",
    "remote_endorsement_uri", "record_replay_tier",
)
WRONG_VALUES = (5, True, "abc", {"a": 1}, [1], None)
SHAPE_CASES = [
    (where, field, value)
    for where, fields in (("top", TOP_FIELDS), ("component", COMPONENT_FIELDS))
    for field in fields
    for value in WRONG_VALUES
]


@pytest.mark.parametrize(
    "where,field,value", SHAPE_CASES,
    ids=[f"{where}-{field}-{json.dumps(value)}" for where, field, value in SHAPE_CASES],
)
def test_no_wrong_shape_crashes_the_tool(tmp_path, keypair, jwk_path, where, field, value):
    """Whatever a field holds, the tool prints one JSON appraisal with a
    verdict and exits 0 or 1. A crash would print no JSON at all."""
    key, _ = keypair
    doc = _base_doc()
    target = doc if where == "top" else doc["components"][0]
    target[field] = copy.deepcopy(value)
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    proc = _run(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--now", NOW)
    assert proc.returncode in (0, 1), proc.stderr[-400:]
    assert json.loads(proc.stdout)["verdict"] in ("pass", "fail")


# ---------------------------------------------------------------------------
# 16. Exit 2 on a usage/input error
# ---------------------------------------------------------------------------

def test_nonexistent_endorsement_file_exits_2(tmp_path, jwk_path):
    missing = tmp_path / "does-not-exist.json"
    proc = _run(str(missing), str(missing), "--jwk", str(jwk_path), "--now", NOW)
    assert proc.returncode == 2
    assert proc.stdout == ""
    assert "error:" in proc.stderr


# ---------------------------------------------------------------------------
# 17-20. The published vectors (docs/tmif/vectors) and the evidentiary basis
# ---------------------------------------------------------------------------
#
# The cases ``baseline`` to ``invalid_rigor`` follow, by name, the nine cases
# of Todd Kirton's reproduction (IETF RATS list, 9 December 2026). It showed
# that the first release printed ``mechanically_verified`` beside an L5 that
# was derived from a declared rigor. Under revision 01's two tables the same
# vectors derive L2, and the declared rigor of 4 lifts the record-replay tier
# from 2 to 3 instead. The expected results are stated by hand in the vectors'
# generate.py; they are not copied from this tool's output.

VECTORS = ROOT / "docs" / "tmif" / "vectors"
EXPECTED = json.loads((VECTORS / "expected.json").read_text(encoding="utf-8"))
# The component fields each case's expected result states, beside exit,
# verdict and root_status.
_CASE_FIELDS = (
    "derived_tier", "derived_tier_name", "tier_dimensions",
    "record_replay_tier", "record_replay_tier_dimensions", "record_bundle_redacted",
    "verification_basis_by_dimension", "verification_basis",
)


def _run_case(case: dict) -> tuple[dict, int]:
    args = [
        str(VECTORS / case["endorsement"]), str(VECTORS / case["jws"]),
        "--jwk", str(VECTORS / EXPECTED["key"]), "--now", case["now"],
    ]
    if case["chain"]:
        args += ["--chain", str(VECTORS / case["chain"]), "--prefixes", case["prefixes"]]
    return _appraise(*args)


@pytest.mark.parametrize("case", EXPECTED["cases"], ids=[c["case"] for c in EXPECTED["cases"]])
def test_vector_case(case):
    result, code = _run_case(case)
    comp = result["components"][0]
    got = {field: comp[field] for field in _CASE_FIELDS}
    got.update(exit=code, verdict=result["verdict"], root_status=[r["status"] for r in comp["runtime_record_roots"]])
    assert got == case["expect"]
    assert result["forms_read"] == {"digest_entries": [COSE], "component_roles": ["underscore"]}
    assert result["rollback"] == "skipped"


def test_declared_rigor_never_reads_as_verified():
    """The finding itself, as a forward anchor: raising only the declared
    verification_rigor lifts the record-replay tier from 2 to 3 (Table 2,
    section 3.2) and must lift no basis."""
    by_name = {c["case"]: c for c in EXPECTED["cases"]}
    low, _ = _run_case(by_name["baseline"])
    high, _ = _run_case(by_name["rigor_4"])
    low_comp, high_comp = low["components"][0], high["components"][0]
    assert (low_comp["derived_tier_name"], high_comp["derived_tier_name"]) == ("L2", "L2")
    assert (low_comp["record_replay_tier"], high_comp["record_replay_tier"]) == (2, 3)
    assert high_comp["verification_basis_by_dimension"] == low_comp["verification_basis_by_dimension"]
    assert high_comp["verification_basis_by_dimension"]["verification_rigor"] == "self_asserted"
    assert high_comp["verification_basis"] == "self_asserted"
    assert "formal_proofs" in high["not_checked"]


def _vector_leaf(line: bytes) -> bytes:
    """The leaf rule as the vectors' README states it: a JSON object row whose
    ``leaf_sha256`` is 64 hexadecimal characters names its own leaf; any other
    row is hashed."""
    try:
        row = json.loads(line)
    except ValueError:
        row = None
    claimed = row.get("leaf_sha256") if isinstance(row, dict) else None
    if isinstance(claimed, str) and len(claimed) == 64 and set(claimed) <= set(string.hexdigits):
        return bytes.fromhex(claimed)
    return hashlib.sha256(b"\x00" + line).digest()


def _pair_up(level: list[bytes]) -> bytes:
    """RFC 6962 root, bottom up: hash neighbours in pairs and carry an odd last
    node up unchanged. Written from the prose rule in the vectors' README. It
    shares no code with the tool or with the vectors' generator, which both
    split top down at the largest power of two."""
    if len(level) == 1:
        return level[0]
    pairs = [
        hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest()
        for i in range(0, len(level) - 1, 2)
    ]
    if len(level) % 2:
        pairs.append(level[-1])
    return _pair_up(pairs)


def _independent_root(chain: Path, rows: int) -> str:
    lines = chain.read_bytes().split(b"\n")[:-1][:rows]
    assert len(lines) == rows
    return _pair_up([_vector_leaf(line) for line in lines]).hex()


def test_vector_roots_re_derive_with_an_independent_reader():
    full, redacted, altered = (
        VECTORS / name for name in ("chain-full.jsonl", "chain-redacted.jsonl", "chain-altered-leaf.jsonl")
    )
    derived = {
        rows: (_independent_root(full, int(rows)), _independent_root(redacted, int(rows)),
               _independent_root(altered, int(rows)))
        for rows in EXPECTED["roots"]
    }
    assert {rows: roots[0] for rows, roots in derived.items()} == EXPECTED["roots"]
    assert {rows: roots[1] for rows, roots in derived.items()} == EXPECTED["roots"]
    assert all(roots[2] != EXPECTED["roots"][rows] for rows, roots in derived.items())


def test_a_leaf_sha256_that_is_not_hex_is_hashed_as_an_ordinary_row(tmp_path, keypair, jwk_path):
    """An edge of the leaf rule: a 64-character ``leaf_sha256`` that is not
    hexadecimal names no leaf, and neither does a row that is not an object.
    Both are hashed like any other row. The reader above and the tool must
    agree, or the endorsed root would not match."""
    key, _ = keypair
    rows = [json.dumps({"i": 0}), json.dumps({"i": 1, "leaf_sha256": "z" * 64}), "[2]"]
    chain_path = _write_chain(tmp_path, "chain.jsonl", rows)
    doc = _base_doc()
    doc["components"][0]["reference_measurements"] = [
        _digest_entry(bytes.fromhex(_independent_root(chain_path, 3)), COSE, measurement_source="runtime_record_root"),
    ]
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)

    result, code = _appraise(
        str(json_path), str(jws_path), "--jwk", str(jwk_path),
        "--chain", str(chain_path), "--prefixes", "3", "--now", NOW,
    )
    assert code == 0
    assert [root["status"] for root in result["components"][0]["runtime_record_roots"]] == ["matched"]


def test_vector_files_match_their_digests_and_generator():
    listed = dict(
        reversed(line.split("  ", 1))
        for line in (VECTORS / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    )
    on_disk = {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in VECTORS.iterdir()
        if p.is_file() and p.name != "SHA256SUMS" and not p.name.startswith(".")
    }
    assert listed == on_disk
    proc = subprocess.run(
        [sys.executable, str(VECTORS / "generate.py"), "--check"],
        capture_output=True, text=True, cwd=str(ROOT), timeout=60,
    )
    assert proc.returncode == 0, proc.stderr


# ---------------------------------------------------------------------------
# 21. White box: the dimensions of a tier against the tier function, on every
#     vector
# ---------------------------------------------------------------------------
#
# The tests here import the tool. ``tier_dimensions`` mirrors the predicates of
# ``derive_tier`` by hand, and ``record_replay_tier_dimensions`` mirrors
# ``derive_record_replay_tier``; a mirror kept by hand drifts. The sweep ties
# each pair together over all 1,200 range-valid vectors (an AGORA review of
# GRASP#44 asked for it).

def _load_tool():
    loader = SourceFileLoader("grasp_tmif_evaluate", str(TOOL))
    module = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def _all_vectors(tool) -> list[dict]:
    ranges = [range(top + 1) for top in tool.VECTOR_MAX.values()]
    return [dict(zip(tool.VECTOR_MAX, values)) for values in itertools.product(*ranges)]


def _mirror_faults(tool, vector: dict, derive, reads_of) -> list[tuple]:
    """A dimension that the tier reads must matter: with its value at 0 the
    tier is lower. A dimension that the tier does not read must not matter:
    no value of it gives a lower tier."""
    tier = derive(vector)
    reads = reads_of(vector, tier)
    at_zero = {dim: derive({**vector, dim: 0}) for dim in tool.VECTOR_MAX}
    lowest = {
        dim: min(derive({**vector, dim: value}) for value in range(top + 1))
        for dim, top in tool.VECTOR_MAX.items()
    }
    read_but_idle = [dim for dim in reads if at_zero[dim] >= tier]
    unread_but_live = [dim for dim in tool.VECTOR_MAX if dim not in reads and lowest[dim] < tier]
    if read_but_idle or unread_but_live:
        return [(tuple(vector.values()), read_but_idle, unread_but_live)]
    return []


def test_tier_dimensions_agree_with_the_tier_function_on_every_vector():
    tool = _load_tool()
    vectors = _all_vectors(tool)
    faults = list(itertools.chain.from_iterable(
        _mirror_faults(tool, vector, tool.derive_tier, tool.tier_dimensions) for vector in vectors
    ))
    assert len(vectors) == 1200
    assert faults == []


@pytest.mark.parametrize("names_root", [True, False], ids=["root", "no-root"])
def test_record_replay_tier_dimensions_agree_with_table_2_on_every_vector(names_root):
    tool = _load_tool()
    faults = list(itertools.chain.from_iterable(
        _mirror_faults(
            tool, vector,
            lambda v: tool.derive_record_replay_tier(v, names_root),
            lambda _v, tier: tool.record_replay_tier_dimensions(tier),
        )
        for vector in _all_vectors(tool)
    ))
    assert faults == []


def test_tables_match_the_counts_stated_in_section_3_2():
    """An anchor outside this code: the note under Table 2 (section 3.2)
    states that over the 1,200-point vector space Build-Layer L4 holds at 4
    points and Record-Layer deterministic replay at 16, and that the two are
    disjoint. Revision 00's record route is gone, so deterministic replay
    alone never reaches L4."""
    tool = _load_tool()
    vectors = _all_vectors(tool)
    l4 = [v for v in vectors if tool.derive_tier(v) == 5]
    replay = [v for v in vectors if tool.derive_record_replay_tier(v, True) == 2]
    assert (len(l4), len(replay)) == (4, 16)
    assert not [v for v in l4 if v in replay]
    assert all(tool.derive_tier(v) <= 4 for v in vectors if v["refval_reproducibility"] == 3)
