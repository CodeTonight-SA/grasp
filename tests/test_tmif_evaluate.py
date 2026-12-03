# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CodeTonight SA
"""Tests for ``tools/grasp-tmif-evaluate`` — a standalone TMIF endorsement
Verifier (draft-laurie-rats-tmif-00). The tool itself is Apache-2.0 (see its
own header and the README Licence section); these AGPL-3.0 tests exercise it
black-box, through ``subprocess``, parsing the single JSON appraisal on
stdout — no import of the tool's internals, so the test proves exactly what
a real Evaluator running the published command would see.

Every synthetic fixture is signed with a throwaway Ed25519 key generated for
this module only — never a real GRASP signing key, never ``~/.grasp`` state.
The chain-replay fixtures cross-check their expected Merkle root against
``grasp.merkle.leaf_hash`` / ``node_hash`` (already covered by
``test_merkle.py``) rather than against this tool's own tree-reduction code,
so a bug shared between the two implementations would still be caught.

No network: the published-Claimant test reads ``docs/tmif/`` from disk, and
every other test builds its own local fixtures. ``--now`` is pinned in every
case so nothing here breaks on 2027-03-02, when the published Claimant
expires.

The tool itself always requires the optional ``cryptography`` package — a
JWS/EdDSA verifier has no hermetic fallback the way GRASP's own HMAC-SHA256
signing core does — so, like ``test_signing.py``, this whole file is skipped
cleanly on a bare ``pip install -e .`` with no ``[pqc]`` extra, rather than
failing collection.
"""
from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "grasp-tmif-evaluate"
REAL_JSON = ROOT / "docs" / "tmif" / "grasp-tmif-claimant.json"
REAL_JWS = ROOT / "docs" / "tmif" / "grasp-tmif-claimant.jws"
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
                "component_role": "application-logic",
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

def test_published_claimant_passes():
    """The real docs/tmif/ Claimant verifies end to end. --now is pinned
    inside its validity window so this never breaks on 2027-03-02."""
    result, code = _appraise(
        str(REAL_JSON), str(REAL_JWS), "--jwk", str(REAL_JWK), "--now", "2026-12-15T00:00:00Z",
    )
    assert code == 0
    assert result["verdict"] == "pass"
    assert result["signature"]["verified"] is True
    by_id = {c["component_identifier"]: c for c in result["components"]}
    # Grounded in the real document: grasp-engine/-verifier claim log_assurance 0
    # (L0); the decision-chain component's witnessed_log + deterministic_replay
    # vector derives L4 under Table 1, even though the document states no tier.
    assert by_id["urn:codetonight:component:grasp-engine"]["derived_tier_name"] == "L0"
    assert by_id["urn:codetonight:component:grip-public-decision-chain"]["derived_tier_name"] == "L4"
    assert all(c["stated_derived_tier"] is None for c in result["components"])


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

def test_rollback_ok_passes(tmp_path, keypair, jwk_path):
    """Control: a correctly-superseding endorsement passes, proving the
    rollback mechanism accepts a genuinely valid chain, not just rejects bad
    ones."""
    key, _ = keypair
    _, prev_jws = _write_endorsement(tmp_path, "previous", _base_doc(sequence_number=1), key, KID)
    previous_digest = hashlib.sha256(prev_jws.read_bytes()).hexdigest()
    current = _base_doc(sequence_number=2, supersedes=[{"alg": "sha-256", "val": previous_digest}])
    cur_json, cur_jws = _write_endorsement(tmp_path, "current", current, key, KID)

    result, code = _appraise(
        str(cur_json), str(cur_jws), "--jwk", str(jwk_path), "--previous", str(prev_jws), "--now", NOW,
    )
    assert code == 0
    assert result["rollback"] == "ok"


def test_rollback_sequence_not_greater_fails(tmp_path, keypair, jwk_path):
    key, _ = keypair
    _, prev_jws = _write_endorsement(tmp_path, "previous", _base_doc(sequence_number=1), key, KID)
    previous_digest = hashlib.sha256(prev_jws.read_bytes()).hexdigest()
    current = _base_doc(sequence_number=1, supersedes=[{"alg": "sha-256", "val": previous_digest}])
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

def _build_chain_doc(tmp_path: Path, key: Ed25519PrivateKey) -> tuple[list[str], Path, Path]:
    """Five rows; row index 2 is "redacted" — its chain entry carries only
    leaf_sha256, the leaf hash of the original (unpublished) row. Expected
    roots are cross-checked against grasp.merkle, not this tool's own code."""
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
    root_at_3 = node_hash(node_hash(leaves[0], leaves[1]), leaves[2]).hex()
    root_at_5 = node_hash(
        node_hash(node_hash(leaves[0], leaves[1]), node_hash(leaves[2], leaves[3])), leaves[4]
    ).hex()

    doc = _base_doc()
    doc["components"][0]["reference_measurements"] = [
        {"alg": "sha-256", "val": root_at_3, "measurement_source": "runtime_record_root"},
        {"alg": "sha-256", "val": root_at_5, "measurement_source": "runtime_record_root"},
    ]
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, key, KID)
    return published_rows, json_path, jws_path


def test_chain_replay_matches_with_redacted_row(tmp_path, keypair, jwk_path):
    key, _ = keypair
    published_rows, json_path, jws_path = _build_chain_doc(tmp_path, key)
    chain_path = _write_chain(tmp_path, "chain.jsonl", published_rows)

    result, code = _appraise(
        str(json_path), str(jws_path), "--jwk", str(jwk_path),
        "--chain", str(chain_path), "--prefixes", "3,5", "--now", NOW,
    )
    assert code == 0
    assert result["verdict"] == "pass"
    comp = result["components"][0]
    assert comp["verification_basis"] == "mechanically_verified"
    assert {root["status"] for root in comp["runtime_record_roots"]} == {"matched"}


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
    assert comp["verification_basis"] == "self_asserted"
    assert {root["status"] for root in comp["runtime_record_roots"]} == {"unmatched"}
    assert any("did not re-derive" in r for r in result["reasons"])


# ---------------------------------------------------------------------------
# 16. Exit 2 on a usage/input error
# ---------------------------------------------------------------------------

def test_nonexistent_endorsement_file_exits_2(tmp_path, jwk_path):
    missing = tmp_path / "does-not-exist.json"
    proc = _run(str(missing), str(missing), "--jwk", str(jwk_path), "--now", NOW)
    assert proc.returncode == 2
    assert proc.stdout == ""
    assert "error:" in proc.stderr
