# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CodeTonight SA
"""Tests for ``tools/grasp-tmif-evaluate --sign-with`` -- the Verifier's signed
result, an EAT Attestation Result (draft-ietf-rats-ear-07) that carries the
TMIF extension (draft-laurie-rats-tmif-01, section 4.4).

Black-box, like ``test_tmif_evaluate.py``, whose helpers they use. The token is
taken apart and verified here with ``cryptography`` alone, never with the
tool's own code. The claim names and the allowed values are typed in from the
two drafts, so a misspelt claim in the tool fails here.

A signed result carries the real time, so these endorsements are built around
the real clock instead of a pinned ``--now``.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from test_tmif_evaluate import (  # noqa: F401 (keypair and jwk_path are fixtures)
    ACCEPT,
    COSE,
    KID,
    REAL_JWK,
    ROOT,
    _appraise,
    _b64url,
    _b64url_decode,
    _base_doc,
    _digest_entry,
    _load_tool,
    _run,
    _write_chain,
    _write_endorsement,
    jwk_path,
    keypair,
)

APPRAISAL_CLAIM = "https://codetonight.co.za/grasp/tmif-appraisal"
DIMENSIONS = {
    "log_assurance", "artifact_visibility", "disclosure_timing", "refval_reproducibility", "verification_rigor",
}
AR4SI_CLAIMS = {
    "instance-identity", "configuration", "executables", "file-system",
    "hardware", "runtime-opaque", "storage-opaque", "sourced-data",
}
# The claims each map may hold: EAR-07 figures 1 and 2, TMIF-01 figure 4.
EAR_MANDATORY = {"eat_profile", "iat", "ear_verifier_id", "submods"}
EAR_ALLOWED = EAR_MANDATORY | {"ear_status", "ear_status_details", "exp", APPRAISAL_CLAIM}
APPRAISAL_CLAIMS = {"ear_status", "ear_trustworthiness_vector", "ear_tmif_appraisal"}  # each entry holds all three
TMIF_MANDATORY = {"foundational_tcb_transparent", "all_tcb_nodes_attested", "effective_guardrail_vector"}
TMIF_ALLOWED = TMIF_MANDATORY | {
    "unattested_or_opaque_components", "verification_basis", "record_replay_tier",
    "record_bundle_redacted", "verification_basis_by_dimension",
}


def _rfc3339(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _current_doc(**overrides) -> dict:
    """``_base_doc`` with a validity window around the real time."""
    now = datetime.now(timezone.utc)
    window = {"issued_at": _rfc3339(now - timedelta(hours=1)), "valid_until": _rfc3339(now + timedelta(days=1))}
    return _base_doc(**{**window, **overrides})


def _write_pem(tmp_path: Path, name: str, key, password: bytes | None = None) -> Path:
    protection = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    path = tmp_path / name
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, protection))
    return path


@pytest.fixture
def verifier(tmp_path: Path) -> tuple[Ed25519PrivateKey, Path]:
    key = Ed25519PrivateKey.generate()
    return key, _write_pem(tmp_path, "verifier.pem", key)


def _open(token: str, jwk: dict) -> tuple[dict, dict]:
    """(header, claims) of a compact JWS, after its signature verifies under ``jwk``."""
    header_b64, claims_b64, signature_b64 = token.split(".")
    Ed25519PublicKey.from_public_bytes(_b64url_decode(jwk["x"])).verify(
        _b64url_decode(signature_b64), f"{header_b64}.{claims_b64}".encode("ascii"),
    )
    return json.loads(_b64url_decode(header_b64)), json.loads(_b64url_decode(claims_b64))


def _sign_result(tmp_path, keypair, jwk_path, verifier, doc, *extra: str) -> tuple[dict, dict, Path, int]:
    """Appraise ``doc`` with --sign-with. Returns (appraisal, claims, JWS path, exit code)."""
    json_path, jws_path = _write_endorsement(tmp_path, "doc", doc, keypair[0], KID)
    result, code = _appraise(
        str(json_path), str(jws_path), "--jwk", str(jwk_path), "--sign-with", str(verifier[1]), *extra,
    )
    signed = result["signed_result"]
    _, claims = _open(signed["jws"], signed["verifier_key"])
    return result, claims, jws_path, code


def _resolve(document: object, pointer: str) -> object:
    """A JSON Pointer (RFC 6901) without escapes, which these labels never need."""
    for step in pointer.split("/")[1:]:
        document = document[int(step)] if isinstance(document, list) else document[step]
    return document


def _shape_faults(claims: dict) -> list[str]:
    """What the two drafts' CDDL would refuse. Empty for a well-formed result."""
    faults = [f"missing {name}" for name in EAR_MANDATORY - claims.keys()]
    faults += [f"unknown claim {name}" for name in claims.keys() - EAR_ALLOWED]
    faults += [f"{name} is not an integer" for name in ("iat", "exp") if type(claims.get(name, 0)) is not int]
    if not claims.get("submods"):
        faults.append("submods has no entry")
    for label, entry in claims.get("submods", {}).items():
        faults += [f"{label}: missing or unknown claim {name}" for name in entry.keys() ^ APPRAISAL_CLAIMS]
        if set(entry["ear_trustworthiness_vector"]) != AR4SI_CLAIMS:
            faults.append(f"{label}: not the eight AR4SI claims")
        tmif = entry["ear_tmif_appraisal"]
        faults += [f"{label}: missing {name}" for name in TMIF_MANDATORY - tmif.keys()]
        faults += [f"{label}: unknown TMIF claim {name}" for name in tmif.keys() - TMIF_ALLOWED]
        nodes = tmif.get("unattested_or_opaque_components", ["absent"])
        if not nodes or not all(isinstance(node, str) and node for node in nodes):
            faults.append(f"{label}: the list of nodes is empty or holds something without a name")
        if set(tmif["effective_guardrail_vector"]) != DIMENSIONS:
            faults.append(f"{label}: not the five vector dimensions")
    return faults


# ---------------------------------------------------------------------------
# What is signed, by whom, about what
# ---------------------------------------------------------------------------

def test_the_result_verifies_under_the_verifiers_key_and_names_the_endorsement(tmp_path, keypair, jwk_path, verifier):
    doc = _current_doc()
    before = int(time.time())
    result, claims, jws_path, code = _sign_result(tmp_path, keypair, jwk_path, verifier, doc)
    after = int(time.time())
    assert code == 0, result["reasons"]

    signed = result["signed_result"]
    header, _ = _open(signed["jws"], signed["verifier_key"])
    public = verifier[0].public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert signed["verifier_key"]["x"] == _b64url(public)
    assert "d" not in signed["verifier_key"], "a private key must never be printed"
    assert header == {"alg": "EdDSA", "kid": signed["verifier_key"]["kid"], "typ": "eat+jwt"}

    assert claims["eat_profile"] == "tag:ietf.org,2026:rats/ear#07"
    assert before <= claims["iat"] <= after
    about = claims[APPRAISAL_CLAIM]
    # Section 4.3.1 hashes a superseded JWS over its file bytes; the same rule names this one.
    assert about["endorsement"] == {"alg": -16, "val": _b64url(hashlib.sha256(jws_path.read_bytes()).digest())}
    # Whose claim it is: the RFC 7638 thumbprint of the key its signature was checked with.
    members = f'{{"crv":"Ed25519","kty":"OKP","x":"{keypair[1]["x"]}"}}'
    assert about["endorsement_key_thumbprint"] == _b64url(hashlib.sha256(members.encode()).digest())
    assert about["endorsement_key_thumbprint"] != header["kid"], "two parties, two keys"
    assert _shape_faults(claims) == []


def test_a_padded_key_has_the_same_thumbprint(tmp_path, keypair, jwk_path, verifier):
    """One key must not get two names because its JWK was written with padding."""
    _, plain, _, _ = _sign_result(tmp_path, keypair, jwk_path, verifier, _current_doc())
    jwk_path.write_text(json.dumps({**keypair[1], "x": keypair[1]["x"] + "="}), encoding="utf-8")
    _, padded, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, _current_doc())
    assert code == 0
    assert padded[APPRAISAL_CLAIM]["endorsement_key_thumbprint"] == plain[APPRAISAL_CLAIM]["endorsement_key_thumbprint"]


def test_the_result_expires_with_the_endorsement(tmp_path, keypair, jwk_path, verifier):
    doc = _current_doc()
    _, claims, _, _ = _sign_result(tmp_path, keypair, jwk_path, verifier, doc)
    valid_until = datetime.fromisoformat(doc["valid_until"].replace("Z", "+00:00"))
    assert claims["exp"] == int(valid_until.timestamp())


def test_a_changed_claim_no_longer_verifies(tmp_path, keypair, jwk_path, verifier):
    result, claims, _, _ = _sign_result(tmp_path, keypair, jwk_path, verifier, _current_doc())
    signed = result["signed_result"]
    header_b64, _, signature_b64 = signed["jws"].split(".")
    claims["submods"]["/components/0"]["ear_tmif_appraisal"]["verification_basis"] = "mechanically_verified"
    forged = f"{header_b64}.{_b64url(json.dumps(claims, separators=(',', ':')).encode())}.{signature_b64}"
    with pytest.raises(InvalidSignature):
        _open(forged, signed["verifier_key"])


def test_without_the_option_the_appraisal_is_unsigned(tmp_path, keypair, jwk_path):
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _current_doc(), keypair[0], KID)
    result, code = _appraise(str(json_path), str(jws_path), "--jwk", str(jwk_path))
    assert code == 0, result["reasons"]
    assert "signed_result" not in result


# ---------------------------------------------------------------------------
# How certain it is, and what it does not claim
# ---------------------------------------------------------------------------

def test_a_pass_carries_the_weakest_basis_and_calls_nothing_trustworthy(tmp_path, keypair, jwk_path, verifier):
    """A replay lifts one dimension. The signed basis stays the weakest one
    (TMIF 3.3), no node is called attested (5.1 item 3), and the status is
    the tier AR4SI gives an appraisal that could not be completed."""
    from grasp.merkle import leaf_hash, node_hash

    rows = [json.dumps({"i": i}) for i in range(2)]
    root = node_hash(leaf_hash(rows[0].encode()), leaf_hash(rows[1].encode()))
    doc = _current_doc()
    component = doc["components"][0]
    component["transparency_vector"] = {
        "log_assurance": 2, "artifact_visibility": 3, "disclosure_timing": 3,
        "refval_reproducibility": 3, "verification_rigor": 1, "record_bundle_redacted": True,
    }
    component["reference_measurements"] = [_digest_entry(root, COSE, measurement_source="runtime_record_root")]
    chain = _write_chain(tmp_path, "chain.jsonl", rows)
    result, claims, _, code = _sign_result(
        tmp_path, keypair, jwk_path, verifier, doc, "--chain", str(chain), "--prefixes", "2",
    )
    assert code == 0, result["reasons"]
    assert _shape_faults(claims) == []
    assert claims["ear_status"] == "incomplete"
    assert list(claims["submods"]) == ["/components/0"]
    entry = claims["submods"]["/components/0"]
    assert entry["ear_status"] == "incomplete"
    assert set(entry["ear_trustworthiness_vector"].values()) == {0}, "the tool appraises no AR4SI aspect"
    assert entry["ear_tmif_appraisal"] == {
        "foundational_tcb_transparent": False,
        "all_tcb_nodes_attested": False,
        "effective_guardrail_vector": {
            "log_assurance": 2, "artifact_visibility": 3, "disclosure_timing": 3,
            "refval_reproducibility": 3, "verification_rigor": 1,
        },
        "unattested_or_opaque_components": ["urn:test:component:a"],
        "verification_basis": "self_asserted",
        "record_replay_tier": 2,
        "record_bundle_redacted": True,
        "verification_basis_by_dimension": {
            "log_assurance": "self_asserted", "artifact_visibility": "self_asserted",
            "disclosure_timing": "self_asserted", "refval_reproducibility": "mechanically_verified",
            "verification_rigor": "self_asserted",
        },
    }


def test_the_limits_and_the_notes_are_signed_too(tmp_path, keypair, jwk_path, verifier):
    """A caveat that only the unsigned appraisal carries would be lost on the
    way to a Relying Party. Two nodes and no count give a note (5.1 item 3)."""
    doc = _current_doc()
    doc["components"].append({**doc["components"][0], "component_identifier": "urn:test:component:b"})
    result, claims, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, doc)
    assert code == 0, result["reasons"]
    assert result["notes"], "the fixture must produce a note"
    assert claims["ear_status_details"] == [
        *(f"not checked: {item}" for item in [*result["not_checked"], "rollback"]),
        *(f"reading: {text}" for text in result["readings"]),
        *result["notes"],
    ]


def _unchecked(claims: dict) -> set[str]:
    """EAR 3.6 forbids a program to act on the details, so the same list is
    also in a claim that a program may read. The two must agree."""
    lines = [line.removeprefix("not checked: ") for line in claims["ear_status_details"] if line.startswith("not checked: ")]
    assert lines == claims[APPRAISAL_CLAIM]["not_checked"]
    return set(lines)


def test_a_node_with_an_empty_name_is_listed_by_its_place_in_a_pass_too(tmp_path, keypair, jwk_path, verifier):
    """An empty identifier is a string, so it passes, and it names nothing."""
    doc = _current_doc()
    doc["components"][0]["submodules"] = [{**doc["components"][0], "component_identifier": ""}]
    _, claims, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, doc)
    assert code == 0
    place = "#/components/0/submodules/0"
    listed = {label: entry["ear_tmif_appraisal"]["unattested_or_opaque_components"] for label, entry in claims["submods"].items()}
    assert listed == {"/components/0": ["urn:test:component:a", place], "/components/0/submodules/0": [place]}


def test_only_a_pass_has_an_expiry_also_when_there_is_nothing_to_appraise(tmp_path, keypair, jwk_path, verifier):
    """The page tells a program to look at exp, because an endorsement without
    components passes and still reads not_appraised."""
    _, claims, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, _current_doc(components=[]))
    assert code == 0 and "exp" in claims
    assert claims["submods"][""]["ear_tmif_appraisal"]["verification_basis"] == "not_appraised"


def test_a_replay_tier_that_nothing_replayed_rests_on_the_claimants_word(tmp_path, keypair, jwk_path, verifier):
    """Without --chain the tier follows from declared values alone, and the
    signed basis has to say so for every dimension."""
    doc = _current_doc()
    component = doc["components"][0]
    component["transparency_vector"] = {
        "log_assurance": 2, "artifact_visibility": 3, "disclosure_timing": 3,
        "refval_reproducibility": 3, "verification_rigor": 1,
    }
    component["reference_measurements"] = [_digest_entry(bytes(32), COSE, measurement_source="runtime_record_root")]
    _, claims, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, doc)
    assert code == 0
    tmif = claims["submods"]["/components/0"]["ear_tmif_appraisal"]
    assert tmif["record_replay_tier"] == 2
    assert tmif["verification_basis"] == "self_asserted"
    assert set(tmif["verification_basis_by_dimension"].values()) == {"self_asserted"}
    assert "runtime_record_roots" in _unchecked(claims)


def test_a_redaction_that_only_a_submodule_declares_is_not_lost(tmp_path, keypair, jwk_path, verifier):
    doc = _current_doc()
    inner = json.loads(json.dumps(doc["components"][0]))
    inner["component_identifier"] = "urn:test:component:inner"
    inner["transparency_vector"]["record_bundle_redacted"] = True
    doc["components"][0]["submodules"] = [inner]
    _, claims, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, doc)
    assert code == 0
    flags = {label: entry["ear_tmif_appraisal"].get("record_bundle_redacted") for label, entry in claims["submods"].items()}
    assert flags == {"/components/0": None, "/components/0/submodules/0": True}
    past = datetime.now(timezone.utc) - timedelta(days=1)
    doc.update(issued_at=_rfc3339(past - timedelta(days=1)), valid_until=_rfc3339(past))
    _, claims, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, doc)
    assert code == 1
    assert claims["submods"][""]["ear_tmif_appraisal"]["record_bundle_redacted"] is True


@pytest.mark.parametrize("declared,signed", [(True, True), (False, None), (None, None)])
def test_only_a_declared_redaction_is_passed_on(tmp_path, keypair, jwk_path, verifier, declared, signed):
    """Section 3.1.1 makes a Verifier propagate true, which is a caveat. A
    declared false is an assurance that the tool never checked."""
    doc = _current_doc()
    if declared is not None:
        doc["components"][0]["transparency_vector"]["record_bundle_redacted"] = declared
    _, claims, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, doc)
    assert code == 0
    assert claims["submods"]["/components/0"]["ear_tmif_appraisal"].get("record_bundle_redacted") is signed
    # A refusal carries the same caveat.
    past = datetime.now(timezone.utc) - timedelta(days=1)
    doc.update(issued_at=_rfc3339(past - timedelta(days=1)), valid_until=_rfc3339(past))
    _, claims, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, doc)
    assert code == 1
    assert claims["submods"][""]["ear_tmif_appraisal"].get("record_bundle_redacted") is signed


def test_a_check_that_did_not_run_is_named_and_one_that_ran_is_not(tmp_path, keypair, jwk_path, verifier):
    """--previous and --chain are optional. A signed result that kept quiet
    about them would let a reader believe that both checks were made."""
    from grasp.merkle import leaf_hash

    _, previous = _write_endorsement(tmp_path, "previous", _current_doc(), keypair[0], KID)
    row = json.dumps({"i": 0})
    doc = _current_doc(
        sequence_number=2, supersedes=[_digest_entry(hashlib.sha256(previous.read_bytes()).digest(), COSE)],
    )
    doc["components"][0]["reference_measurements"] = [
        _digest_entry(leaf_hash(row.encode()), COSE, measurement_source="runtime_record_root"),
    ]
    chain = _write_chain(tmp_path, "chain.jsonl", [row])
    rollback, replay = ["--previous", str(previous)], ["--chain", str(chain), "--prefixes", "1"]
    optional = {"rollback", "runtime_record_roots"}
    for extra, open_checks in [
        ([], optional), (rollback, {"runtime_record_roots"}), (replay, {"rollback"}), (rollback + replay, set()),
    ]:
        result, claims, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, doc, *extra)
        assert code == 0, result["reasons"]
        assert _unchecked(claims) & optional == open_checks, extra
        assert set(result["not_checked"]) <= _unchecked(claims)


def test_an_endorsement_that_names_no_root_has_no_replay_to_miss(tmp_path, keypair, jwk_path, verifier):
    _, claims, _, _ = _sign_result(tmp_path, keypair, jwk_path, verifier, _current_doc())
    assert "runtime_record_roots" not in _unchecked(claims)


def test_every_component_and_submodule_is_named_by_a_pointer_into_the_endorsement(tmp_path, keypair, jwk_path, verifier):
    """Two components share an identifier, so a label made from it would lose one."""
    doc = _current_doc()
    twin = {**doc["components"][0]}
    doc["components"][0]["submodules"] = [{**twin, "component_identifier": "urn:test:component:inner"}]
    doc["components"].append(twin)
    result, claims, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, doc)
    assert code == 0, result["reasons"]
    assert set(claims["submods"]) == {"/components/0", "/components/0/submodules/0", "/components/1"}
    for pointer, entry in claims["submods"].items():
        node = _resolve(doc, pointer)
        # Section 5.1 item 3 counts every recursive submodule as a node, so an entry lists those below it too.
        below = [inner["component_identifier"] for inner in node.get("submodules", [])]
        assert entry["ear_tmif_appraisal"]["unattested_or_opaque_components"] == [node["component_identifier"], *below]


# ---------------------------------------------------------------------------
# A failed appraisal is signed as a refusal
# ---------------------------------------------------------------------------

def _assert_refusal(result: dict, claims: dict) -> None:
    assert _shape_faults(claims) == []
    # Not "contraindicated": that calls an Attester untrustworthy (AR4SI 2.3.2),
    # and an honest endorsement can simply have expired.
    assert claims["ear_status"] == "incomplete"
    reasons = result["reasons"]
    assert claims["ear_status_details"][:len(reasons)] == reasons
    # Without the limits, a reader could take every check that gives no reason as made and passed.
    assert set(result["not_checked"]) <= _unchecked(claims)
    assert "exp" not in claims, "a refusal says what was true at iat, and nothing in it can lapse"
    assert list(claims["submods"]) == [""], "the JSON Pointer of the whole document"
    entry = claims["submods"][""]
    assert entry["ear_status"] == "incomplete"
    tmif = entry["ear_tmif_appraisal"]
    assert tmif["verification_basis"] == "not_appraised"
    assert set(tmif["verification_basis_by_dimension"].values()) == {"not_appraised"}
    assert set(entry["ear_trustworthiness_vector"].values()) == {0}
    assert set(tmif["effective_guardrail_vector"].values()) == {0}
    assert tmif["all_tcb_nodes_attested"] is False
    assert tmif["foundational_tcb_transparent"] is False


def test_an_expired_endorsement_gets_a_signed_refusal(tmp_path, keypair, jwk_path, verifier):
    now = datetime.now(timezone.utc)
    doc = _current_doc(issued_at=_rfc3339(now - timedelta(days=2)), valid_until=_rfc3339(now - timedelta(days=1)))
    doc["components"].append({**doc["components"][0], "component_identifier": "urn:test:component:b"})
    result, claims, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, doc)
    assert code == 1
    _assert_refusal(result, claims)
    # Section 5.1 item 3: with all_tcb_nodes_attested false, the unverified nodes MUST be listed.
    assert claims["submods"][""]["ear_tmif_appraisal"]["unattested_or_opaque_components"] == [
        "urn:test:component:a", "urn:test:component:b",
    ]


def test_a_failed_rollback_and_a_failed_replay_get_a_signed_refusal(tmp_path, keypair, jwk_path, verifier):
    from grasp.merkle import leaf_hash

    _, previous = _write_endorsement(tmp_path, "previous", _current_doc(sequence_number=5), keypair[0], KID)
    result, claims, _, code = _sign_result(
        tmp_path, keypair, jwk_path, verifier, _current_doc(sequence_number=4), "--previous", str(previous),
    )
    assert code == 1
    assert "rollback" not in _unchecked(claims), "it ran, and it failed"
    _assert_refusal(result, claims)

    doc = _current_doc()
    doc["components"][0]["reference_measurements"] = [
        _digest_entry(leaf_hash(b"another row"), COSE, measurement_source="runtime_record_root"),
    ]
    chain = _write_chain(tmp_path, "chain.jsonl", [json.dumps({"i": 0})])
    result, claims, _, code = _sign_result(
        tmp_path, keypair, jwk_path, verifier, doc, "--chain", str(chain), "--prefixes", "1",
    )
    assert code == 1
    assert "runtime_record_roots" not in _unchecked(claims), "it ran, and it failed"
    _assert_refusal(result, claims)


def _break_signature(jws_path: Path) -> None:
    head, body, signature = jws_path.read_text(encoding="utf-8").split(".")
    jws_path.write_text(f"{head}.{body}.{'B' if signature[0] == 'A' else 'A'}{signature[1:]}", encoding="utf-8")


@pytest.mark.parametrize("signer", ["claimant", "verifier"])
@pytest.mark.parametrize("trusted", ["claimant", "stranger", "nobody"])
def test_nothing_is_signed_about_an_endorsement_whose_signature_does_not_verify(
    tmp_path, keypair, jwk_path, verifier, trusted, signer,
):
    """Such a document is nobody's claim, so there is nobody to answer. It is
    also the only case in which the tool cannot see whose key signed it, so
    here the Claimant could otherwise sign a result about itself."""
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _current_doc(), keypair[0], KID)
    _break_signature(jws_path)
    stranger = Ed25519PrivateKey.generate().public_key()
    stranger_x = _b64url(stranger.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    keys = {"claimant": [keypair[1]], "stranger": [{**keypair[1], "x": stranger_x}], "nobody": []}[trusted]
    jwks = tmp_path / "jwks.json"
    jwks.write_text(json.dumps({"keys": keys}), encoding="utf-8")
    key_file = verifier[1] if signer == "verifier" else _write_pem(tmp_path, "claimant.pem", keypair[0])
    result, code = _appraise(str(json_path), str(jws_path), "--jwks", str(jwks), "--sign-with", str(key_file))
    assert code == 1
    assert result["signature"]["verified"] is False
    assert result["signed_result"] is None
    assert any(note.startswith("no result was signed") for note in result["notes"])


def test_an_intact_endorsement_checked_against_the_wrong_key_is_not_signed_either(tmp_path, keypair, jwk_path, verifier):
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _current_doc(), Ed25519PrivateKey.generate(), KID)
    result, code = _appraise(
        str(json_path), str(jws_path), "--jwk", str(jwk_path), "--sign-with", str(verifier[1]),
    )
    assert code == 1
    assert result["signed_result"] is None


@pytest.mark.parametrize("components", ["not a list", [], [None], [{"component_identifier": 7}]],
                         ids=["text", "empty", "null-entry", "bare-entry"])
def test_an_odd_component_list_still_gives_a_well_formed_result(tmp_path, keypair, jwk_path, verifier, components):
    """EAR requires at least one submods entry, also when there is no component to name."""
    result, claims, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, _current_doc(components=components))
    assert _shape_faults(claims) == []
    assert list(claims["submods"]) == [""]
    assert claims["submods"][""]["ear_tmif_appraisal"]["verification_basis"] == "not_appraised"
    if code == 1:
        _assert_refusal(result, claims)


def test_a_node_without_a_usable_name_is_listed_by_its_place(tmp_path, keypair, jwk_path, verifier):
    """Section 5.1 item 3: every unverified node MUST be listed. One that has
    no name, or a name that is not text, would otherwise vanish from the list
    while all_tcb_nodes_attested says that some node is not attested."""
    good = _current_doc()["components"][0]
    nameless = {key: value for key, value in good.items() if key != "component_identifier"}
    numbered = {**good, "component_identifier": 7}
    doc = _current_doc(components=[{**good, "submodules": [nameless]}, None, numbered])
    result, claims, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, doc)
    assert code == 1
    _assert_refusal(result, claims)
    assert claims["submods"][""]["ear_tmif_appraisal"]["unattested_or_opaque_components"] == [
        "urn:test:component:a", "#/components/0/submodules/0", "#/components/1", "#/components/2",
    ]


def test_text_that_is_not_unicode_fails_and_the_refusal_is_still_plain_json(tmp_path, keypair, jwk_path, verifier):
    """Figure 3 types an identifier as tstr, and a tstr is valid UTF-8. JSON can
    smuggle in a lone surrogate, and a strict parser then rejects the whole
    token, so a Claimant could make a result that some readers cannot open."""
    doc = _current_doc()
    doc["components"][0]["component_identifier"] = "urn:test:\ud800"
    result, claims, _, code = _sign_result(tmp_path, keypair, jwk_path, verifier, doc)
    assert code == 1
    assert any("component_identifier is not valid Unicode text" in reason for reason in result["reasons"])
    assert claims["submods"][""]["ear_tmif_appraisal"]["verification_basis"] == "not_appraised"
    body = _b64url_decode(result["signed_result"]["jws"].split(".")[1]).decode("utf-8")
    assert not re.search(r"\\u[dD][89a-fA-F]", body), "an escaped surrogate is left in the token"


def test_the_thumbprint_names_the_selected_key_of_a_set(tmp_path, keypair, jwk_path, verifier):
    other = Ed25519PrivateKey.generate().public_key()
    other_x = _b64url(other.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    jwks = tmp_path / "jwks.json"
    jwks.write_text(json.dumps({"keys": [{**keypair[1], "kid": "another", "x": other_x}, keypair[1]]}), encoding="utf-8")
    _, alone, _, _ = _sign_result(tmp_path, keypair, jwk_path, verifier, _current_doc())
    json_path, jws_path = tmp_path / "doc.json", tmp_path / "doc.jws"
    result, code = _appraise(str(json_path), str(jws_path), "--jwks", str(jwks), "--sign-with", str(verifier[1]))
    _, of_set = _open(result["signed_result"]["jws"], result["signed_result"]["verifier_key"])
    assert code == 0
    assert of_set[APPRAISAL_CLAIM] == alone[APPRAISAL_CLAIM]


# ---------------------------------------------------------------------------
# The check that docs/tmif.md gives to a reader
# ---------------------------------------------------------------------------

def _run_page_check(folder: Path) -> subprocess.CompletedProcess:
    page = (ROOT / "docs" / "tmif.md").read_text(encoding="utf-8")
    section = page.split("## Sign the result\n")[1].split("\n## ")[0]
    (code,) = re.findall(r"```python\n(.*?)```", section, re.S)
    return subprocess.run([sys.executable, "-c", code], cwd=folder, capture_output=True, text=True, timeout=60)


def test_the_page_s_own_check_accepts_a_good_result_and_refuses_each_bad_one(tmp_path, keypair, jwk_path, verifier):
    """The check has to hold against a signer who never ran this tool, so each
    bad result here is well signed and lies in exactly one way."""
    _, claims, jws_path, _ = _sign_result(tmp_path, keypair, jwk_path, verifier, _current_doc())
    good_jws = jws_path.read_bytes()
    _break_signature(jws_path)
    broken_jws = jws_path.read_bytes()
    folder = tmp_path / "reader"
    (folder / "docs" / "tmif").mkdir(parents=True)
    (folder / "docs" / "tmif" / "claimant-public-key.jwk.json").write_text(json.dumps(keypair[1]), encoding="utf-8")

    def check(claims: dict, key: Ed25519PrivateKey, jws: bytes = good_jws) -> subprocess.CompletedProcess:
        signed = _load_tool().sign_claims(claims, key)
        (folder / "result.jwt").write_text(signed["jws"], encoding="utf-8")
        (folder / "verifier.jwk.json").write_text(json.dumps(signed["verifier_key"]), encoding="utf-8")
        (folder / "docs" / "tmif" / "grasp-tmif-claimant.jws").write_bytes(jws)
        return _run_page_check(folder)

    def about(jws: bytes) -> dict:
        named = {"alg": -16, "val": _b64url(hashlib.sha256(jws).digest())}
        return {**claims, APPRAISAL_CLAIM: {**claims[APPRAISAL_CLAIM], "endorsement": named}}

    good = check(claims, verifier[0])
    assert good.returncode == 0, good.stderr
    assert "/components/0 self_asserted" in good.stdout

    for why, refused in {
        "expired": check({**claims, "exp": int(time.time()) - 1}, verifier[0]),
        "says more": check({**claims, "ear_status": "affirming"}, verifier[0]),
        "speaking twice": check(claims, keypair[0]),
        "another document": check(about(broken_jws), verifier[0]),
        # A result about a document that nobody signed, which names it correctly.
        "InvalidSignature": check(about(broken_jws), verifier[0], broken_jws),
    }.items():
        assert refused.returncode != 0 and why in refused.stderr, (why, refused.stderr)

    check(claims, verifier[0])
    (folder / "verifier.jwk.json").write_text(json.dumps(keypair[1]), encoding="utf-8")
    assert "InvalidSignature" in _run_page_check(folder).stderr, "a result that this key did not sign"


# ---------------------------------------------------------------------------
# Who may sign, and when
# ---------------------------------------------------------------------------

def _refused(*args: str) -> str:
    proc = _run(*args)
    assert proc.returncode == 2, proc.stdout or proc.stderr
    assert proc.stdout == "", "a usage error prints no appraisal"
    assert "Traceback" not in proc.stderr
    return proc.stderr


def test_the_key_that_signed_the_endorsement_cannot_sign_the_result(tmp_path, keypair, jwk_path):
    """The same party speaking twice is not a second opinion."""
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _current_doc(), keypair[0], KID)
    own = _write_pem(tmp_path, "claimant.pem", keypair[0])
    assert "signed the endorsement" in _refused(
        str(json_path), str(jws_path), "--jwk", str(jwk_path), "--sign-with", str(own),
    )


def test_the_own_key_is_refused_even_when_the_key_set_does_not_name_it(tmp_path, keypair):
    """The check reads the signature, not the key file, so a JWK Set without
    the Claimant's key does not get round it."""
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _current_doc(), keypair[0], KID)
    own = _write_pem(tmp_path, "claimant.pem", keypair[0])
    empty = tmp_path / "jwks.json"
    empty.write_text('{"keys": []}', encoding="utf-8")
    assert "signed the endorsement" in _refused(
        str(json_path), str(jws_path), "--jwks", str(empty), "--sign-with", str(own),
    )


@pytest.mark.parametrize("extra", [["--now", "2026-11-05T00:00:00Z"], [ACCEPT]], ids=["now", "revision-00"])
def test_a_signed_result_takes_neither_another_clock_nor_revision_00(tmp_path, keypair, jwk_path, verifier, extra):
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _current_doc(), keypair[0], KID)
    message = _refused(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--sign-with", str(verifier[1]), *extra)
    assert extra[0] in message


@pytest.mark.parametrize("kind", ["missing", "url", "public", "encrypted", "p256", "text"])
def test_a_key_the_tool_cannot_sign_with_is_a_usage_error(tmp_path, keypair, jwk_path, kind):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "bad.pem"
    if kind == "public":
        path.write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    elif kind == "encrypted":
        _write_pem(tmp_path, "bad.pem", key, password=b"example")
    elif kind == "p256":
        _write_pem(tmp_path, "bad.pem", ec.generate_private_key(ec.SECP256R1()))
    elif kind == "text":
        path.write_text("super-secret-text", encoding="utf-8")
    source = "https://example.com/key.pem" if kind == "url" else str(path)
    json_path, jws_path = _write_endorsement(tmp_path, "doc", _current_doc(), keypair[0], KID)
    message = _refused(str(json_path), str(jws_path), "--jwk", str(jwk_path), "--sign-with", source)
    assert source in message
    assert "super-secret-text" not in message


@pytest.mark.parametrize("x,thumbprint", [
    # RFC 8037, appendix A.3.
    ("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"),
    # The thumbprint docs/tmif.md publishes for the Claimant's key.
    (json.loads(REAL_JWK.read_text(encoding="utf-8"))["x"], "JCFPsokLQlGwrvkymyA4X8ZGzRTngLqqBV9y-opAD0w"),
], ids=["rfc8037", "claimant"])
def test_the_key_identifier_is_the_rfc_7638_thumbprint(x, thumbprint):
    jwk = _load_tool().verifier_jwk(Ed25519PublicKey.from_public_bytes(_b64url_decode(x)))
    assert jwk == {"kty": "OKP", "crv": "Ed25519", "x": x, "kid": thumbprint, "use": "sig", "alg": "EdDSA"}
