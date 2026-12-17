# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CodeTonight SA
"""Tests for ``tools/grasp-amep-verdict-check``, a stand-alone check of the
signature and the bindings of an AMEP verdict. The tool itself is Apache-2.0
(see its own header and the README Licence section).

Most tests run the tool as a reader would, through ``subprocess``, and read
its output. A few import it to test ``pae``, ``jcs`` and ``check`` directly.

Every case here is built inside the tests. No AMEP file is read or copied.
Every signature comes from a key whose seed is the SHA-256 of a sentence that
says the seed protects nothing. The tests build each statement's RFC 8785
form, each pre-authentication encoding and each digest with their own code,
not the tool's, so a fault shared by the two would still show.

The tool needs the optional ``cryptography`` package, so this whole file is
skipped cleanly without it, as ``test_tmif_evaluate.py`` is.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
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
TOOL = ROOT / "tools" / "grasp-amep-verdict-check"

SEED_SENTENCE = b"This test seed protects nothing: it is printed in the GRASP test suite for anyone to read."
OTHER_SEED_SENTENCE = b"This second test seed protects nothing either: it is printed in the same file."
KEYID = "test-reviewer"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
FILES = ("packet.json", "keys.json", "reviewer-key.json", "verdict.dsse.json")

PACKET = b'{"case": "a synthetic test packet", "amount": "900.00", "payee": "an example payee"}\n'
SAID_PRESERVED = {"blame": None, "gaps": [], "invariant": "-", "outcome": "preserved"}
SAID_VIOLATED = {"blame": "agent", "gaps": [], "invariant": "I2", "outcome": "violated"}

# The tool's fixed text, written out here so that a change to it fails a test.
NOT_CHECKED_LINE = (
    "not checked: that the verdict follows from the packet (that needs an AMEP verifier); "
    "who holds the signing key; whether the key is a published test key"
)
READING_LINE = (
    "reading: a pass shows that these bytes were signed with the key that reviewer-key.json "
    "gives, and that the statement names this packet and this key set. It does not show who "
    "holds that key, and it does not show that the verdict is right."
)
# Words that would grade a verdict, or label a root beyond what was checked.
GRADING_WORDS = (
    "correct", "incorrect", "wrong", "verified", "trusted", "trustworthy", "exogenous", "anchor",
    "anchored", "upheld", "accepted", "approved", "endorsed", "genuine", "preserved", "violated",
)


# ---------------------------------------------------------------------------
# Building cases, with the tests' own code
# ---------------------------------------------------------------------------

def _private_key(sentence: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(sentence).digest())


def _public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


KEY = _private_key(SEED_SENTENCE)
OTHER_KEY = _private_key(OTHER_SEED_SENTENCE)
KEY_SET = {"test-consumer": {"alg": "Ed25519", "clock_skew": 0, "roles": ["approver"], "x": _public_hex(KEY)}}


def _rfc8785(value) -> bytes:
    """RFC 8785 form of the values built here: ASCII member names, no floats."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _pae(payload_type: str, payload: bytes) -> bytes:
    kind = payload_type.encode("utf-8")
    return b" ".join([b"DSSEv1", str(len(kind)).encode(), kind, str(len(payload)).encode(), payload])


def _statement(verdict: dict, packet: bytes = PACKET, key_set: object = KEY_SET) -> dict:
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://example.com/synthetic-verdict/v1",
        "subject": [{"digest": {"sha256": _sha256(packet)}, "name": "synthetic-packet"}],
        "predicate": {
            "keyset": {"sha256": _sha256(_rfc8785(key_set))},
            "packet": {"sha256": _sha256(packet)},
            "verdict": verdict,
        },
    }


def _envelope(payload: bytes, key: Ed25519PrivateKey = KEY, keyid: str = KEYID, form: str = "base64") -> dict:
    signature = key.sign(_pae(PAYLOAD_TYPE, payload))
    text = signature.hex() if form == "hex" else base64.b64encode(signature).decode("ascii")
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyid": keyid, "sig": text}],
    }


DEFAULT = object()  # "build the usual value", so that None can be written as JSON null


def _write_case(folder: Path, *, verdict: dict = SAID_PRESERVED, payload: bytes | None = None,
                envelope: object = DEFAULT, packet: bytes = PACKET, key_set: object = KEY_SET,
                reviewer: object = DEFAULT) -> Path:
    """Write the four files of one case. By default every check passes."""
    folder.mkdir(parents=True)
    payload = _rfc8785(_statement(verdict)) if payload is None else payload
    envelope = _envelope(payload) if envelope is DEFAULT else envelope
    reviewer = {KEYID: _public_hex(KEY)} if reviewer is DEFAULT else reviewer
    (folder / "packet.json").write_bytes(packet)
    (folder / "keys.json").write_text(json.dumps(key_set, indent=1) + "\n", encoding="utf-8")
    (folder / "reviewer-key.json").write_text(json.dumps(reviewer) + "\n", encoding="utf-8")
    (folder / "verdict.dsse.json").write_text(json.dumps(envelope, indent=1) + "\n", encoding="utf-8")
    return folder


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(TOOL), *args], capture_output=True, text=True,
                          cwd=str(ROOT), timeout=60)


def _lines(folder: Path) -> tuple[list[str], int]:
    proc = _run(str(folder))
    assert "Traceback" not in proc.stderr, proc.stderr
    return proc.stdout.rstrip("\n").split("\n"), proc.returncode


def _json(folder: Path) -> tuple[dict, int]:
    proc = _run(str(folder), "--json")
    assert "Traceback" not in proc.stderr, proc.stderr
    return json.loads(proc.stdout), proc.returncode


def _assert_unusable(proc: subprocess.CompletedProcess) -> None:
    """Exit 2: one plain line on stderr, nothing on stdout, no traceback."""
    assert proc.returncode == 2, (proc.returncode, proc.stdout[-300:], proc.stderr[-300:])
    assert proc.stdout == ""
    assert proc.stderr.startswith("error: ")
    assert proc.stderr.count("\n") == 1, proc.stderr


def _load_tool():
    loader = SourceFileLoader("grasp_amep_verdict_check", str(TOOL))
    module = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# A pass, and what every output ends with
# ---------------------------------------------------------------------------

def test_a_case_that_holds_passes_with_the_expected_lines(tmp_path):
    payload = _rfc8785(_statement(SAID_PRESERVED))
    lines, code = _lines(_write_case(tmp_path / "case"))
    assert code == 0
    assert lines == [
        f"0 root id: amep:sha256:{_sha256(payload)}",
        f"1 signature: ok (keyid {KEYID}, Ed25519 over the DSSE pre-authentication encoding)",
        f"2 binding, packet: ok ({_sha256(PACKET)})",
        f"2 binding, key set: ok ({_sha256(_rfc8785(KEY_SET))})",
        "payload is in RFC 8785 form: True",
        "checks 1 and 2: pass",
        NOT_CHECKED_LINE,
        READING_LINE,
    ]


def test_json_output_ends_with_what_was_not_checked_and_the_reading(tmp_path):
    folder = _write_case(tmp_path / "case")
    result, code = _json(folder)
    assert code == 0
    assert result["checks_1_and_2"] == "pass"
    assert result["root_id"] == "amep:sha256:" + _sha256(_rfc8785(_statement(SAID_PRESERVED)))
    assert list(result)[-2:] == ["not_checked", "reading"]
    assert "not checked: " + "; ".join(result["not_checked"]) == NOT_CHECKED_LINE
    assert "reading: " + result["reading"] == READING_LINE


def test_a_failing_case_ends_with_the_same_two_lines(tmp_path):
    lines, code = _lines(_write_case(tmp_path / "case", packet=PACKET + b" "))
    assert code == 1
    assert lines[-3:] == ["checks 1 and 2: fail", NOT_CHECKED_LINE, READING_LINE]


def test_the_importable_check_returns_a_dict(tmp_path):
    folder = _write_case(tmp_path / "case")
    tool = _load_tool()
    result = tool.check(*((folder / name).read_bytes() for name in FILES))
    assert isinstance(result, dict)
    assert result["checks_1_and_2"] == "pass"
    assert result["signature"]["signatures"] == [{"keyid": KEYID, "result": "ok"}]
    assert tool.main([str(folder)]) == 0


# ---------------------------------------------------------------------------
# Check 2: the bindings
# ---------------------------------------------------------------------------

def test_a_changed_packet_fails_the_packet_binding(tmp_path):
    changed = PACKET.replace(b"900.00", b"990.00")
    lines, code = _lines(_write_case(tmp_path / "case", packet=changed))
    assert code == 1
    assert lines[1].startswith("1 signature: ok")
    assert lines[2] == f"2 binding, packet: FAIL ({_sha256(changed)}; the statement names {_sha256(PACKET)})"
    assert lines[3].startswith("2 binding, key set: ok")


def test_a_changed_key_set_fails_the_key_set_binding(tmp_path):
    changed = copy.deepcopy(KEY_SET)
    changed["test-consumer"]["clock_skew"] = 1
    lines, code = _lines(_write_case(tmp_path / "case", key_set=changed))
    assert code == 1
    assert lines[2].startswith("2 binding, packet: ok")
    assert lines[3].startswith(f"2 binding, key set: FAIL ({_sha256(_rfc8785(changed))};")


def test_the_key_set_binding_reads_rfc_8785_form_not_the_file_bytes(tmp_path):
    """Control: the same key set, written with other spacing and member order, still binds."""
    folder = _write_case(tmp_path / "case")
    member = KEY_SET["test-consumer"]
    reordered = {"test-consumer": {name: member[name] for name in reversed(sorted(member))}}
    (folder / "keys.json").write_text(json.dumps(reordered, indent=4), encoding="utf-8")
    lines, code = _lines(folder)
    assert code == 0, lines
    assert lines[3] == f"2 binding, key set: ok ({_sha256(_rfc8785(KEY_SET))})"


def test_the_in_toto_subject_is_not_read(tmp_path):
    """The packet binding reads predicate.packet.sha256 only, as the tool and the
    page say. A subject that names another packet does not change the result."""
    statement = _statement(SAID_PRESERVED)
    statement["subject"][0]["digest"]["sha256"] = _sha256(b"another packet")
    lines, code = _lines(_write_case(tmp_path / "case", payload=_rfc8785(statement)))
    assert code == 0, lines
    assert lines[2] == f"2 binding, packet: ok ({_sha256(PACKET)})"


# ---------------------------------------------------------------------------
# Check 1: the signature
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("form", ["base64", "hex"])
def test_base64_and_hex_signatures_both_pass(tmp_path, form):
    payload = _rfc8785(_statement(SAID_PRESERVED))
    lines, code = _lines(_write_case(tmp_path / "case", envelope=_envelope(payload, form=form)))
    assert code == 0, lines
    assert lines[1].startswith("1 signature: ok")


def test_a_signature_by_another_key_fails(tmp_path):
    payload = _rfc8785(_statement(SAID_PRESERVED))
    lines, code = _lines(_write_case(tmp_path / "case", envelope=_envelope(payload, key=OTHER_KEY)))
    assert code == 1
    assert lines[1] == f"1 signature: FAIL (keyid {KEYID}: the signature does not verify under this key)"
    assert lines[2].startswith("2 binding, packet: ok") and lines[3].startswith("2 binding, key set: ok")


def test_an_unknown_keyid_fails(tmp_path):
    payload = _rfc8785(_statement(SAID_PRESERVED))
    lines, code = _lines(_write_case(tmp_path / "case", envelope=_envelope(payload, keyid="someone-else")))
    assert code == 1
    assert lines[1] == "1 signature: FAIL (keyid someone-else: reviewer-key.json gives no key for this keyid)"


def test_a_changed_payload_fails_the_signature(tmp_path):
    """The signature covers the payload: a payload changed after signing fails check 1."""
    payload = _rfc8785(_statement(SAID_PRESERVED))
    envelope = _envelope(payload)
    envelope["payload"] = base64.b64encode(_rfc8785(_statement(SAID_VIOLATED))).decode("ascii")
    lines, code = _lines(_write_case(tmp_path / "case", envelope=envelope))
    assert code == 1
    assert lines[1].startswith("1 signature: FAIL")


def test_a_second_signature_that_fails_fails_check_1(tmp_path):
    payload = _rfc8785(_statement(SAID_PRESERVED))
    envelope = _envelope(payload)
    envelope["signatures"].append(_envelope(payload, key=OTHER_KEY)["signatures"][0])
    lines, code = _lines(_write_case(tmp_path / "case", envelope=envelope))
    assert code == 1
    assert lines[1].startswith("1 signature: ok") and lines[2].startswith("1 signature: FAIL")


def test_an_envelope_with_no_signature_fails(tmp_path):
    envelope = _envelope(_rfc8785(_statement(SAID_PRESERVED)))
    envelope["signatures"] = []
    lines, code = _lines(_write_case(tmp_path / "case", envelope=envelope))
    assert code == 1
    assert lines[1] == "1 signature: FAIL (the envelope holds no signature)"


def test_a_signature_that_is_neither_base64_nor_hex_fails(tmp_path):
    envelope = _envelope(_rfc8785(_statement(SAID_PRESERVED)))
    envelope["signatures"][0]["sig"] = "not a signature!"
    lines, code = _lines(_write_case(tmp_path / "case", envelope=envelope))
    assert code == 1
    assert lines[1] == f"1 signature: FAIL (keyid {KEYID}: the signature is neither base64 nor 128 hex characters)"


# ---------------------------------------------------------------------------
# Reporting RFC 8785 form, and the pre-authentication encoding
# ---------------------------------------------------------------------------

def test_a_payload_not_in_rfc_8785_form_is_reported_and_does_not_fail(tmp_path):
    payload = json.dumps(_statement(SAID_PRESERVED), indent=2).encode("utf-8")
    lines, code = _lines(_write_case(tmp_path / "case", payload=payload))
    assert code == 0, lines
    assert lines[4] == "payload is in RFC 8785 form: False"
    assert lines[0] == f"0 root id: amep:sha256:{_sha256(payload)}"


def test_the_pre_authentication_encoding_matches_bytes_written_by_hand():
    tool = _load_tool()
    assert tool.pae("type", b"hello") == b"DSSEv1 4 type 5 hello"
    assert tool.pae("", b"") == b"DSSEv1 0  0 "


def test_rfc_8785_orders_member_names_by_utf16_code_units():
    """U+1F600 is written in UTF-16 as D83D DE00, which sorts before U+E000.
    Code-point order would put U+E000 first."""
    tool = _load_tool()
    value = {"\ue000": 1, "\U0001f600": 2, "b": [True, None, "x"], "a": {"c": -7}}
    assert tool.jcs(value) == '{"a":{"c":-7},"b":[true,null,"x"],"\U0001f600":2,"\ue000":1}'.encode("utf-8")


# ---------------------------------------------------------------------------
# The opposite-verdict control
# ---------------------------------------------------------------------------

def _mask_root_id(text: str) -> str:
    return re.sub(r"amep:sha256:[0-9a-f]{64}", "amep:sha256:<root id>", text)


def test_the_opposite_verdict_passes_the_same_checks(tmp_path):
    """Two statements for the same packet and key set, with opposite verdicts,
    signed with the same key. Checks 1 and 2 cannot tell them apart: both pass
    with exit 0, only the root id differs, and neither output grades the verdict."""
    said_preserved = _write_case(tmp_path / "said-preserved", verdict=SAID_PRESERVED)
    said_violated = _write_case(tmp_path / "said-violated", verdict=SAID_VIOLATED)

    plain = {name: _run(str(folder)) for name, folder in (("p", said_preserved), ("v", said_violated))}
    as_json = {name: _run(str(folder), "--json") for name, folder in (("p", said_preserved), ("v", said_violated))}
    for proc in (*plain.values(), *as_json.values()):
        assert proc.returncode == 0, proc.stdout + proc.stderr

    # Only the root id differs, in the plain output and in the JSON output.
    assert plain["p"].stdout.split("\n")[0] != plain["v"].stdout.split("\n")[0]
    assert _mask_root_id(plain["p"].stdout) == _mask_root_id(plain["v"].stdout)
    first, second = json.loads(as_json["p"].stdout), json.loads(as_json["v"].stdout)
    assert first.pop("root_id") != second.pop("root_id")
    assert first == second

    # Neither output holds a word that grades the verdict, and every line
    # that mentions the verdict says what is not shown.
    for proc in (*plain.values(), *as_json.values()):
        words = set(re.findall(r"[a-z]+", proc.stdout.lower()))
        assert not words & set(GRADING_WORDS), words & set(GRADING_WORDS)
    for line in plain["p"].stdout.split("\n"):
        if "verdict" in line:
            assert line in (NOT_CHECKED_LINE, READING_LINE), line


# ---------------------------------------------------------------------------
# Input that cannot be used: exit 2, one line, no traceback
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("missing", FILES)
def test_each_missing_file_exits_2(tmp_path, missing):
    folder = _write_case(tmp_path / "case")
    (folder / missing).unlink()
    proc = _run(str(folder))
    _assert_unusable(proc)
    assert missing in proc.stderr


@pytest.mark.parametrize("number", ["1.5", "1e3", "NaN", "9007199254740993"])
def test_a_number_outside_the_rfc_8785_rule_in_the_key_set_exits_2(tmp_path, number):
    folder = _write_case(tmp_path / "case")
    (folder / "keys.json").write_text('{"test-consumer": {"clock_skew": %s}}' % number, encoding="utf-8")
    proc = _run(str(folder))
    _assert_unusable(proc)
    assert "keys.json" in proc.stderr


@pytest.mark.parametrize("name", FILES[1:])
def test_a_file_that_is_not_json_exits_2(tmp_path, name):
    folder = _write_case(tmp_path / "case")
    (folder / name).write_text("{ not json", encoding="utf-8")
    proc = _run(str(folder))
    _assert_unusable(proc)
    assert name in proc.stderr


def _with_a_name_twice(text: str, member: str) -> str:
    """JSON object text with one more member, whose name the object already holds."""
    body = text.rstrip()
    assert body.endswith("}")
    return body[:-1] + ", " + member + "}"


NAME_TWICE = {
    "keys.json": '"test-consumer": {}',
    "reviewer-key.json": f'"{KEYID}": "{_public_hex(OTHER_KEY)}"',
    "verdict.dsse.json": '"payloadType": "text/plain"',
}


@pytest.mark.parametrize("name", [*NAME_TWICE, "the statement"])
def test_a_member_name_given_twice_exits_2(tmp_path, name):
    """Two readers could take different values from such an object, so the
    tool refuses it instead of checking one reading of it. Without the refusal
    each of these cases would be checked on its last value and exit 1."""
    if name == "the statement":
        statement = _rfc8785(_statement(SAID_PRESERVED)).decode("utf-8")
        folder = _write_case(tmp_path / "case", payload=_with_a_name_twice(statement, '"predicate": {}').encode())
    else:
        folder = _write_case(tmp_path / "case")
        path = folder / name
        path.write_text(_with_a_name_twice(path.read_text(encoding="utf-8"), NAME_TWICE[name]), encoding="utf-8")
    proc = _run(str(folder))
    _assert_unusable(proc)
    assert "twice" in proc.stderr


def test_a_folder_that_does_not_exist_exits_2(tmp_path):
    _assert_unusable(_run(str(tmp_path / "no-such-folder")))


@pytest.mark.parametrize("args", [[], ["one", "two"], ["--no-such-switch", "."]])
def test_a_usage_error_exits_2_with_one_line(args):
    _assert_unusable(_run(*args))


def test_without_the_cryptography_package_the_tool_exits_2(tmp_path):
    folder = _write_case(tmp_path / "case")
    blocker = (
        "import runpy, sys\n"
        "class Block:\n"
        "    def find_spec(self, name, path=None, target=None):\n"
        "        if name == 'cryptography' or name.startswith('cryptography.'):\n"
        "            raise ImportError('blocked for this test')\n"
        "        return None\n"
        "sys.meta_path.insert(0, Block())\n"
        "sys.argv = [sys.argv[1], sys.argv[2]]\n"
        "runpy.run_path(sys.argv[0], run_name='__main__')\n"
    )
    proc = subprocess.run([sys.executable, "-c", blocker, str(TOOL), str(folder)],
                          capture_output=True, text=True, timeout=60)
    _assert_unusable(proc)
    assert "cryptography" in proc.stderr


# ---------------------------------------------------------------------------
# No wrong shape crashes the tool
# ---------------------------------------------------------------------------

WRONG_VALUES = (None, 5, 2.5, True, [1], {"a": 1}, "")


def _set_envelope(field):
    def apply(case: dict, value) -> None:
        if field == "signature":
            case["envelope"]["signatures"][0] = value
        elif field in ("keyid", "sig"):
            case["envelope"]["signatures"][0][field] = value
        else:
            case["envelope"][field] = value
    return apply


def _set_statement(path):
    """Change one field of the statement, then sign the changed statement, so
    that only the shape is wrong."""
    def apply(case: dict, value) -> None:
        statement = _statement(SAID_PRESERVED)
        if not path:
            statement = value
        else:
            target = statement
            for step in path[:-1]:
                target = target[step]
            target[path[-1]] = value
        case["envelope"] = _envelope(json.dumps(statement).encode("utf-8"))
    return apply


def _set_reviewer(whole: bool):
    def apply(case: dict, value) -> None:
        case["reviewer"] = value if whole else {KEYID: value}
    return apply


def _set_whole(name: str):
    def apply(case: dict, value) -> None:
        case[name] = value
    return apply


SHAPE_FIELDS = {
    "envelope": _set_whole("envelope"),
    "envelope.payloadType": _set_envelope("payloadType"),
    "envelope.payload": _set_envelope("payload"),
    "envelope.signatures": _set_envelope("signatures"),
    "envelope.signatures[0]": _set_envelope("signature"),
    "envelope.signatures[0].keyid": _set_envelope("keyid"),
    "envelope.signatures[0].sig": _set_envelope("sig"),
    "statement": _set_statement(()),
    "statement.predicate": _set_statement(("predicate",)),
    "statement.predicate.packet": _set_statement(("predicate", "packet")),
    "statement.predicate.packet.sha256": _set_statement(("predicate", "packet", "sha256")),
    "statement.predicate.keyset": _set_statement(("predicate", "keyset")),
    "statement.predicate.keyset.sha256": _set_statement(("predicate", "keyset", "sha256")),
    "reviewer-key": _set_reviewer(True),
    "reviewer-key[keyid]": _set_reviewer(False),
    "keys": _set_whole("key_set"),
    "packet": _set_whole("packet"),
}
SHAPE_CASES = [(field, value) for field in SHAPE_FIELDS for value in WRONG_VALUES]


@pytest.mark.parametrize(
    "field,value", SHAPE_CASES, ids=[f"{field}-{json.dumps(value)}" for field, value in SHAPE_CASES],
)
def test_no_wrong_shape_crashes_the_tool(tmp_path, field, value):
    """Whatever a field holds, the tool exits 1 or 2 and prints no traceback.
    Exit 1 still ends with the reading; exit 2 prints one line on stderr."""
    case = {"envelope": _envelope(_rfc8785(_statement(SAID_PRESERVED))), "reviewer": DEFAULT,
            "key_set": KEY_SET, "packet": PACKET}
    SHAPE_FIELDS[field](case, copy.deepcopy(value))
    if field == "packet":
        case["packet"] = json.dumps(value).encode("utf-8")
    folder = _write_case(tmp_path / "case", envelope=case["envelope"], reviewer=case["reviewer"],
                         key_set=case["key_set"], packet=case["packet"])

    proc = _run(str(folder))
    assert proc.returncode in (1, 2), (proc.returncode, proc.stdout[-300:])
    assert "Traceback" not in proc.stderr, proc.stderr[-600:]
    if proc.returncode == 2:
        _assert_unusable(proc)
    else:
        assert proc.stdout.rstrip("\n").endswith(READING_LINE)
