#!/usr/bin/env python3
"""Offline tests for ots_upgrade_watch.py (network is monkeypatched).

Run: python3 -m unittest test_ots_upgrade_watch -v
 or: python3 -m pytest test_ots_upgrade_watch.py
"""
import argparse
import base64
import hashlib
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import ots_upgrade_watch as w


def varbytes(b):
    assert len(b) < 128
    return bytes([len(b)]) + b


def attestation(tag, payload):
    return b"\x00" + tag + varbytes(payload)


def varuint(n):
    enc = b""
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            enc += bytes([byte | 0x80])
        else:
            return enc + bytes([byte])


DIGEST = hashlib.sha256(b"checkpoint").hexdigest()
PENDING_PROOF = base64.b64encode(
    b"\xf0" + varbytes(b"\x01\x02") + b"\x02"
    + attestation(w.TAG_PENDING, b"https://calendar.example")
).decode()
# Bitcoin attestation payload = varuint block height (800000).
HEIGHT_ENC = varuint(800000)
BITCOIN_PROOF = base64.b64encode(
    b"\x02" + attestation(w.TAG_BITCOIN, HEIGHT_ENC)).decode()
FORK_PROOF = base64.b64encode(
    b"\xff" + attestation(w.TAG_PENDING, b"https://calendar.example")
    + attestation(w.TAG_BITCOIN, HEIGHT_ENC)).decode()

NOW = datetime(2026, 1, 1, 21, 0, tzinfo=timezone.utc)


def cp(proof, status="pending", created="2026-01-01T19:10:58Z", seq=1):
    return {"checkpoint_seq": seq, "checkpoint_hash": DIGEST,
            "created_at": created,
            "anchor": {"ots": {"status": status, "digest": DIGEST,
                               "calendars": [{
                                   "calendar": "https://calendar.example",
                                   "status": status,
                                   "proof_b64": proof}]}}}


class ProofParsingTest(unittest.TestCase):
    def test_pending_proof_parses(self):
        atts = w.proof_attestations(PENDING_PROOF, DIGEST)
        self.assertEqual([a["kind"] for a in atts], ["pending"])

    def test_pending_commitment_is_transformed_message(self):
        atts = w.proof_attestations(PENDING_PROOF, DIGEST)
        self.assertEqual(
            atts[0]["message_hex"],
            hashlib.sha256(bytes.fromhex(DIGEST) + b"\x01\x02").hexdigest())

    def test_garbage_proof_is_empty(self):
        self.assertEqual(w.proof_attestations("!!!", DIGEST), [])

    def test_fork_proof_both_branches(self):
        kinds = [a["kind"] for a in w.proof_attestations(FORK_PROOF, DIGEST)]
        self.assertEqual(kinds, ["pending", "bitcoin"])


class StatusTest(unittest.TestCase):
    def test_pending_status(self):
        status, _ = w.checkpoint_ots_status(cp(PENDING_PROOF), probe=False)
        self.assertEqual(status, "pending")

    def test_bitcoin_status_and_height(self):
        status, detail = w.checkpoint_ots_status(cp(BITCOIN_PROOF),
                                                 probe=False)
        self.assertEqual(status, "bitcoin_anchored")
        self.assertEqual(detail["bitcoin_height"], 800000)

    def test_probe_upgrade_detected(self):
        # Upgrade seen via calendar probe even though the stored
        # proof is still pending.
        fake = lambda uri, commitment: [  # noqa: E731
            {"kind": "bitcoin", "message_hex": commitment,
             "payload": HEIGHT_ENC}]
        with mock.patch.object(w, "probe_upgrade", fake):
            status, _ = w.checkpoint_ots_status(cp(PENDING_PROOF),
                                                probe=True)
        self.assertEqual(status, "bitcoin_anchored")


class EvaluateTest(unittest.TestCase):
    def test_fresh_pending_silent(self):
        lines, _, status, _ = w.evaluate(cp(PENDING_PROOF), {}, now=NOW,
                                         probe=False)
        self.assertEqual(lines, [])
        self.assertEqual(status, "pending")

    def test_upgrade_alerts_once(self):
        _, state, _, _ = w.evaluate(cp(PENDING_PROOF), {}, now=NOW,
                                    probe=False)
        lines, state, _, _ = w.evaluate(cp(BITCOIN_PROOF), state, now=NOW,
                                        probe=False)
        self.assertEqual(len(lines), 1)
        self.assertIn("OTS UPGRADED", lines[0])
        self.assertIn("800000", lines[0])
        lines2, _, _, _ = w.evaluate(cp(BITCOIN_PROOF), state, now=NOW,
                                     probe=False)
        self.assertEqual(lines2, [])

    def test_pending_over_7_days_alerts(self):
        old = (NOW - timedelta(days=8)).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines, _, _, _ = w.evaluate(cp(PENDING_PROOF, created=old), {},
                                    now=NOW, probe=False)
        self.assertEqual(len(lines), 1)
        self.assertIn("PENDING >7 DAYS", lines[0])

    def test_failed_over_24h_alerts(self):
        old = (NOW - timedelta(days=8)).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines, _, _, _ = w.evaluate(
            cp("", status="submission_failed", created=old), {},
            now=NOW, probe=False)
        self.assertEqual(len(lines), 1)
        self.assertIn("SUBMISSION STUCK", lines[0])

    def test_recent_not_submitted_silent(self):
        recent = (NOW - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines, _, _, _ = w.evaluate(
            cp("", status="not_submitted", created=recent), {},
            now=NOW, probe=False)
        self.assertEqual(lines, [])

    def test_sunset_alerts_once(self):
        sunset = w.parse_sunset("2026-02-01")
        after = datetime(2026, 2, 2, tzinfo=timezone.utc)
        lines, state, _, _ = w.evaluate(cp(PENDING_PROOF), {}, now=after,
                                        probe=False, sunset=sunset)
        self.assertTrue(any("EXPIRED" in line for line in lines))
        lines2, _, _, _ = w.evaluate(cp(PENDING_PROOF), state, now=after,
                                     probe=False, sunset=sunset)
        self.assertFalse(any("EXPIRED" in line for line in lines2))

    def test_no_sunset_no_expiry(self):
        after = datetime(2030, 1, 1, tzinfo=timezone.utc)
        lines, _, _, _ = w.evaluate(cp(PENDING_PROOF), {}, now=after,
                                    probe=False)
        self.assertFalse(any("EXPIRED" in line for line in lines))


class ConfigTest(unittest.TestCase):
    def _args(self, **kw):
        base = dict(checkpoint_url=None, config=None, state=None,
                    sunset=None)
        base.update(kw)
        return argparse.Namespace(**base)

    def test_no_endpoint_no_default(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            cfg = w.resolve_config(self._args())
        self.assertIsNone(cfg["checkpoint_url"])
        self.assertEqual(cfg["state_file"], w.DEFAULT_STATE_FILE)

    def test_cli_beats_env_and_file(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            cfg_path.write_text(json.dumps({
                "checkpoint_url": "https://example.com/from-file",
                "state_file": "from-file.json",
                "sunset": "2026-06-01"}))
            env = {"OTS_CHECKPOINT_URL": "https://example.com/from-env"}
            with mock.patch.dict(os.environ, env, clear=True):
                cfg = w.resolve_config(self._args(
                    checkpoint_url="https://example.com/from-cli",
                    config=str(cfg_path)))
            self.assertEqual(cfg["checkpoint_url"],
                             "https://example.com/from-cli")
            self.assertEqual(cfg["state_file"], "from-file.json")
            self.assertEqual(cfg["sunset"].date().isoformat(),
                             "2026-06-01")

    def test_missing_endpoint_is_usage_error(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(SystemExit) as ctx:
                w.main(["--check"])
        self.assertEqual(ctx.exception.code, 2)

    def test_state_round_trip(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "nested" / "state.json"
            w.save_state({"checkpoints": {"1": {"status": "pending"}}},
                         str(path))
            self.assertEqual(w.load_state(str(path)),
                             {"checkpoints": {"1": {"status": "pending"}}})
            self.assertEqual(w.load_state(str(Path(td) / "nope.json")), {})


if __name__ == "__main__":
    unittest.main()
