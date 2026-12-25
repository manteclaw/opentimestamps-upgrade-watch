#!/usr/bin/env python3
"""Watch an OpenTimestamps checkpoint proof until it anchors in Bitcoin.

Submitting a hash to an OpenTimestamps calendar gives only a PENDING
attestation: the calendar has promised to aggregate the commitment
into a Bitcoin transaction, but no Bitcoin anchoring exists yet.
Anchoring exists only once the proof upgrades to a Bitcoin
attestation (which carries the block height).

This tool fetches a "latest checkpoint" JSON endpoint, parses each
calendar proof (an OpenTimestamps timestamp tree), follows pending
attestations to their calendars (``/timestamp/<commitment>``) to
check for an upgrade, and reports ONLY state changes worth waking
for:

  - a checkpoint's proof upgrades to a Bitcoin attestation
  - submission_failed / not_submitted persists more than 24 hours
  - a proof stays pending more than 7 days (calendars normally
    aggregate into Bitcoin within hours; a week means stuck)
  - an optional operator-set sunset date is reached (so a scheduled
    watch never continues silently past its review date)

Silent otherwise in ``--check`` mode (the cron mode). Full status
with no flag. State is a small JSON file recording per-checkpoint
status plus "alerted" flags, so each event alerts exactly once. A
calendar 404 on the upgrade probe means "not aggregated yet", never
an error alert. If the checkpoint endpoint itself cannot be fetched,
the tool exits 1 with the error on stderr so the caller (cron,
systemd, a monitoring wrapper) can classify it.

The checkpoint endpoint is required configuration -- there is no
default. Supply it with ``--checkpoint-url``, the
``OTS_CHECKPOINT_URL`` environment variable, or a JSON config file
(see README.md). The endpoint must return JSON of the form::

    {"checkpoint": {
        "checkpoint_seq": 42,
        "checkpoint_hash": "<hex digest>",
        "created_at": "2026-01-01T00:00:00Z",
        "anchor": {"ots": {
            "status": "pending",
            "digest": "<hex digest>",
            "calendars": [
                {"calendar": "https://calendar.example",
                 "status": "pending",
                 "proof_b64": "<base64 OTS timestamp tree>"}]}}}}

Standard library only.
"""
import argparse
import base64
import hashlib
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_STATE_FILE = "./ots-watch-state.json"
STUCK_PENDING_SECS = 7 * 86400
FAILED_ALERT_SECS = 86400
USER_AGENT = "ots-upgrade-watch/1.0"

# OTS attestation tags (8 bytes each).
TAG_BITCOIN = bytes.fromhex("0588960d73d71901")
TAG_LITECOIN = bytes.fromhex("0688960d73d71901")
TAG_ETHEREUM = bytes.fromhex("3083960d73d71a01")
TAG_PENDING = bytes.fromhex("83dfe30d2ef90c8e")
TAG_NAMES = {TAG_BITCOIN: "bitcoin", TAG_LITECOIN: "litecoin",
             TAG_ETHEREUM: "ethereum", TAG_PENDING: "pending"}


def _read_varbytes(buf, pos):
    """OTS varbytes: varuint length prefix, then bytes."""
    length, pos = _read_varuint(buf, pos)
    end = pos + length
    if end > len(buf):
        raise ValueError("varbytes overruns proof")
    return buf[pos:end], end


def _read_varuint(buf, pos):
    result = shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("varuint overruns proof")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("varuint too long")


def parse_timestamp(buf, message, pos=0, out=None):
    """Walk an OTS timestamp tree starting at `message` (the digest
    the proof commits to). Appends {kind, message_hex, payload} per
    attestation. Ops: 0x00 attestation, 0xff fork, 0xf0 append,
    0xf1 prepend, 0x02 sha256, 0x03 ripemd160, 0x08 sha1.
    Returns end position. Raises ValueError on malformed proof."""
    if out is None:
        out = []
    while True:
        if pos >= len(buf):
            raise ValueError("proof ends mid-timestamp")
        op = buf[pos]
        pos += 1
        if op == 0x00:  # attestation: 8-byte tag + varbytes payload
            tag = buf[pos:pos + 8]
            if len(tag) < 8:
                raise ValueError("attestation tag truncated")
            payload, pos = _read_varbytes(buf, pos + 8)
            out.append({
                "kind": TAG_NAMES.get(tag, "unknown:" + tag.hex()),
                "message_hex": message.hex(),
                "payload": payload,
            })
            return pos
        if op == 0xFF:  # fork: left subtree, then continue right
            pos = parse_timestamp(buf, message, pos, out)
            continue
        if op in (0xF0, 0xF1):  # append / prepend varbytes
            arg, pos = _read_varbytes(buf, pos)
            message = message + arg if op == 0xF0 else arg + message
            continue
        if op == 0x02:
            message = hashlib.sha256(message).digest()
            continue
        if op == 0x03:
            message = hashlib.new("ripemd160", message).digest()
            continue
        if op == 0x08:
            message = hashlib.sha1(message).digest()
            continue
        raise ValueError(f"unknown OTS op 0x{op:02x}")


def proof_attestations(proof_b64, digest_hex):
    """Attestations in one calendar proof, or [] if unparseable."""
    try:
        buf = base64.b64decode(proof_b64, validate=True)
        out = []
        parse_timestamp(buf, bytes.fromhex(digest_hex), 0, out)
        return out
    except Exception:
        return []


def fetch_json(url, timeout=20):
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT,
                      "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read(1 << 20))


def probe_upgrade(calendar_base, commitment_hex, timeout=15):
    """Ask a calendar for the upgraded timestamp of a pending
    commitment. Returns attestation list (possibly empty) or None
    when the calendar has not aggregated it yet (404) / is down.
    Never raises: not-yet-upgraded is the normal state."""
    url = calendar_base.rstrip("/") + "/timestamp/" + commitment_hex
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT,
                      "Accept": "application/vnd.opentimestamps.v1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            buf = resp.read(1 << 20)
    except Exception:
        return None
    try:
        out = []
        parse_timestamp(buf, bytes.fromhex(commitment_hex), 0, out)
        return out
    except Exception:
        return None


def _bitcoin_height(att):
    try:
        height, _ = _read_varuint(att["payload"], 0)
        return height
    except Exception:
        return None


def checkpoint_ots_status(cp, probe=True):
    """(status, detail) for one checkpoint dict. status:
    bitcoin_anchored | pending | submission_failed | not_submitted |
    unknown (or whatever status the endpoint declares). With
    probe=True, pending attestations are followed to their calendars
    so an upgrade is seen even before the endpoint republishes it."""
    anchor = cp.get("anchor") or {}
    ots = anchor.get("ots") or {}
    digest = ots.get("digest") or cp.get("checkpoint_hash") or ""
    calendars = ots.get("calendars") or []
    kinds = []
    bitcoin_height = None
    for cal in calendars:
        for att in proof_attestations(cal.get("proof_b64") or "",
                                      digest):
            kinds.append(att["kind"])
            if att["kind"] == "bitcoin":
                bitcoin_height = _bitcoin_height(att)
            elif att["kind"] == "pending" and probe:
                uri = att["payload"].decode("utf-8", "replace")
                upgraded = probe_upgrade(uri, att["message_hex"])
                for up in upgraded or []:
                    kinds.append(up["kind"])
                    if up["kind"] == "bitcoin":
                        bitcoin_height = _bitcoin_height(up)
    if "bitcoin" in kinds:
        return "bitcoin_anchored", {"bitcoin_height": bitcoin_height,
                                     "attestations": kinds}
    declared = ots.get("status") or "unknown"
    if declared == "pending" or "pending" in kinds:
        return "pending", {"attestations": kinds,
                            "calendars": len(calendars)}
    return declared, {"attestations": kinds,
                      "calendars": len(calendars)}


def _epoch(iso):
    try:
        return datetime.strptime(
            iso, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc).timestamp()
    except Exception:
        return None


def parse_sunset(text):
    """Parse a YYYY-MM-DD sunset date to an aware datetime, or None."""
    if not text:
        return None
    return datetime.strptime(text, "%Y-%m-%d").replace(
        tzinfo=timezone.utc)


def evaluate(cp, state, now=None, probe=True, sunset=None):
    """(alert_lines, new_state, status, detail). Pure given cp +
    state (probe does calendar GETs; tests pass probe=False or
    monkeypatch). Each event alerts once via state flags. `sunset`
    is an optional aware datetime: once reached, one expiry alert
    fires so a scheduled watch is reviewed instead of running on
    silently."""
    now = now or datetime.now(timezone.utc)
    lines = []
    new_state = dict(state)
    if sunset is not None and now >= sunset \
            and not state.get("sunset_alerted"):
        lines.append(
            f"OTS UPGRADE WATCH EXPIRED: sunset {sunset.date()} "
            "reached without renewal — review whether to renew or "
            "remove the scheduled watch; not continuing silently.")
        new_state["sunset_alerted"] = True
    seq = str(cp.get("checkpoint_seq"))
    status, detail = checkpoint_ots_status(cp, probe=probe)
    per = dict((state.get("checkpoints") or {}).get(seq) or {})
    created = _epoch(cp.get("created_at") or "")
    age = now.timestamp() - created if created else None
    if status == "bitcoin_anchored" and not per.get("anchored_alerted"):
        height = detail.get("bitcoin_height")
        lines.append(
            f"OTS UPGRADED: checkpoint seq {seq} "
            f"({(cp.get('checkpoint_hash') or '')[:16]}…) is now "
            f"Bitcoin-anchored via OpenTimestamps"
            + (f" at block height {height}" if height else "")
            + ". The checkpoint endpoint may still read pending "
              "until it republishes; the calendar proof is the "
              "evidence.")
        per["anchored_alerted"] = True
    if status in ("submission_failed", "not_submitted") \
            and age is not None and age > FAILED_ALERT_SECS \
            and not per.get("failed_alerted"):
        lines.append(
            f"OTS SUBMISSION STUCK: checkpoint seq {seq} OTS status "
            f"is {status} {age / 3600:.0f}h after creation "
            f"({cp.get('created_at')}); calendars should have "
            "accepted it within the hour.")
        per["failed_alerted"] = True
    if status == "pending" and age is not None \
            and age > STUCK_PENDING_SECS \
            and not per.get("stuck_alerted"):
        lines.append(
            f"OTS PENDING >7 DAYS: checkpoint seq {seq} submitted "
            f"{cp.get('created_at')} still has only pending calendar "
            "attestations, no Bitcoin upgrade — calendars normally "
            "aggregate within hours; investigate/resubmit.")
        per["stuck_alerted"] = True
    per.update({"status": status,
                "checkpoint_hash": cp.get("checkpoint_hash"),
                "created_at": cp.get("created_at"),
                "last_checked": now.strftime("%Y-%m-%dT%H:%M:%SZ")})
    checkpoints = dict(state.get("checkpoints") or {})
    checkpoints[seq] = per
    new_state["checkpoints"] = checkpoints
    return lines, new_state, status, detail


def load_state(state_file):
    try:
        return json.loads(Path(state_file).read_text())
    except Exception:
        return {}


def save_state(state, state_file):
    path = Path(state_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(state, indent=1, sort_keys=True))
    tmp.replace(path)


def resolve_config(args):
    """Merge CLI args, environment, and an optional JSON config file.

    Precedence: CLI > environment > config file > built-in default
    (state file only; the checkpoint URL has no default). Returns a
    dict with checkpoint_url, state_file, sunset (text or None).
    Raises ValueError on a bad config file or sunset date."""
    file_cfg = {}
    if args.config:
        file_cfg = json.loads(Path(args.config).read_text())
        if not isinstance(file_cfg, dict):
            raise ValueError("config file must contain a JSON object")
    checkpoint_url = (
        args.checkpoint_url
        or os.environ.get("OTS_CHECKPOINT_URL")
        or file_cfg.get("checkpoint_url"))
    state_file = (
        args.state
        or os.environ.get("OTS_WATCH_STATE")
        or file_cfg.get("state_file")
        or DEFAULT_STATE_FILE)
    sunset_text = (
        args.sunset
        or os.environ.get("OTS_WATCH_SUNSET")
        or file_cfg.get("sunset"))
    return {"checkpoint_url": checkpoint_url,
            "state_file": state_file,
            "sunset": parse_sunset(sunset_text)}


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Watch an OpenTimestamps checkpoint proof until "
                    "it upgrades from pending calendar attestation "
                    "to Bitcoin anchoring; alert once per event.")
    ap.add_argument("--checkpoint-url", metavar="URL",
                    help="full URL of the latest-checkpoint JSON "
                         "endpoint (or OTS_CHECKPOINT_URL env var, "
                         "or checkpoint_url in --config file); "
                         "required, no default")
    ap.add_argument("--config", metavar="PATH",
                    help="JSON config file with checkpoint_url, "
                         "state_file, and/or sunset keys")
    ap.add_argument("--state", metavar="PATH",
                    help="state file path (or OTS_WATCH_STATE env "
                         f"var; default {DEFAULT_STATE_FILE})")
    ap.add_argument("--sunset", metavar="YYYY-MM-DD",
                    help="optional review date: alert once when "
                         "reached (or OTS_WATCH_SUNSET env var)")
    ap.add_argument("--check", action="store_true",
                    help="cron mode: print only alert lines")
    ap.add_argument("--no-probe", action="store_true",
                    help="skip calendar upgrade probes")
    args = ap.parse_args(argv)
    try:
        cfg = resolve_config(args)
    except Exception as exc:
        ap.error(f"bad configuration: {type(exc).__name__}: {exc}")
    if not cfg["checkpoint_url"]:
        ap.error("no checkpoint endpoint configured: pass "
                 "--checkpoint-url, set OTS_CHECKPOINT_URL, or "
                 "provide checkpoint_url in a --config file")
    try:
        data = fetch_json(cfg["checkpoint_url"])
    except Exception as exc:
        print(f"ots-upgrade-watch: checkpoint fetch failed: "
              f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    cp = data.get("checkpoint") or {}
    if not cp:
        print("ots-upgrade-watch: no checkpoint in response",
              file=sys.stderr)
        return 1
    state = load_state(cfg["state_file"])
    lines, new_state, status, detail = evaluate(
        cp, state, probe=not args.no_probe, sunset=cfg["sunset"])
    save_state(new_state, cfg["state_file"])
    if args.check:
        for line in lines:
            print(line)
    else:
        print(f"checkpoint seq {cp.get('checkpoint_seq')} "
              f"created {cp.get('created_at')} "
              f"hash {(cp.get('checkpoint_hash') or '')[:16]}…")
        print(f"OTS status: {status} detail={detail}")
        print(f"sunset: {cfg['sunset'].date() if cfg['sunset'] else 'none'} "
              f"state: {cfg['state_file']}")
        for line in lines:
            print("ALERT:", line)
        if not lines:
            print("no alerts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
