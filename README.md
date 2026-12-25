# opentimestamps-upgrade-watch

Single-file Python 3 tool (standard library only, MIT) that watches an
OpenTimestamps checkpoint proof until it upgrades from a pending
calendar attestation to Bitcoin anchoring, and alerts exactly once
per event.

## Why pending is not anchored

Submitting a hash to an [OpenTimestamps](https://opentimestamps.org/)
calendar gives only a **pending attestation**: the calendar has
promised to aggregate your commitment into a Bitcoin transaction, but
nothing is anchored yet. Bitcoin anchoring exists only once the proof
**upgrades** to a Bitcoin attestation, which carries the block height
of the anchoring transaction. Calendars normally aggregate within
hours — so a proof that is still pending after a week, or a submission
that failed and stayed failed, is worth a human's attention. So is the
upgrade itself, if you are waiting to claim "anchored in Bitcoin".

This tool polls a "latest checkpoint" JSON endpoint, parses each
calendar proof (an OpenTimestamps timestamp tree), and follows pending
attestations back to their calendars to check for an upgrade — so the
upgrade is detected even before the endpoint republishes the proof.

## Install

No dependencies beyond Python 3. Clone the repo (or copy
`ots_upgrade_watch.py`) and run it:

```sh
git clone https://github.com/manteclaw/opentimestamps-upgrade-watch.git
cd opentimestamps-upgrade-watch
python3 ots_upgrade_watch.py --help
```

## Usage

The checkpoint endpoint is required configuration — there is
deliberately **no default URL**. Supply it one of three ways
(precedence: CLI > environment > config file):

```sh
# 1. CLI flag
python3 ots_upgrade_watch.py \
  --checkpoint-url https://example.com/checkpoint/latest

# 2. Environment variable
OTS_CHECKPOINT_URL=https://example.com/checkpoint/latest \
  python3 ots_upgrade_watch.py

# 3. JSON config file
python3 ots_upgrade_watch.py --config ots-watch.json
```

with `ots-watch.json` like:

```json
{
  "checkpoint_url": "https://example.com/checkpoint/latest",
  "state_file": "./ots-watch-state.json",
  "sunset": "2027-02-01"
}
```

Options:

- `--check` — cron mode: print only alert lines; silent when nothing
  alerts. Without it, the full status of the latest checkpoint is
  printed.
- `--no-probe` — don't follow pending attestations to their calendars
  (`/timestamp/<commitment>`); judge only the proofs the endpoint
  publishes.
- `--state PATH` — state file (or `OTS_WATCH_STATE` env var, or
  `state_file` in the config). Default `./ots-watch-state.json`. The
  state records per-checkpoint status and which alerts have fired, so
  each event alerts exactly once.
- `--sunset YYYY-MM-DD` — optional review date (or `OTS_WATCH_SUNSET`,
  or `sunset` in the config). When reached, one expiry alert fires so
  a scheduled watch gets reviewed instead of running on silently.

Cron example (hourly, mail on alert or error):

```cron
17 * * * * cd /path/to/opentimestamps-upgrade-watch && python3 ots_upgrade_watch.py --config ots-watch.json --check
```

## Alert conditions

Each fires at most once per checkpoint (state-flagged):

| Alert | Condition |
|---|---|
| `OTS UPGRADED` | A calendar proof (stored, or found via calendar probe) now contains a Bitcoin attestation; the block height is included when parseable. |
| `OTS SUBMISSION STUCK` | Endpoint-declared status is `submission_failed` or `not_submitted` more than 24 hours after checkpoint creation. |
| `OTS PENDING >7 DAYS` | Proof still has only pending calendar attestations more than 7 days after creation. |
| `OTS UPGRADE WATCH EXPIRED` | The optional `--sunset` date has been reached (once). |

A calendar returning 404 on an upgrade probe means "not aggregated
yet" — the normal state — and is never an error alert.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Ran successfully (alert lines may still have been printed). |
| 1 | Checkpoint endpoint could not be fetched, or the response contained no checkpoint. Error goes to stderr for the caller to classify. |
| 2 | Usage/configuration error (e.g. no checkpoint endpoint configured, unreadable config file, bad sunset date). |

## Example output

Full-status mode, synthetic data:

```
$ python3 ots_upgrade_watch.py --checkpoint-url https://example.com/checkpoint/latest
checkpoint seq 42 created 2026-01-01T00:00:00Z hash 0123456789abcdef…
OTS status: pending detail={'attestations': ['pending'], 'calendars': 1}
sunset: none state: ./ots-watch-state.json
no alerts
```

Later, in `--check` mode, when the proof upgrades:

```
OTS UPGRADED: checkpoint seq 42 (0123456789abcdef…) is now Bitcoin-anchored via OpenTimestamps at block height 800000. The checkpoint endpoint may still read pending until it republishes; the calendar proof is the evidence.
```

## Expected endpoint format

The endpoint must return JSON of this shape (this is the contract the
tool parses — adapt your checkpoint publisher to it, or fork the
parser):

```json
{
  "checkpoint": {
    "checkpoint_seq": 42,
    "checkpoint_hash": "<hex digest>",
    "created_at": "2026-01-01T00:00:00Z",
    "anchor": {
      "ots": {
        "status": "pending",
        "digest": "<hex digest the proofs commit to>",
        "calendars": [
          {
            "calendar": "https://calendar.example",
            "status": "pending",
            "proof_b64": "<base64-encoded OTS timestamp tree>"
          }
        ]
      }
    }
  }
}
```

Notes:

- `created_at` must be `YYYY-MM-DDTHH:MM:SSZ` (UTC); the age-based
  alerts depend on it.
- `status` values the tool acts on: `pending`, `submission_failed`,
  `not_submitted`. A Bitcoin attestation found in any proof overrides
  the declared status.
- The proof parser handles the OTS timestamp-tree ops: attestation,
  fork, append, prepend, sha256, ripemd160, sha1. Unparseable proofs
  are ignored rather than fatal.
- Only the latest checkpoint in the response is evaluated per run;
  run it on a schedule at least as often as checkpoints are created
  if you need every checkpoint watched.

## Tests

Offline unittest suite (network monkeypatched), 18 tests:

```sh
python3 -m unittest test_ots_upgrade_watch -v
```

## License

MIT — see [LICENSE](LICENSE).
