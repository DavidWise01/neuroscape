#!/usr/bin/env python3
"""RUST-168: exact-source, exact-commit receipt verification; never certifies live Pages."""
import hashlib
import json
import os
from pathlib import Path
from replay_trace_rust174 import replay_window

ROOT = Path(__file__).resolve().parents[2]
RECEIPT = ROOT / "rust/tests/.rust168-end-to-end.json"
ARCADE = ROOT / "index.html"
VALID_RESULTS = {"PLAYER WINS", "BOT WINS", "DRAW"}

def verify(receipt=RECEIPT, arcade=ARCADE, expected_commit=None):
    expected_commit = expected_commit or os.environ.get("GITHUB_SHA", "")
    if not expected_commit or expected_commit == "local":
        raise ValueError("MISSING_GITHUB_SOURCE_IDENTITY")
    record = json.loads(Path(receipt).read_text(encoding="utf-8"))
    if record.get("status") == "HOLD":
        reason = record.get("hold_reason", "UNQUALIFIED_EXECUTION")
        raise ValueError("HOLD:" + str(reason))
    checks = [
        (record.get("phase") == "RUST-168", "WRONG_PHASE"),
        (record.get("source_commit") == expected_commit, "SOURCE_COMMIT_MISMATCH"),
        (record.get("arcade_source_sha256") == hashlib.sha256(Path(arcade).read_bytes()).hexdigest(), "ARCADE_BYTES_MISMATCH"),
        (record.get("status") == "PASS_LOCAL_CHROMIUM_COMPLETE_MATCH", "CHROMIUM_MATCH_NOT_PASSED"),
        (record.get("mode") == "bot-versus-bot", "WRONG_GAME_MODE"),
        (record.get("real_player_turn_observed") is True, "PLAYER_TURN_NOT_OBSERVED"),
        (record.get("real_cpu_turn_observed") is True, "CPU_TURN_NOT_OBSERVED"),
        (record.get("natural_terminal_observed") is True, "NO_NATURAL_TERMINAL"),
        (record.get("restart_after_terminal_verified") is True, "RESTART_NOT_VERIFIED"),
        (isinstance(record.get("progress_monitor"), dict), "MISSING_PROGRESS_TRACE"),
        (isinstance(record.get("pre_restart_trace_chain_sha256"), str)
         and len(record["pre_restart_trace_chain_sha256"]) == 64
         and all(ch in "0123456789abcdef" for ch in record["pre_restart_trace_chain_sha256"]),
         "INVALID_TRACE_COMMITMENT"),
        (record.get("pre_restart_trace_chain_sha256") ==
         (record.get("progress_monitor") or {}).get("trace_chain_sha256"),
         "RESTART_TRACE_MISMATCH"),
        (record.get("winner") in VALID_RESULTS, "INVALID_GAME_RESULT"),
        (type(record.get("max_observed_turn")) is int and record["max_observed_turn"] >= 2, "INSUFFICIENT_TURNS"),
        (type(record.get("observer_samples")) is int and record["observer_samples"] > 2, "INSUFFICIENT_SAMPLES"),
        (record.get("live_pages_verified") is False, "INVALID_PAGES_ASSERTION"),
        (record.get("independent_custody_verified") is False, "INVALID_CUSTODY_ASSERTION"),
        (not record.get("browser_errors"), "BROWSER_ERRORS"),
    ]
    for passed, reason in checks:
        if not passed:
            raise ValueError(reason)
    replay_window(record["progress_monitor"])
    return record

if __name__ == "__main__":
    verified = verify()
    print("RUST-168 MATCH RECEIPT QUALIFIED", verified["winner"])
    print("HOLD: Live Pages deployment remains unverified by this receipt.")
