#!/usr/bin/env python3
"""RUST-120: signed durable highwater audit across claimed external custodians.

Compare exact RUST-119 signed bytes against known append-only predecessor and
successor histories. Claimed locations, keys and ancestry do NOT independently
prove custody, global freshness, recovery, fork selection or release.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path

from rotation_rust022 import canonical, verify_key_and_signature
from durable_reconciliation_rust119 import verify_signed, validate
from operator_continuity_rust105 import need

DOMAIN = "NEUROSCAPE_RUST120_SIGNED_RECONCILIATION_AUDIT_V1"
HOLD = "HOLD_SIGNED_RECONCILIATION_CUSTODY_UNVERIFIED"
FIELDS = ("controller", "operator", "root", "network", "acquisition")
MAX_BYTES = 1048576

def sha(s):
    need(isinstance(s, str) and len(s) == 64
         and all(c in "0123456789abcdef" for c in s),
         "lowercase SHA-256 required")
    return s

def digest(data):
    return hashlib.sha256(data).hexdigest()

def inspect(history, candidate, verifier):
    need(isinstance(candidate, dict) and candidate.get("domain") == DOMAIN,
         "external evidence domain mismatch")
    need(candidate.get("independent_custody_verified") is False
         and candidate.get("fork_selected") is False
         and candidate.get("release_authorized") is False,
         "premature custody authority")
    payload, receipt = verify_signed(history, candidate.get("signed_highwater"),
                                     verifier)
    source = candidate.get("payload_base64")
    need(isinstance(source, str) and 0 < len(source) <= 1400000,
         "bounded witness highwater bytes required")
    try:
        raw = base64.b64decode(source, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("invalid signed highwater byte encoding") from None
    need(0 < len(raw) <= MAX_BYTES and raw == canonical(payload),
         "exact source bytes differ from locally verified signature")
    need(digest(raw) == sha(candidate.get("payload_sha256")),
         "payload SHA-256 mismatch")
    for field in ("custodian_id", "retrieval_id"):
        identifier = candidate.get(field)
        need(isinstance(identifier, str) and 0 < len(identifier) <= 128,
             "custodian or retrieval identity missing")
    nonce = sha(candidate.get("acquisition_nonce_sha256"))
    lineage = candidate.get("custody_ancestry")
    need(isinstance(lineage, dict) and set(lineage) == set(FIELDS),
         "complete custodian lineage required")
    for field in FIELDS:
        sha(lineage[field])
    return {
        "custodian_id": candidate["custodian_id"],
        "retrieval_id": candidate["retrieval_id"],
        "acquisition_nonce_sha256": nonce,
        "epoch_count": payload["epoch_count"],
        "head_sha256": payload["head_sha256"],
        "history_sha256": payload["history_sha256"],
        "conflicts_sha256": payload["conflicts_sha256"],
        "payload_sha256": digest(raw),
        "signature_receipt_sha256": receipt,
        "signer_pin": payload["signer_pin"],
        "signed_nonce_sha256": payload["nonce_sha256"],
        "custody_ancestry": {key:lineage[key] for key in FIELDS},
    }

def assess(previous, current, copies, verifier=verify_key_and_signature):
    old = validate(previous)
    latest = validate(current)
    need(bool(previous) and len(current) > len(previous)
         and current[:len(previous)] == previous,
         "known history rollback, divergent predecessor or rewritten rows")
    need(isinstance(copies, list) and len(copies) == 2,
         "two claimed signed external custodian copies required")
    rows = [inspect(history, candidate, verifier) for history, candidate
            in zip((previous, current), copies)]
    need(rows[0]["head_sha256"] == old and rows[1]["head_sha256"] == latest,
         "copy head inconsistent with known signed history")
    reasons = {"STALE_PREDECESSOR_HIGHWATER", "DIFFERENT_OBSERVED_HIGHWATER_HEADS"}
    if rows[0]["conflicts_sha256"] != rows[1]["conflicts_sha256"]:
        reasons.add("DIFFERENT_CONFLICT_HISTORY")
    if rows[0]["epoch_count"] >= rows[1]["epoch_count"]:
        reasons.add("NONADVANCING_EXTERNAL_EPOCH")
    for key, label in (
        ("custodian_id", "REUSED_CUSTODIAN_ID"),
        ("retrieval_id", "REUSED_RETRIEVAL_ID"),
        ("acquisition_nonce_sha256", "REPLAYED_ACQUISITION_NONCE"),
        ("payload_sha256", "DUPLICATE_SIGNED_HIGHWATER_BYTES"),
        ("signature_receipt_sha256", "REUSED_SIGNATURE_RECEIPT"),
        ("signer_pin", "COMMON_HIGHWATER_SIGNER"),
        ("signed_nonce_sha256", "REPLAYED_SIGNED_NONCE"),
    ):
        if rows[0][key] == rows[1][key]:
            reasons.add(label)
    for field in FIELDS:
        if rows[0]["custody_ancestry"][field] == rows[1]["custody_ancestry"][field]:
            reasons.add("SHARED_" + field.upper() + "_ANCESTRY")
    return {
        "phase": "RUST-120", "domain": DOMAIN, "status": HOLD,
        "previous_head_sha256": old, "current_head_sha256": latest,
        "retained_copies": [
            {k:v for k,v in row.items() if k != "custody_ancestry"}
            for row in rows],
        "ancestry_sha256": [digest(canonical(row["custody_ancestry"]))
                            for row in rows],
        "retained_conflicts": sorted(reasons),
        "locally_verified_signed_byte_parity": True,
        "independent_external_custody_verified": False,
        "globally_authenticated_latest": False,
        "fork_selected": False, "recovery_authorized": False,
        "release_authorized": False, "live_gameplay_authorized": False,
    }

def missing():
    return {
        "phase": "RUST-120",
        "status": "HOLD_MISSING_SIGNED_RECONCILIATION_AUDIT_BYTES",
        "locally_verified_signed_byte_parity": False,
        "independent_external_custody_verified": False,
        "globally_authenticated_latest": False,
        "fork_selected": False, "recovery_authorized": False,
        "release_authorized": False, "live_gameplay_authorized": False,
    }

def main():
    parser = argparse.ArgumentParser()
    for name in ("previous", "current", "copies"):
        parser.add_argument("--" + name)
    parser.add_argument("--output", required=True)
    parser.add_argument("--allow-hold-record", action="store_true")
    args = parser.parse_args()
    paths = (args.previous, args.current, args.copies)
    need(all(paths) or not any(paths), "partial external highwater audit bundle")
    if all(paths):
        load = lambda p:json.loads(Path(p).read_text(encoding="utf-8"))
        result = assess(load(args.previous), load(args.current), load(args.copies))
    else:
        result = missing()
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8") as out:
        json.dump(result, out, sort_keys=True, indent=2)
        out.write("\n")
    print(json.dumps(result, sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-120 HOLD: independent external custody not verified")

if __name__ == "__main__":
    main()
