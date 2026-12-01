#!/usr/bin/env python3
"""RUST-228: externally pinned cross-custodian finality checkpoints.

Observation-only. This verifier does not establish independent beneficial control.
Caller-supplied external pins MUST have immutable, out-of-band custody to detect
a controller able to replace both the evidence and the comparison baseline.
"""
from reconcile_external_trace_rust175 import canonical
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash, _verify
from inheritance_succession_finality_rust227 import qualify as qualify_227

FIELDS = {"schema", "sequence", "parent_sha256", "finality_sha256",
          "epoch_head_sha256", "history_sha256", "challenge_sha256"}
CLAIM_FIELDS = {"witness_id", "statement", "public_key_pem", "signature_b64"}
GENESIS = "0" * 64

def checkpoint(sequence, parent_sha256, finality_sha256,
               epoch_head_sha256, history_sha256, challenge_sha256):
    if type(sequence) is not int or sequence < 1:
        raise ValueError("INVALID_CUSTODY_CHECKPOINT_SEQUENCE")
    for name, value in (("PARENT", parent_sha256), ("FINALITY", finality_sha256),
                        ("EPOCH", epoch_head_sha256), ("HISTORY", history_sha256),
                        ("CHALLENGE", challenge_sha256)):
        _hash(value, "RUST228_" + name)
    return {"schema": "rust228-external-custody-checkpoint-v1",
            "sequence": sequence, "parent_sha256": parent_sha256,
            "finality_sha256": finality_sha256,
            "epoch_head_sha256": epoch_head_sha256,
            "history_sha256": history_sha256,
            "challenge_sha256": challenge_sha256}

def qualify(rust227_args, checkpoints, witness_roots,
            fixed_external_head, retained_custodian_pins,
            consumed_challenges=(), required=3):
    """Replay 227 before validating every 228 checkpoint and outside pin."""
    baseline = qualify_227(**rust227_args)
    _hash(fixed_external_head, "FROZEN_OUTSIDE_CUSTODY_HIGHWATER")
    if (type(required) is not int or required < 3 or
        not isinstance(checkpoints, list) or not checkpoints or
        not isinstance(witness_roots, dict) or
        not isinstance(retained_custodian_pins, dict)):
        raise ValueError("INVALID_RUST228_CUSTODY_INPUT")
    if not isinstance(consumed_challenges, (list, tuple, set)):
        raise ValueError("INVALID_RUST228_CONSUMED_CHALLENGES")
    for value in consumed_challenges:
        _hash(value, "CONSUMED_RUST228_CHALLENGE")
    finality_pin = rust227_args["fixed_finality_pin"]
    epoch_head = rust227_args["fixed_epoch_head"]
    history = digest(rust227_args["epochs"])
    previous = GENESIS
    seen_challenges = set(consumed_challenges)
    retained = []
    all_custodians = set()
    for index, item in enumerate(checkpoints):
        if not isinstance(item, dict) or set(item) != {"statement", "claims"}:
            raise ValueError("INVALID_RUST228_CHECKPOINT_RECORD")
        doc, claims = item["statement"], item["claims"]
        if not isinstance(doc, dict) or set(doc) != FIELDS:
            raise ValueError("INVALID_RUST228_CHECKPOINT_STATEMENT")
        expected = checkpoint(doc["sequence"], doc["parent_sha256"],
                              doc["finality_sha256"], doc["epoch_head_sha256"],
                              doc["history_sha256"], doc["challenge_sha256"])
        if doc != expected or doc["sequence"] != index + 1 or doc["parent_sha256"] != previous:
            raise ValueError("RUST228_CHECKPOINT_ANCESTRY_CONFLICT")
        if doc["challenge_sha256"] in seen_challenges:
            raise ValueError("RUST228_REPLAYED_CHALLENGE")
        seen_challenges.add(doc["challenge_sha256"])
        if not isinstance(claims, list) or len(claims) < required:
            raise ValueError("RUST228_INSUFFICIENT_CUSTODY_SIGNATURES")
        seen_ids, seen_keys = set(), set()
        for claim in claims:
            if not isinstance(claim, dict) or set(claim) != CLAIM_FIELDS or claim["statement"] != doc:
                raise ValueError("INVALID_RUST228_CUSTODY_SIGNATURE_RECORD")
            wid = claim["witness_id"]
            if not isinstance(wid, str) or wid not in witness_roots or wid in seen_ids:
                raise ValueError("RUST228_DUPLICATE_OR_UNKNOWN_CUSTODIAN")
            pin = witness_roots[wid]
            _hash(pin, "RUST228_CUSTODIAN_KEY")
            if pin in seen_keys:
                raise ValueError("RUST228_REUSED_SIGNING_KEY")
            if not isinstance(claim["public_key_pem"], str):
                raise ValueError("RUST228_INVALID_PUBLIC_KEY")
            _verify(canonical(doc), claim["signature_b64"], claim["public_key_pem"].encode("ascii"), pin)
            seen_ids.add(wid)
            seen_keys.add(pin)
            all_custodians.add(wid)
        previous = digest(doc)
        retained.append({"sequence": index + 1, "checkpoint_sha256": previous,
                         "custodians": sorted(seen_ids), "statement": doc})
    last = checkpoints[-1]["statement"]
    if previous != fixed_external_head:
        status = "HOLD_RUST228_EXTERNAL_ROLLBACK_OR_REPIN"
    elif (last["finality_sha256"] != finality_pin or
          last["epoch_head_sha256"] != epoch_head or
          last["history_sha256"] != history):
        status = "HOLD_RUST228_INHERITANCE_HISTORY_CONFLICT"
    elif set(retained_custodian_pins) != all_custodians:
        status = "HOLD_RUST228_MISSING_EXTERNAL_CUSTODIAN_PINS"
    else:
        for wid, pin in retained_custodian_pins.items():
            _hash(pin, "RUST228_RETAINED_CUSTODIAN_PIN")
        status = ("HOLD_RUST228_CUSTODIAN_PIN_CONFLICT"
                  if any(pin != previous for pin in retained_custodian_pins.values())
                  else "HOLD_RUST228_INDEPENDENT_CUSTODY_UNPROVEN")
    return {"status": status, "rust227_status": baseline["status"],
            "checkpoints": retained, "custodians": sorted(all_custodians),
            "independent_custody_verified": False,
            "active_successors": [], "replacement_authorized": False,
            "recovery_authorized": False}
