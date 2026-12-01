#!/usr/bin/env python3
"""RUST-245: frozen historical checkpoint quorum survival and fork custody.

This verifier authenticates each available signed claim, retains conflicting
heads, and compares every observed claim to independently supplied historical
pins. It cannot establish independent beneficial custody and NEVER grants
recovery or successor activation. Unavailable custodians are missing evidence,
not votes for the surviving side.
"""
from collections import defaultdict
from pathlib import Path
from external_revocation_highwater_rust244 import checkpoint
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from key_rotation_rust182 import _verify
from persistent_revocation_register_rust243 import inspect,GENESIS

SIGNED={"statement","public_key_pem","signature_b64"}
def _hash(v,label):
    if not isinstance(v,str) or len(v)!=64 or any(c not in "0123456789abcdef" for c in v):
        raise ValueError("RUST245_INVALID_"+label)

def qualify(local_path,available_signed_checkpoints,witness_key_pins,
            frozen_historical_pins,unavailable_custodians=(),
            expected_generation=None,expected_head_sha256=None,
            prior_external_sha256=GENESIS,consumed_challenges=(),
            required_survivors=2):
    """Reconstruct surviving claims without rewriting disputed historical pins.

    Historical frozen pins must cover all registered custodians, including
    offline custodians; their absence cannot be papered over by a new quorum.
    """
    _hash(prior_external_sha256,"EXTERNAL_ANCESTOR")
    if expected_head_sha256 is not None:_hash(expected_head_sha256,"EXPECTED_HEAD")
    if (not isinstance(available_signed_checkpoints,list) or
        not isinstance(witness_key_pins,dict) or
        not isinstance(frozen_historical_pins,dict) or
        not isinstance(unavailable_custodians,(tuple,list,set)) or
        not isinstance(consumed_challenges,(tuple,list,set)) or
        type(required_survivors) is not int or required_survivors<2 or
        type(expected_generation) is not int or expected_generation<1):
        raise ValueError("RUST245_INVALID_QUALIFICATION_INPUT")
    registered=set(witness_key_pins)
    offline=set(unavailable_custodians)
    if not all(isinstance(i,str) and i for i in registered|offline):
        raise ValueError("RUST245_INVALID_CUSTODIAN_ID")
    for pin in witness_key_pins.values():_hash(pin,"SIGNING_ROOT")
    for pin in frozen_historical_pins.values():_hash(pin,"HISTORICAL_PIN")
    challenges=set(consumed_challenges)
    for challenge in challenges:_hash(challenge,"CONSUMED_CHALLENGE")
    try:
        local=inspect(Path(local_path))
        local_head=local["head_sha256"]
        local_generation=local["generation"]
    except (OSError,ValueError):
        local_head=None;local_generation=None
    records=[];branches=defaultdict(list);seen=set();seen_key_pins=set()
    for signed in available_signed_checkpoints:
        if not isinstance(signed,dict) or set(signed)!=SIGNED:
            raise ValueError("RUST245_INVALID_SIGNED_CHECKPOINT")
        d=signed["statement"]
        if not isinstance(d,dict) or set(d)!={
                "schema","custodian_id","generation","register_head_sha256",
                "previous_external_sha256","challenge_sha256"}:
            raise ValueError("RUST245_INVALID_CHECKPOINT")
        expected=checkpoint(d["custodian_id"],d["generation"],
                            d["register_head_sha256"],
                            d["previous_external_sha256"],d["challenge_sha256"])
        if d!=expected:raise ValueError("RUST245_NONCANONICAL_CHECKPOINT")
        identity=d["custodian_id"]
        if identity in seen or identity not in registered:
            raise ValueError("RUST245_DUPLICATE_OR_UNKNOWN_CUSTODIAN")
        if identity in offline:
            raise ValueError("RUST245_OFFLINE_CUSTODIAN_SUBSTITUTION")
        seen.add(identity)
        key_pin=witness_key_pins[identity]
        if key_pin in seen_key_pins:raise ValueError("RUST245_REPEATED_SIGNING_KEY")
        seen_key_pins.add(key_pin)
        challenge=d["challenge_sha256"]
        if challenge in challenges:raise ValueError("RUST245_REPLAYED_CHALLENGE")
        challenges.add(challenge)
        if not isinstance(signed["public_key_pem"],str):
            raise ValueError("RUST245_INVALID_PUBLIC_KEY")
        _verify(canonical(d),signed["signature_b64"],
                signed["public_key_pem"].encode("ascii"),key_pin)
        pin=sha(canonical(d))
        retained=frozen_historical_pins.get(identity)
        record={"custodian_id":identity,"generation":d["generation"],
                "head_sha256":d["register_head_sha256"],
                "previous_external_sha256":d["previous_external_sha256"],
                "receipt_sha256":pin,"frozen_historical_sha256":retained,
                "historical_pin_match":retained==pin}
        records.append(record);branches[d["register_head_sha256"]].append(identity)
    missing=sorted(registered-seen)
    fork=[{"head_sha256":head,"custodians":sorted(holders)}
          for head,holders in sorted(branches.items())]
    if set(frozen_historical_pins)!=registered:
        status="HOLD_RUST245_INCOMPLETE_FROZEN_HISTORICAL_REGISTRY"
    elif offline & seen or (registered-seen)!=offline:
        status="HOLD_RUST245_UNACCOUNTED_CUSTODIAN"
    elif any(not r["historical_pin_match"] for r in records):
        status="HOLD_RUST245_HISTORICAL_PIN_REPLACEMENT"
    elif any(r["generation"]!=expected_generation or
             r["previous_external_sha256"]!=prior_external_sha256 for r in records):
        status="HOLD_RUST245_ANCESTRY_OR_GENERATION_CONFLICT"
    elif len(branches)>1 or (branches and expected_head_sha256 not in branches):
        status="HOLD_RUST245_COMPETING_HISTORICAL_BRANCHES"
    elif local_head!=expected_head_sha256 or local_generation!=expected_generation:
        status="HOLD_RUST245_LOCAL_HIGHWATER_CONFLICT"
    elif len(records)<required_survivors:
        status="HOLD_RUST245_INSUFFICIENT_SURVIVING_CUSTODIANS"
    else:
        status="HOLD_RUST245_INDEPENDENT_QUORUM_CUSTODY_UNPROVEN"
    return {"status":status,"surviving_checkpoint_receipts":records,
            "competing_histories":fork,"missing_custodians":missing,
            "expected_generation":expected_generation,
            "expected_head_sha256":expected_head_sha256,
            "independent_custody_verified":False,
            "recovery_authorized":False,"replacement_authorized":False,
            "successor_authorized":False,"active_successors":[]}
