#!/usr/bin/env python3
"""RUST-246 — independent historical custodian rejoin evidence reconciliation.

All historical original checkpoint pins, new rejoin pins, and signing-key
roots are supplied from frozen outside custody. Rejoin is observational only;
survivor majority cannot erase an original minority checkpoint or dispute.
"""
from collections import defaultdict
from key_rotation_rust182 import _verify
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from historical_quorum_survival_rust245 import qualify as survival
from persistent_revocation_register_rust243 import GENESIS

FIELDS={"schema","custodian_id","original_checkpoint_sha256",
        "rejoined_head_sha256","historical_generation",
        "prior_rejoin_sha256","challenge_sha256"}
SIGNED={"statement","public_key_pem","signature_b64"}

def _hex(value,label):
    if not isinstance(value,str) or len(value)!=64 or any(ch not in "0123456789abcdef" for ch in value):
        raise ValueError("RUST246_INVALID_"+label)

def rejoin(custodian_id,original_checkpoint_sha256,rejoined_head_sha256,
           historical_generation,prior_rejoin_sha256,challenge_sha256):
    if not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("RUST246_INVALID_CUSTODIAN")
    if type(historical_generation) is not int or historical_generation<1:
        raise ValueError("RUST246_INVALID_GENERATION")
    for label,value in (("ORIGINAL",original_checkpoint_sha256),
                        ("REJOIN_HEAD",rejoined_head_sha256),
                        ("PRIOR_REJOIN",prior_rejoin_sha256),
                        ("CHALLENGE",challenge_sha256)):
        _hex(value,label)
    return {"schema":"rust246-historical-custodian-rejoin-v1",
            "custodian_id":custodian_id,
            "original_checkpoint_sha256":original_checkpoint_sha256,
            "rejoined_head_sha256":rejoined_head_sha256,
            "historical_generation":historical_generation,
            "prior_rejoin_sha256":prior_rejoin_sha256,
            "challenge_sha256":challenge_sha256}

def qualify(rust245_args,signed_rejoins,frozen_rejoin_pins,
            prior_rejoin_pin=GENESIS,consumed_challenges=(),
            minimum_survivors=2):
    """Require previously frozen original testimony and a separate new receipt.

    The old survival check must be called with the genuine unavailable identity
    omitted: a returning custodian does not retroactively count as a survivor.
    """
    _hex(prior_rejoin_pin,"PRIOR_REJOIN")
    if (not isinstance(rust245_args,dict) or
        not isinstance(signed_rejoins,list) or
        not isinstance(frozen_rejoin_pins,dict) or
        not isinstance(consumed_challenges,(list,tuple,set)) or
        type(minimum_survivors) is not int or minimum_survivors<2):
        raise ValueError("RUST246_INVALID_INPUT")
    base=survival(**rust245_args)
    roots=rust245_args["witness_key_pins"]
    old_pins=rust245_args["frozen_historical_pins"]
    offline=set(rust245_args["unavailable_custodians"])
    expected_head=rust245_args["expected_head_sha256"]
    expected_generation=rust245_args["expected_generation"]
    used=set(consumed_challenges)
    for challenge in used:_hex(challenge,"USED_CHALLENGE")
    seen=set();seen_key_roots=set();receipts=[];branches=defaultdict(list)
    for signed in signed_rejoins:
        if not isinstance(signed,dict) or set(signed)!=SIGNED:
            raise ValueError("RUST246_INVALID_SIGNED_REJOIN")
        doc=signed["statement"]
        if not isinstance(doc,dict) or set(doc)!=FIELDS:
            raise ValueError("RUST246_INVALID_REJOIN")
        expected=rejoin(doc["custodian_id"],doc["original_checkpoint_sha256"],
                        doc["rejoined_head_sha256"],doc["historical_generation"],
                        doc["prior_rejoin_sha256"],doc["challenge_sha256"])
        if doc!=expected:raise ValueError("RUST246_NONCANONICAL_REJOIN")
        wid=doc["custodian_id"]
        if wid in seen or wid not in roots:
            raise ValueError("RUST246_DUPLICATE_OR_UNKNOWN_CUSTODIAN")
        seen.add(wid)
        key_pin=roots[wid];_hex(key_pin,"CUSTODIAN_KEY")
        if key_pin in seen_key_roots:
            raise ValueError("RUST246_REUSED_SIGNING_KEY")
        seen_key_roots.add(key_pin)
        if doc["challenge_sha256"] in used:
            raise ValueError("RUST246_REPLAYED_CHALLENGE")
        used.add(doc["challenge_sha256"])
        if not isinstance(signed["public_key_pem"],str):
            raise ValueError("RUST246_INVALID_PUBLIC_KEY")
        _verify(canonical(doc),signed["signature_b64"],
                signed["public_key_pem"].encode("ascii"),key_pin)
        pinned=sha(canonical(doc))
        item={"custodian_id":wid,"receipt_sha256":pinned,
              "original_checkpoint_sha256":doc["original_checkpoint_sha256"],
              "rejoined_head_sha256":doc["rejoined_head_sha256"],
              "historical_generation":doc["historical_generation"],
              "prior_rejoin_sha256":doc["prior_rejoin_sha256"],
              "original_pin_matches":old_pins.get(wid)==doc["original_checkpoint_sha256"]}
        receipts.append(item);branches[doc["rejoined_head_sha256"]].append(wid)
    for pin in frozen_rejoin_pins.values():_hex(pin,"FROZEN_REJOIN_PIN")
    branch_records=[{"head_sha256":head,"custodians":sorted(holders)}
                    for head,holders in sorted(branches.items())]
    surviving=len(rust245_args["available_signed_checkpoints"])
    if base["status"]!="HOLD_RUST245_INDEPENDENT_QUORUM_CUSTODY_UNPROVEN":
        status="HOLD_RUST246_SURVIVING_HISTORY_UNQUALIFIED"
    elif surviving<minimum_survivors:
        status="HOLD_RUST246_INSUFFICIENT_ORIGINAL_SURVIVORS"
    elif not signed_rejoins or seen!=offline:
        status="HOLD_RUST246_REJOIN_EVIDENCE_INCOMPLETE"
    elif any(not x["original_pin_matches"] for x in receipts):
        status="HOLD_RUST246_ORIGINAL_TESTIMONY_REPLACED"
    elif any(x["historical_generation"]!=expected_generation or
             x["prior_rejoin_sha256"]!=prior_rejoin_pin for x in receipts):
        status="HOLD_RUST246_REJOIN_ANCESTRY_CONFLICT"
    elif len(branches)>1 or (branches and expected_head not in branches):
        status="HOLD_RUST246_COMPETING_REJOIN_BRANCHES"
    elif set(frozen_rejoin_pins)!=seen:
        status="HOLD_RUST246_MISSING_OUTSIDE_REJOIN_PINS"
    elif any(frozen_rejoin_pins[x["custodian_id"]]!=x["receipt_sha256"]
             for x in receipts):
        status="HOLD_RUST246_COORDINATED_REPIN_DETECTED"
    else:
        status="HOLD_RUST246_INDEPENDENT_REJOIN_CUSTODY_UNPROVEN"
    return {"status":status,"rust245_status":base["status"],
            "original_survivor_receipts":base["surviving_checkpoint_receipts"],
            "original_competing_histories":base["competing_histories"],
            "rejoin_receipts":receipts,"rejoin_competing_histories":branch_records,
            "original_missing_custodians":base["missing_custodians"],
            "independent_custody_verified":False,
            "rejoin_authorized":False,"recovery_authorized":False,
            "successor_authorized":False,"replacement_authorized":False,
            "active_successors":[]}
