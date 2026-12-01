#!/usr/bin/env python3
"""RUST-256: returning issuer rejoin and immutable historical minority testimony.

Returning-issuer signatures are checked against originally pinned historical
issuer receipt commitments and a separate frozen rejoin pin. The original
branch and every signed dispute are retained. Rejoin is an observation, not
majority approval, recovery, custody, or finality authority.
"""
from collections import defaultdict
from issuer_fork_survival_rust255 import reconcile as qualify255
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from key_rotation_rust182 import _verify

FIELDS={"schema","epoch","issuer_id","original_receipt_sha256",
        "original_epoch_head_sha256","claimed_epoch_head_sha256",
        "historical_parent_sha256","rejoin_challenge_sha256",
        "previous_rejoin_sha256"}
SIGNED={"statement","public_key_pem","signature_b64"}
GENESIS="0"*64

def _hex(v,label):
    if not isinstance(v,str) or len(v)!=64 or any(c not in "0123456789abcdef" for c in v):
        raise ValueError("RUST256_INVALID_"+label)

def rejoin(epoch,issuer_id,original_receipt_sha256,original_epoch_head_sha256,
           claimed_epoch_head_sha256,historical_parent_sha256,
           rejoin_challenge_sha256,previous_rejoin_sha256):
    if type(epoch) is not int or epoch<1 or not isinstance(issuer_id,str) or not issuer_id:
        raise ValueError("RUST256_INVALID_REJOIN_ID")
    for name,v in (("ORIGINAL_RECEIPT",original_receipt_sha256),
                   ("ORIGINAL_HEAD",original_epoch_head_sha256),
                   ("CLAIMED_HEAD",claimed_epoch_head_sha256),
                   ("HISTORICAL_PARENT",historical_parent_sha256),
                   ("CHALLENGE",rejoin_challenge_sha256),
                   ("REJOIN_PARENT",previous_rejoin_sha256)):
        _hex(v,name)
    return {"schema":"rust256-historical-fork-rejoin-v1","epoch":epoch,
            "issuer_id":issuer_id,"original_receipt_sha256":original_receipt_sha256,
            "original_epoch_head_sha256":original_epoch_head_sha256,
            "claimed_epoch_head_sha256":claimed_epoch_head_sha256,
            "historical_parent_sha256":historical_parent_sha256,
            "rejoin_challenge_sha256":rejoin_challenge_sha256,
            "previous_rejoin_sha256":previous_rejoin_sha256}

def qualify(rust255_args,signed_rejoins,frozen_rejoin_pins,
            previous_rejoin_sha256=GENESIS,consumed_rejoin_challenges=()):
    _hex(previous_rejoin_sha256,"PREVIOUS_REJOIN")
    if (not isinstance(rust255_args,dict) or not isinstance(signed_rejoins,list) or
        not isinstance(frozen_rejoin_pins,dict) or
        not isinstance(consumed_rejoin_challenges,(tuple,list,set))):
        raise ValueError("RUST256_INVALID_INPUT")
    baseline=qualify255(**rust255_args)
    roots=rust255_args["issuer_signing_roots"]
    original_pins=rust255_args["frozen_historical_receipt_pins"]
    original_heads=rust255_args["original_epoch_heads"]
    withdrawn=set(rust255_args.get("withdrawn_issuers",()))
    used=set(consumed_rejoin_challenges)
    for c in used:_hex(c,"CONSUMED_CHALLENGE")
    seen=set();receipts=[];new_branches=defaultdict(set)
    for envelope in signed_rejoins:
        if not isinstance(envelope,dict) or set(envelope)!=SIGNED:
            raise ValueError("RUST256_INVALID_SIGNED_REJOIN")
        d=envelope["statement"]
        if not isinstance(d,dict) or set(d)!=FIELDS:
            raise ValueError("RUST256_INVALID_REJOIN")
        exact=rejoin(d["epoch"],d["issuer_id"],d["original_receipt_sha256"],
                     d["original_epoch_head_sha256"],d["claimed_epoch_head_sha256"],
                     d["historical_parent_sha256"],d["rejoin_challenge_sha256"],
                     d["previous_rejoin_sha256"])
        if d!=exact:raise ValueError("RUST256_NONCANONICAL_REJOIN")
        identity=(d["epoch"],d["issuer_id"])
        if identity in seen or d["issuer_id"] not in roots:
            raise ValueError("RUST256_DUPLICATE_OR_UNKNOWN_ISSUER")
        seen.add(identity)
        if d["rejoin_challenge_sha256"] in used:
            raise ValueError("RUST256_REPLAYED_REJOIN_CHALLENGE")
        used.add(d["rejoin_challenge_sha256"])
        root=roots[d["issuer_id"]];_hex(root,"ISSUER_ROOT")
        if not isinstance(envelope["public_key_pem"],str):
            raise ValueError("RUST256_INVALID_PUBLIC_KEY")
        _verify(canonical(d),envelope["signature_b64"],
                envelope["public_key_pem"].encode("ascii"),root)
        pin=sha(canonical(d))
        key=f'{d["epoch"]}:{d["issuer_id"]}'
        historical_parent=GENESIS if d["epoch"]==1 else original_heads.get(str(d["epoch"]-1))
        report={"epoch":d["epoch"],"issuer_id":d["issuer_id"],
                "rejoin_sha256":pin,
                "original_receipt_sha256":d["original_receipt_sha256"],
                "original_receipt_matches":original_pins.get(key)==d["original_receipt_sha256"],
                "original_epoch_head_matches":original_heads.get(str(d["epoch"]))==d["original_epoch_head_sha256"],
                "historical_parent_matches":historical_parent==d["historical_parent_sha256"],
                "rejoin_parent_matches":d["previous_rejoin_sha256"]==previous_rejoin_sha256,
                "claimed_epoch_head_sha256":d["claimed_epoch_head_sha256"],
                "rejoin_pin_matches":frozen_rejoin_pins.get(key)==pin,
                "withdrawn_issuer":d["issuer_id"] in withdrawn}
        receipts.append(report)
        new_branches[(d["epoch"],d["claimed_epoch_head_sha256"],
                      d["historical_parent_sha256"])].add(d["issuer_id"])
    # Never replace or delete the predecessor's competing branches.
    merged={}
    for b in baseline["competing_epoch_branches"]:
        key=(b["epoch"],b["head_sha256"],b["parent_sha256"])
        merged.setdefault(key,set()).update(b["issuers"])
    for key,ids in new_branches.items():merged.setdefault(key,set()).update(ids)
    branches=[{"epoch":e,"head_sha256":h,"parent_sha256":p,"issuers":sorted(v)}
              for (e,h,p),v in sorted(merged.items())]
    signed_keys={f'{r["epoch"]}:{r["issuer_id"]}' for r in receipts}
    if baseline["status"] not in (
        "HOLD_RUST255_INDEPENDENT_HISTORICAL_CUSTODY_UNPROVEN",
        "HOLD_RUST255_WITHDRAWN_ISSUER_HISTORY_RETAINED",
        "HOLD_RUST255_SIGNED_COMPETING_EPOCH_BRANCH"):
        status="HOLD_RUST256_UNQUALIFIED_HISTORICAL_PREDECESSOR"
    elif not receipts:
        status="HOLD_RUST256_REJOIN_EVIDENCE_MISSING"
    elif any(not r["original_receipt_matches"] or not r["original_epoch_head_matches"]
             or not r["historical_parent_matches"] for r in receipts):
        status="HOLD_RUST256_ORIGINAL_MINORITY_HISTORY_CONFLICT"
    elif any(not r["rejoin_parent_matches"] for r in receipts):
        status="HOLD_RUST256_REJOIN_ANCESTRY_CONFLICT"
    elif any(r["claimed_epoch_head_sha256"]!=original_heads.get(str(r["epoch"]))
             for r in receipts) or baseline["status"]=="HOLD_RUST255_SIGNED_COMPETING_EPOCH_BRANCH":
        status="HOLD_RUST256_DISPUTED_REJOIN_FORK_RETAINED"
    elif set(frozen_rejoin_pins)!=signed_keys:
        status="HOLD_RUST256_MISSING_FROZEN_REJOIN_PINS"
    elif any(not r["rejoin_pin_matches"] for r in receipts):
        status="HOLD_RUST256_REJOIN_RECEIPT_REPIN"
    else:
        status="HOLD_RUST256_INDEPENDENT_REJOIN_FINALITY_UNPROVEN"
    return {"status":status,"predecessor_status":baseline["status"],
            "original_epoch_history":baseline["original_epoch_history"],
            "historical_receipts":baseline["historical_signed_claims"],
            "signed_rejoins":receipts,"competing_epoch_branches":branches,
            "withdrawn_issuers":sorted(withdrawn),
            "independent_custody_verified":False,
            "minority_replacement_authorized":False,
            "rejoin_authorized":False,"recovery_authorized":False,
            "successor_authorized":False,"active_successors":[]}
