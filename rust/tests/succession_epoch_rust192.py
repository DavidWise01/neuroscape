#!/usr/bin/env python3
"""RUST-192: append-only proposed succession epoch records; finality remains HOLD.

Each new epoch re-qualifies the RUST-191 signed quorum. Existing receipts are
hash-chained and compared with a trusted prior head; history isn't re-certified
without its original signed proposals. This is *not* external finality.
"""
import hashlib
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash
from succession_quorum_rust191 import arbitrate_quorum

ZERO="0"*64
FIELDS={"schema","epoch","stable_id","intent_sha256","prior_head_sha256",
        "retired_key_sha256","successor_key_sha256","receipt_sha256"}

def _digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def make_receipt(epoch,stable_id,intent_sha256,prior_head_sha256,
                 retired_key_sha256,successor_key_sha256):
    if type(epoch) is not int or epoch<1 or not isinstance(stable_id,str) or not stable_id:
        raise ValueError("INVALID_SUCCESSION_EPOCH")
    for name,value in (("INTENT",intent_sha256),("PARENT",prior_head_sha256),
                       ("RETIRED",retired_key_sha256),("SUCCESSOR",successor_key_sha256)):
        _hash(value,name)
    if retired_key_sha256==successor_key_sha256:
        raise ValueError("SAME_KEY_EPOCH")
    body={"schema":"rust192-epoch-receipt-v1","epoch":epoch,
          "stable_id":stable_id,"intent_sha256":intent_sha256,
          "prior_head_sha256":prior_head_sha256,
          "retired_key_sha256":retired_key_sha256,
          "successor_key_sha256":successor_key_sha256}
    return {**body,"receipt_sha256":_digest(body)}

def audit_history(receipts, trusted_head_sha256):
    _hash(trusted_head_sha256,"TRUSTED_HEAD")
    if not isinstance(receipts,list):
        raise ValueError("INVALID_EPOCH_HISTORY")
    head=ZERO
    retired=set()
    latest={}
    seen_intents=set()
    for idx,item in enumerate(receipts):
        if not isinstance(item,dict) or set(item)!=FIELDS:
            raise ValueError("INVALID_EPOCH_RECEIPT")
        expected=make_receipt(item["epoch"],item["stable_id"],item["intent_sha256"],
                              item["prior_head_sha256"],item["retired_key_sha256"],
                              item["successor_key_sha256"])
        if item!=expected or item["prior_head_sha256"]!=head:
            raise ValueError("REWRITTEN_EPOCH_ANCESTRY")
        if item["epoch"]!=idx+1:
            raise ValueError("EPOCH_GAP_OR_REPLAY")
        seat=item["stable_id"]
        if seat in latest and latest[seat]!=item["retired_key_sha256"]:
            raise ValueError("STALE_EPOCH_INCUMBENT")
        if item["retired_key_sha256"] in retired or item["successor_key_sha256"] in retired:
            raise ValueError("RETIRED_KEY_RESURRECTION")
        if item["intent_sha256"] in seen_intents:
            raise ValueError("REPLAYED_SUCCESSION_INTENT")
        seen_intents.add(item["intent_sha256"])
        retired.add(item["retired_key_sha256"])
        latest[seat]=item["successor_key_sha256"]
        head=item["receipt_sha256"]
    if head!=trusted_head_sha256:
        raise ValueError("EXTERNALLY_PINNED_HEAD_CONFLICT")
    return {"head":head,"retired_keys":retired,"incumbents":latest}

def propose_epoch(history, trusted_prior_head_sha256, proposals,
                  prior_claim,absence_claim,registry,stable_id,pinned_prior,
                  revoked_keys=()):
    prior=audit_history(history,trusted_prior_head_sha256)
    current_epoch=len(history)+1
    old=registry["identities"][stable_id]["key_sha256"]
    if stable_id in prior["incumbents"] and old!=prior["incumbents"][stable_id]:
        raise ValueError("REGISTRY_NOT_ADVANCED_TO_PRIOR_EPOCH")
    if old in prior["retired_keys"]:
        raise ValueError("RETIRED_INCUMBENT_CANNOT_AUTHORIZE")
    combined=set(revoked_keys)|prior["retired_keys"]
    arbitration=arbitrate_quorum(proposals,prior_claim,absence_claim,registry,
                                 stable_id,pinned_prior,combined)
    if arbitration["conflicting_proposals"]:
        return {"status":"HOLD_CONTESTED_EPOCH", "branches":arbitration["branches"],
                "candidate_receipt":None,"history":list(history),
                "succession_finality_verified":False}
    decision=arbitration["branches"][0]
    if not decision["succession_candidate_authenticated"]:
        return {"status":"HOLD_INSUFFICIENT_EPOCH_QUORUM",
                "branches":arbitration["branches"],"candidate_receipt":None,
                "history":list(history),"succession_finality_verified":False}
    claim=proposals[0]["claim"]["intent"]
    if claim["old_key_sha256"]!=old or claim["new_key_sha256"] in combined:
        raise ValueError("EPOCH_KEY_CONTINUITY_CONFLICT")
    receipt=make_receipt(current_epoch,stable_id,decision["intent_sha256"],
                         trusted_prior_head_sha256,old,claim["new_key_sha256"])
    return {"status":"HOLD_EPOCH_PREPARED_NOT_FINAL",
            "branches":arbitration["branches"],"candidate_receipt":receipt,
            "history":[*history,receipt],
            "historical_identity_votes":1,
            "succession_finality_verified":False,
            "independent_custody_verified":False}
