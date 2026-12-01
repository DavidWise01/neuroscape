#!/usr/bin/env python3
"""RUST-255: signed issuer withdrawal and historical epoch-fork survival.

The canonical original epoch highwaters are caller-frozen before dispute.
Signed rival claims are retained as branches, not used to replace original
history. Withdrawing issuers retain historical signatures. All statuses HOLD:
neither a majority nor signature count authorizes recovery or finality.
"""
from collections import defaultdict
from chained_epoch_highwater_rust254 import qualify as qualify254,issue_receipt,GENESIS
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from key_rotation_rust182 import _verify

FIELDS={"schema","epoch","epoch_head_sha256","previous_epoch_sha256",
        "issuer_id","challenge_sha256"}
SIGNED={"statement","public_key_pem","signature_b64"}

def _hex(value,label):
    if not isinstance(value,str) or len(value)!=64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("RUST255_INVALID_"+label)

def reconcile(qualification_args,original_epoch_heads,
              signed_historical_receipts,issuer_signing_roots,
              frozen_historical_receipt_pins,withdrawn_issuers=(),
              consumed_issuer_challenges=()):
    if (not isinstance(qualification_args,dict) or
        not isinstance(original_epoch_heads,dict) or
        not isinstance(signed_historical_receipts,list) or
        not isinstance(issuer_signing_roots,dict) or
        not isinstance(frozen_historical_receipt_pins,dict) or
        not isinstance(withdrawn_issuers,(tuple,list,set)) or
        not isinstance(consumed_issuer_challenges,(tuple,list,set))):
        raise ValueError("RUST255_INVALID_INPUT")
    withdrawn=set(withdrawn_issuers)
    if not withdrawn<=set(issuer_signing_roots):
        raise ValueError("RUST255_UNKNOWN_WITHDRAWN_ISSUER")
    for value in original_epoch_heads.values():_hex(value,"FROZEN_EPOCH")
    for value in frozen_historical_receipt_pins.values():_hex(value,"FROZEN_RECEIPT")
    used=set(consumed_issuer_challenges)
    for value in used:_hex(value,"CONSUMED_CHALLENGE")
    baseline=qualify254(**qualification_args)
    if not baseline["epoch_history"]:
        return _hold("HOLD_RUST255_ORIGINAL_EPOCH_HISTORY_UNAVAILABLE",
                     baseline,[],[],sorted(withdrawn),[])
    historical=baseline["epoch_history"]
    expected={str(x["epoch"]):x["epoch_head_sha256"] for x in historical}
    seen=set();challenge_seen=set();claims=[];branches=defaultdict(set)
    for item in historical:
        branches[(item["epoch"],item["epoch_head_sha256"],item["previous_epoch_sha256"])].add("FROZEN_ORIGINAL")
    for envelope in signed_historical_receipts:
        if not isinstance(envelope,dict) or set(envelope)!=SIGNED:
            raise ValueError("RUST255_INVALID_SIGNED_HISTORICAL_RECEIPT")
        doc=envelope["statement"]
        if not isinstance(doc,dict) or set(doc)!=FIELDS:
            raise ValueError("RUST255_INVALID_HISTORICAL_RECEIPT")
        rebuilt=issue_receipt(doc["epoch"],doc["epoch_head_sha256"],
                              doc["previous_epoch_sha256"],doc["issuer_id"],
                              doc["challenge_sha256"])
        if rebuilt!=doc:raise ValueError("RUST255_NONCANONICAL_RECEIPT")
        identity=(doc["epoch"],doc["issuer_id"])
        if identity in seen or doc["issuer_id"] not in issuer_signing_roots:
            raise ValueError("RUST255_DUPLICATE_OR_UNKNOWN_ISSUER")
        seen.add(identity)
        if doc["challenge_sha256"] in challenge_seen or doc["challenge_sha256"] in used:
            raise ValueError("RUST255_REPLAYED_ISSUER_CHALLENGE")
        challenge_seen.add(doc["challenge_sha256"])
        root=issuer_signing_roots[doc["issuer_id"]];_hex(root,"ISSUER_ROOT")
        if not isinstance(envelope["public_key_pem"],str):
            raise ValueError("RUST255_INVALID_PUBLIC_KEY")
        _verify(canonical(doc),envelope["signature_b64"],
                envelope["public_key_pem"].encode("ascii"),root)
        pin=sha(canonical(doc))
        epoch=str(doc["epoch"])
        frozen_parent=GENESIS if doc["epoch"]==1 else original_epoch_heads.get(str(doc["epoch"]-1))
        item={"epoch":doc["epoch"],"issuer_id":doc["issuer_id"],
              "head_sha256":doc["epoch_head_sha256"],
              "parent_sha256":doc["previous_epoch_sha256"],
              "receipt_sha256":pin,
              "original_head_match":doc["epoch_head_sha256"]==original_epoch_heads.get(epoch),
              "original_parent_match":doc["previous_epoch_sha256"]==frozen_parent,
              "historical_receipt_pin_match":
                  frozen_historical_receipt_pins.get(f'{epoch}:{doc["issuer_id"]}')==pin,
              "withdrawn_issuer":doc["issuer_id"] in withdrawn}
        claims.append(item)
        branches[(doc["epoch"],doc["epoch_head_sha256"],doc["previous_epoch_sha256"])].add(doc["issuer_id"])
    fork_records=[{"epoch":e,"head_sha256":h,"parent_sha256":p,"issuers":sorted(holders)}
                  for (e,h,p),holders in sorted(branches.items())]
    claimed_keys={f'{c["epoch"]}:{c["issuer_id"]}' for c in claims}
    if original_epoch_heads!=expected:
        status="HOLD_RUST255_ORIGINAL_HIGHWATER_CONFLICT"
    elif baseline["status"]!="HOLD_RUST254_INDEPENDENT_ISSUANCE_CUSTODY_UNPROVEN":
        status="HOLD_RUST255_PREDECESSOR_QUALIFICATION_FAILED"
    elif set(frozen_historical_receipt_pins)!=claimed_keys:
        status="HOLD_RUST255_MISSING_FROZEN_HISTORICAL_RECEIPTS"
    elif any(not c["historical_receipt_pin_match"] for c in claims):
        status="HOLD_RUST255_HISTORICAL_RECEIPT_REPIN"
    elif any(not c["original_head_match"] or not c["original_parent_match"] for c in claims):
        status="HOLD_RUST255_SIGNED_COMPETING_EPOCH_BRANCH"
    elif set(issuer_signing_roots)-withdrawn-{c["issuer_id"] for c in claims}:
        status="HOLD_RUST255_ACTIVE_ISSUER_EVIDENCE_MISSING"
    elif not claims:
        status="HOLD_RUST255_NO_HISTORICAL_ISSUER_EVIDENCE"
    elif withdrawn:
        status="HOLD_RUST255_WITHDRAWN_ISSUER_HISTORY_RETAINED"
    else:
        status="HOLD_RUST255_INDEPENDENT_HISTORICAL_CUSTODY_UNPROVEN"
    return _hold(status,baseline,claims,fork_records,sorted(withdrawn),
                 [x for x in historical])

def _hold(status,baseline,claims,branches,withdrawn,history):
    return {"status":status,"r254_status":baseline["status"],
            "original_epoch_history":history,
            "historical_signed_claims":claims,
            "competing_epoch_branches":branches,
            "withdrawn_issuers":withdrawn,
            "independent_issuer_custody_verified":False,
            "epoch_finality_authorized":False,
            "recovery_authorized":False,
            "successor_authorized":False,"active_successors":[]}
