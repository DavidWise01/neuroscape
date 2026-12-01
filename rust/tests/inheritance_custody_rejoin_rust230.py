#!/usr/bin/env python3
"""RUST-230 — frozen historical rejoin and split-brain evidence qualification.

Observation-only. A valid returning signature never proves independent custody.
The originally retained external receipt pin remains authoritative for comparison.
"""
from reconcile_external_trace_rust175 import canonical
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash, _verify
from inheritance_custody_survival_rust229 import qualify as qualify_229

KEYS={"schema","custodian_id","frozen_receipt_sha256",
      "frozen_checkpoint_sha256","prior_rejoin_sha256","challenge_sha256",
      "rejoin_epoch","observed_branch_sha256"}
CLAIM_KEYS={"statement","public_key_pem","signature_b64"}

def rejoin_statement(custodian_id,frozen_receipt_sha256,frozen_checkpoint_sha256,
                     prior_rejoin_sha256,challenge_sha256,rejoin_epoch,
                     observed_branch_sha256):
    if not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("INVALID_RUST230_CUSTODIAN")
    if type(rejoin_epoch) is not int or rejoin_epoch<1:
        raise ValueError("INVALID_RUST230_EPOCH")
    for name,value in (("RECEIPT",frozen_receipt_sha256),
                       ("CHECKPOINT",frozen_checkpoint_sha256),
                       ("PARENT",prior_rejoin_sha256),
                       ("CHALLENGE",challenge_sha256),
                       ("BRANCH",observed_branch_sha256)):
        _hash(value,"RUST230_"+name)
    return {"schema":"rust230-frozen-rejoin-v1","custodian_id":custodian_id,
            "frozen_receipt_sha256":frozen_receipt_sha256,
            "frozen_checkpoint_sha256":frozen_checkpoint_sha256,
            "prior_rejoin_sha256":prior_rejoin_sha256,
            "challenge_sha256":challenge_sha256,"rejoin_epoch":rejoin_epoch,
            "observed_branch_sha256":observed_branch_sha256}

def qualify(rust229_args,rejoin_claims,external_rejoin_head,
            historical_rejoin_parent,consumed_rejoin_challenges=()):
    prior=qualify_229(**rust229_args)
    _hash(external_rejoin_head,"RUST230_EXTERNAL_REJOIN_HEAD")
    _hash(historical_rejoin_parent,"RUST230_HISTORICAL_PARENT")
    if not isinstance(rejoin_claims,list) or not isinstance(consumed_rejoin_challenges,(list,tuple,set)):
        raise ValueError("INVALID_RUST230_REJOIN_INPUT")
    used=set(consumed_rejoin_challenges)
    for c in used:_hash(c,"RUST230_CONSUMED_CHALLENGE")
    old_roots=rust229_args["custodian_key_roots"]
    historical_pins=rust229_args["external_receipt_pins"]
    frozen_checkpoint=rust229_args["rust228_args"]["fixed_external_head"]
    offline=set(rust229_args.get("unavailable_custodians",()))
    seen=set();parent=historical_rejoin_parent;records=[];branches={}
    for i,claim in enumerate(rejoin_claims):
        if not isinstance(claim,dict) or set(claim)!=CLAIM_KEYS:
            raise ValueError("INVALID_RUST230_SIGNED_REJOIN")
        doc=claim["statement"]
        if not isinstance(doc,dict) or set(doc)!=KEYS:
            raise ValueError("INVALID_RUST230_STATEMENT")
        if doc!=rejoin_statement(**{k:doc[k] for k in (
                "custodian_id","frozen_receipt_sha256","frozen_checkpoint_sha256",
                "prior_rejoin_sha256","challenge_sha256","rejoin_epoch",
                "observed_branch_sha256")}):
            raise ValueError("NONCANONICAL_RUST230_STATEMENT")
        wid=doc["custodian_id"]
        if wid in seen or wid not in old_roots:
            raise ValueError("DUPLICATE_OR_UNKNOWN_RUST230_REJOIN")
        seen.add(wid)
        if doc["challenge_sha256"] in used:
            raise ValueError("REPLAYED_RUST230_REJOIN_CHALLENGE")
        used.add(doc["challenge_sha256"])
        if not isinstance(claim["public_key_pem"],str):
            raise ValueError("INVALID_RUST230_PUBLIC_KEY")
        _verify(canonical(doc),claim["signature_b64"],
                claim["public_key_pem"].encode("ascii"),old_roots[wid])
        if doc["prior_rejoin_sha256"]!=parent or doc["rejoin_epoch"]!=i+1:
            raise ValueError("RUST230_REJOIN_ANCESTRY_CONFLICT")
        if wid not in offline:
            raise ValueError("RUST230_UNOBSERVED_OUTAGE")
        parent=digest(doc)
        branches.setdefault(doc["observed_branch_sha256"],[]).append(wid)
        records.append({"custodian_id":wid,"statement_sha256":parent,
                        "observed_branch_sha256":doc["observed_branch_sha256"],
                        "frozen_receipt_sha256":doc["frozen_receipt_sha256"],
                        "frozen_checkpoint_sha256":doc["frozen_checkpoint_sha256"]})
    if prior["status"]!="HOLD_RUST229_INDEPENDENT_SURVIVAL_UNPROVEN":
        status="HOLD_RUST230_PREDECESSOR_CONFLICT"
    elif not rejoin_claims:
        status="HOLD_RUST230_NO_REJOIN_EVIDENCE"
    elif any(r["frozen_receipt_sha256"]!=historical_pins.get(r["custodian_id"]) or
             r["frozen_checkpoint_sha256"]!=frozen_checkpoint for r in records):
        status="HOLD_RUST230_FROZEN_HISTORY_CONFLICT"
    elif len(branches)>1 or any(b!=frozen_checkpoint for b in branches):
        status="HOLD_RUST230_SPLIT_BRAIN_BRANCH_RETAINED"
    elif parent!=external_rejoin_head:
        status="HOLD_RUST230_OUTSIDE_REJOIN_HEAD_CONFLICT"
    else:
        status="HOLD_RUST230_INDEPENDENT_REJOIN_UNPROVEN"
    return {"status":status,"rust229_status":prior["status"],
            "rejoin_receipts":records,
            "competing_branches":[{"checkpoint_sha256":b,"custodians":sorted(ids)}
                                  for b,ids in sorted(branches.items())],
            "historical_receipts_preserved":True,
            "independent_custody_verified":False,"recovery_authorized":False,
            "replacement_authorized":False,"active_successors":[]}
