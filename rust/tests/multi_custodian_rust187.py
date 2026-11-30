#!/usr/bin/env python3
"""RUST-187 — multi-custodian signed checkpoint agreement and split-brain HOLD.

Three distinct pinned Ed25519 keys must sign compatible high-water records.
Distinct key fingerprints and custodian labels do NOT prove operator independence.
All signed conflicting heads are retained; no branch is promoted to finality.
"""
import hashlib
from collections import defaultdict
from reconcile_external_trace_rust175 import canonical
from signed_recovery_rust186 import verify_attestation
from atomic_revocation_rust184 import recover

CLAIM_FIELDS={"document","signature_b64","public_key_pem","trusted_key_sha256",
              "trusted_minimum_checkpoint_sha256","previous_checkpoint"}

def reconcile_claims(claims, quorum=3):
    if type(quorum) is not int or quorum<3:
        raise ValueError("QUORUM_BELOW_THREE")
    if not isinstance(claims,list) or len(claims)<quorum:
        raise ValueError("INSUFFICIENT_CUSTODIAN_CLAIMS")
    custodian_ids=set()
    key_ids=set()
    verified=[]
    for claim in claims:
        if not isinstance(claim,dict) or set(claim)!=CLAIM_FIELDS:
            raise ValueError("INVALID_CUSTODIAN_CLAIM_SCHEMA")
        doc=claim["document"]
        if not isinstance(doc,dict):
            raise ValueError("INVALID_CUSTODIAN_DOCUMENT")
        cid=doc.get("custodian_id")
        keypin=claim["trusted_key_sha256"]
        if cid in custodian_ids:
            raise ValueError("DUPLICATE_CUSTODIAN_ID")
        if keypin in key_ids:
            raise ValueError("REUSED_SIGNING_KEY")
        custodian_ids.add(cid)
        key_ids.add(keypin)
        attestation=verify_attestation(doc,claim["signature_b64"],
                            claim["public_key_pem"].encode("ascii") if isinstance(claim["public_key_pem"],str) else b"",
                            keypin,claim["trusted_minimum_checkpoint_sha256"],
                            claim["previous_checkpoint"])
        record={"custodian_id":cid,"key_sha256":keypin,
                "checkpoint_sha256":attestation["checkpoint_sha256"],
                "records":doc["records"],"head_sha256":doc["head_sha256"],
                "genesis_key_sha256":doc["genesis_key_sha256"],
                "sequence":doc["sequence"]}
        verified.append(record)
    # A quorum agrees on exactly the same ledger state, not merely the same
    # record count. Independent signing keys cannot certify independent owners.
    groups=defaultdict(list)
    for entry in verified:
        key=(entry["records"],entry["head_sha256"],entry["genesis_key_sha256"])
        groups[key].append(entry["custodian_id"])
    represented=[{"records":k[0],"head_sha256":k[1],
                  "genesis_key_sha256":k[2],
                  "custodians":sorted(ids),"signed_claim_count":len(ids)}
                 for k,ids in sorted(groups.items())]
    quorum_groups=[v for v in represented if v["signed_claim_count"]>=quorum]
    if len(represented)>1:
        status="HOLD_SPLIT_BRAIN_SIGNED_CLAIMS"
    elif len(quorum_groups)==1:
        status="HOLD_QUORUM_SIGNED_CUSTODY_INDEPENDENCE_UNVERIFIED"
    else:
        status="HOLD_NO_SIGNED_QUORUM"
    return {"status":status,"claims":verified,"branches":represented,
            "quorum_required":quorum,"independent_custody_verified":False,
            "recovery_finality_verified":False,
            "candidate":quorum_groups[0] if len(quorum_groups)==1 and len(represented)==1 else None}

def observe_recovery(ledger_path, claims, quorum=3):
    result=reconcile_claims(claims,quorum)
    # Never silently resolve a signed conflict or accept a non-quorum group.
    if result["candidate"] is None:
        result["local_ledger_matches_candidate"]=False
        return result
    candidate=result["candidate"]
    checked=recover(ledger_path,candidate["genesis_key_sha256"],
                    candidate["records"],candidate["head_sha256"])
    result["local_ledger_matches_candidate"]=True
    result["local_ledger_head_sha256"]=checked["head_sha256"]
    return result
