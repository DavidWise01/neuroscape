#!/usr/bin/env python3
"""RUST-188: signed witness survivability with declared custody domains.

A registry is caller supplied, not evidence of actual independent operation.
Compromised keys are excluded from eligible quorum counting, while all signed
claims (including minority forks) are retained as observed evidence.
Never promote a branch or assert finality from declared domains alone.
"""
from collections import defaultdict
from signed_recovery_rust186 import verify_attestation
from key_rotation_rust182 import _hash
from atomic_revocation_rust184 import recover

CLAIM_FIELDS={"document","signature_b64","public_key_pem","trusted_key_sha256",
              "trusted_minimum_checkpoint_sha256","previous_checkpoint"}
REG_FIELDS={"schema","custodians","compromised_keys"}
CUST_FIELDS={"key_sha256","custody_domain"}

def assess_survivability(claims, registry, required=3):
    if type(required) is not int or required<3:
        raise ValueError("QUORUM_BELOW_THREE")
    if not isinstance(registry,dict) or set(registry)!=REG_FIELDS or registry["schema"]!="rust188-custody-registry-v1":
        raise ValueError("INVALID_CUSTODY_REGISTRY")
    registered=registry["custodians"]
    compromised=registry["compromised_keys"]
    if not isinstance(registered,dict) or not registered or not isinstance(compromised,list):
        raise ValueError("INVALID_CUSTODY_REGISTRY")
    if len(compromised)!=len(set(compromised)):
        raise ValueError("DUPLICATE_COMPROMISE_ENTRY")
    for pin in compromised:
        _hash(pin,"COMPROMISED_KEY")
    seen_keys=set()
    for cid,details in registered.items():
        if not isinstance(cid,str) or not cid.strip() or not isinstance(details,dict) or set(details)!=CUST_FIELDS:
            raise ValueError("INVALID_CUSTODIAN_REGISTRATION")
        _hash(details["key_sha256"],"REGISTERED_KEY")
        if details["key_sha256"] in seen_keys:
            raise ValueError("REGISTRY_KEY_COLLISION")
        seen_keys.add(details["key_sha256"])
        if not isinstance(details["custody_domain"],str) or not details["custody_domain"].strip():
            raise ValueError("INVALID_CUSTODY_DOMAIN")
    if not isinstance(claims,list):
        raise ValueError("INVALID_CLAIMS")
    seen_ids=set()
    branches=defaultdict(lambda:{"all":[],"eligible":[],"domains":set()})
    evidence=[]
    for claim in claims:
        if not isinstance(claim,dict) or set(claim)!=CLAIM_FIELDS:
            raise ValueError("INVALID_SIGNED_CLAIM")
        document=claim["document"]
        if not isinstance(document,dict):
            raise ValueError("INVALID_SIGNED_DOCUMENT")
        cid=document.get("custodian_id")
        if cid not in registered or cid in seen_ids:
            raise ValueError("UNREGISTERED_OR_DUPLICATE_CUSTODIAN")
        seen_ids.add(cid)
        pin=claim["trusted_key_sha256"]
        if pin!=registered[cid]["key_sha256"]:
            raise ValueError("REGISTERED_KEY_SUBSTITUTION")
        pem=claim["public_key_pem"]
        if not isinstance(pem,str):
            raise ValueError("INVALID_PUBLIC_KEY_ENCODING")
        attestation=verify_attestation(document,claim["signature_b64"],pem.encode("ascii"),
                         pin,claim["trusted_minimum_checkpoint_sha256"],claim["previous_checkpoint"])
        state=(document["records"],document["head_sha256"],document["genesis_key_sha256"])
        group=branches[state]
        group["all"].append(cid)
        eligible=pin not in compromised
        if eligible:
            group["eligible"].append(cid)
            group["domains"].add(registered[cid]["custody_domain"])
        evidence.append({"custodian_id":cid,"checkpoint_sha256":attestation["checkpoint_sha256"],
                         "key_sha256":pin,"eligible":eligible,
                         "custody_domain_claim":registered[cid]["custody_domain"]})
    represented=[]
    for (count,head,genesis),g in sorted(branches.items()):
        represented.append({"records":count,"head_sha256":head,"genesis_key_sha256":genesis,
                            "signed_custodians":sorted(g["all"]),
                            "eligible_custodians":sorted(g["eligible"]),
                            "eligible_signatures":len(g["eligible"]),
                            "claimed_domains":sorted(g["domains"]),
                            "declared_domain_count":len(g["domains"])})
    qualified=[b for b in represented if b["eligible_signatures"]>=required and b["declared_domain_count"]>=required]
    if len(represented)>1:
        state="HOLD_SPLIT_BRAIN_ALL_BRANCHES_RETAINED"
    elif len(qualified)==1:
        state="HOLD_DECLARED_DOMAIN_QUORUM_UNVERIFIED"
    else:
        state="HOLD_INSUFFICIENT_SURVIVING_WITNESSES"
    return {"status":state,"required":required,"present_claims":len(evidence),
            "absent_custodians":sorted(set(registered)-seen_ids),
            "compromised_key_count":len(compromised),
            "branches":represented,"evidence":evidence,
            "candidate":qualified[0] if len(represented)==1 and len(qualified)==1 else None,
            "independent_custody_verified":False,"recovery_finality_verified":False}

def observe_survivor_recovery(ledger_path,claims,registry,required=3):
    result=assess_survivability(claims,registry,required)
    candidate=result["candidate"]
    if candidate is None:
        result["local_ledger_matches_candidate"]=False
        return result
    checked=recover(ledger_path,candidate["genesis_key_sha256"],
                    candidate["records"],candidate["head_sha256"])
    result["local_ledger_matches_candidate"]=True
    result["local_ledger_head_sha256"]=checked["head_sha256"]
    return result
