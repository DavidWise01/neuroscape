#!/usr/bin/env python3
"""RUST-189: signed custodian reconstitution without duplicate historical votes.

Requires a fixed digest of the departed custodian's earlier signed checkpoint,
a signed observation from the absence window, and a newly signed replacement
checkpoint referencing that prior checkpoint. The historical registry is
caller supplied: this verifies consistency, NOT authority to rotate or
independent control of the new key.
"""
import hashlib
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash
from signed_recovery_rust186 import verify_attestation

CLAIM_FIELDS={"document","signature_b64","public_key_pem","trusted_key_sha256",
              "trusted_minimum_checkpoint_sha256","previous_checkpoint"}

def _verified(claim):
    if not isinstance(claim,dict) or set(claim)!=CLAIM_FIELDS:
        raise ValueError("INVALID_SIGNED_CLAIM")
    document=claim["document"]
    if not isinstance(document,dict) or not isinstance(claim["public_key_pem"],str):
        raise ValueError("INVALID_SIGNED_DOCUMENT")
    return verify_attestation(document,claim["signature_b64"],
        claim["public_key_pem"].encode("ascii"),claim["trusted_key_sha256"],
        claim["trusted_minimum_checkpoint_sha256"],claim["previous_checkpoint"])

def reconstitute(prior_claim,replacement_claim,absence_claim,active_claims,
                 registry,stable_id,previously_pinned_checkpoint_sha256):
    if not isinstance(registry,dict) or set(registry)!={"schema","identities"} or registry["schema"]!="rust189-identity-v1":
        raise ValueError("INVALID_HISTORICAL_REGISTRY")
    identities=registry["identities"]
    if not isinstance(identities,dict) or not identities:
        raise ValueError("INVALID_HISTORICAL_REGISTRY")
    if stable_id not in identities:
        raise ValueError("UNKNOWN_STABLE_IDENTITY")
    if not isinstance(active_claims,list) or not active_claims:
        raise ValueError("MISSING_ACTIVE_WITNESSES")
    _hash(previously_pinned_checkpoint_sha256,"PRIOR_CHECKPOINT_PIN")
    prior=_verified(prior_claim)
    replacement=_verified(replacement_claim)
    absence=_verified(absence_claim)
    old=prior_claim["document"]
    new=replacement_claim["document"]
    middle=absence_claim["document"]
    record=identities[stable_id]
    if not isinstance(record,dict) or set(record)!={"custodian_id","key_sha256","custody_domain"}:
        raise ValueError("INVALID_HISTORICAL_IDENTITY")
    if record["custodian_id"]!=old["custodian_id"] or record["key_sha256"]!=prior_claim["trusted_key_sha256"]:
        raise ValueError("HISTORICAL_IDENTITY_SUBSTITUTION")
    if prior["checkpoint_sha256"]!=previously_pinned_checkpoint_sha256:
        raise ValueError("PREEXISTING_CHECKPOINT_CONFLICT")
    if new["parent_checkpoint_sha256"]!=prior["checkpoint_sha256"]:
        raise ValueError("REJOIN_ANCESTRY_REWRITE")
    if new["sequence"]<=old["sequence"] or new["records"]<old["records"]:
        raise ValueError("REJOIN_SEQUENCE_ROLLBACK")
    if old["genesis_key_sha256"]!=new["genesis_key_sha256"]:
        raise ValueError("GENESIS_SUBSTITUTION")
    if new["head_sha256"]!=middle["head_sha256"] or new["records"]!=middle["records"] or new["genesis_key_sha256"]!=middle["genesis_key_sha256"]:
        raise ValueError("ABSENCE_HISTORY_REWRITE")
    if new["custodian_id"]==old["custodian_id"] or replacement_claim["trusted_key_sha256"]==prior_claim["trusted_key_sha256"]:
        raise ValueError("REJOIN_NOT_A_REPLACEMENT")
    active={}
    seen_keys={prior_claim["trusted_key_sha256"],replacement_claim["trusted_key_sha256"]}
    for claim in active_claims:
        check=_verified(claim)
        doc=claim["document"]
        cid=doc["custodian_id"]
        if cid in active or cid in (old["custodian_id"],new["custodian_id"]):
            raise ValueError("DUPLICATE_HISTORICAL_CUSTODIAN")
        if claim["trusted_key_sha256"] in seen_keys:
            raise ValueError("REUSED_HISTORICAL_SIGNING_KEY")
        seen_keys.add(claim["trusted_key_sha256"])
        matching=[sid for sid,info in identities.items()
                  if isinstance(info,dict) and info.get("custodian_id")==cid
                  and info.get("key_sha256")==claim["trusted_key_sha256"]]
        if len(matching)!=1 or matching[0]==stable_id:
            raise ValueError("UNREGISTERED_OR_RENAMED_ACTIVE_IDENTITY")
        if doc["head_sha256"]!=middle["head_sha256"] or doc["records"]!=middle["records"] or doc["genesis_key_sha256"]!=middle["genesis_key_sha256"]:
            raise ValueError("ACTIVE_WITNESS_FORK_RETAIN_HOLD")
        active[matching[0]]=cid
    if middle["custodian_id"] not in [c["document"]["custodian_id"] for c in active_claims]:
        raise ValueError("ABSENCE_WITNESS_NOT_ACTIVE")
    if not isinstance(record["custody_domain"],str) or not record["custody_domain"].strip():
        raise ValueError("INVALID_CUSTODY_DOMAIN")
    if any(not isinstance(identities[sid].get("custody_domain"),str) for sid in active):
        raise ValueError("INVALID_CUSTODY_DOMAIN")
    declared_domains=[record["custody_domain"],*[identities[sid]["custody_domain"] for sid in active]]
    if len(set(declared_domains))!=len(declared_domains):
        raise ValueError("SHARED_DECLARED_CUSTODY_DOMAIN")
    return {"status":"HOLD_REJOIN_CUSTODY_AND_AUTHORITY_UNVERIFIED",
            "stable_identity":stable_id,"retired_custodian_id":old["custodian_id"],
            "replacement_custodian_id":new["custodian_id"],
            "prior_checkpoint_sha256":prior["checkpoint_sha256"],
            "absence_checkpoint_sha256":absence["checkpoint_sha256"],
            "replacement_checkpoint_sha256":replacement["checkpoint_sha256"],
            "eligible_stable_identities":sorted([stable_id,*active]),
            "eligible_count":len(active)+1,
            "historical_identity_double_counted":False,
            "independent_custody_verified":False,
            "rotation_authority_verified":False,
            "recovery_finality_verified":False}
