#!/usr/bin/env python3
"""RUST-253: temporal custody challenges and correlated response evidence.

Issuance commitments are caller-supplied immutable outside pins. Source
response signatures confirm only key possession, NOT independent controllers.
No signing of new outside pins within this verifier. All outcomes HOLD.
"""
from collections import defaultdict
from key_rotation_rust182 import _verify
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from custody_separation_rust252 import qualify as custody_qualify

ISSUE={"schema","epoch","custodian_id","challenge_sha256","previous_epoch_sha256","source_attestation_sha256"}
RESPONSE={"schema","epoch","custodian_id","challenge_sha256","previous_epoch_sha256",
          "source_attestation_sha256","acquisition_trace_sha256"}
SIGNED={"statement","public_key_pem","signature_b64"}
GENESIS="0"*64

def _hex(x,name):
    if not isinstance(x,str) or len(x)!=64 or any(c not in "0123456789abcdef" for c in x):
        raise ValueError("RUST253_INVALID_"+name)

def issuance(epoch,custodian_id,challenge_sha256,previous_epoch_sha256,source_attestation_sha256):
    if type(epoch) is not int or epoch<1 or not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("RUST253_INVALID_ISSUANCE_ID")
    for key,x in (("CHALLENGE",challenge_sha256),("PREDECESSOR",previous_epoch_sha256),
                  ("SOURCE_ATTESTATION",source_attestation_sha256)):_hex(x,key)
    return {"schema":"rust253-frozen-issuance-v1","epoch":epoch,"custodian_id":custodian_id,
            "challenge_sha256":challenge_sha256,"previous_epoch_sha256":previous_epoch_sha256,
            "source_attestation_sha256":source_attestation_sha256}

def response(epoch,custodian_id,challenge_sha256,previous_epoch_sha256,
             source_attestation_sha256,acquisition_trace_sha256):
    result=issuance(epoch,custodian_id,challenge_sha256,previous_epoch_sha256,source_attestation_sha256)
    _hex(acquisition_trace_sha256,"ACQUISITION_TRACE")
    return {**result,"schema":"rust253-challenge-response-v1",
            "acquisition_trace_sha256":acquisition_trace_sha256}

def qualify(custody_args,issued_challenges,frozen_issuance_pins,
            signed_responses,source_signing_roots,frozen_response_pins,
            prior_epoch_sha256=GENESIS,consumed_challenges=(),required_epochs=2):
    _hex(prior_epoch_sha256,"FROZEN_PREDECESSOR")
    if (not isinstance(custody_args,dict) or not isinstance(issued_challenges,list)
        or not isinstance(frozen_issuance_pins,dict) or
        not isinstance(signed_responses,list) or
        not isinstance(source_signing_roots,dict) or
        not isinstance(frozen_response_pins,dict) or
        not isinstance(consumed_challenges,(list,tuple,set)) or
        type(required_epochs) is not int or required_epochs<2):
        raise ValueError("RUST253_INVALID_INPUT")
    upstream=custody_qualify(**custody_args)
    sources={x["source_custodian_id"]:x["attestation_sha256"]
             for x in upstream["observed_claims"]}
    known=set(consumed_challenges)
    for x in known:_hex(x,"CONSUMED_CHALLENGE")
    issued={};epoch_heads={};all_challenges=set()
    for doc in issued_challenges:
        if not isinstance(doc,dict) or set(doc)!=ISSUE:
            raise ValueError("RUST253_INVALID_ISSUANCE")
        exact=issuance(doc["epoch"],doc["custodian_id"],doc["challenge_sha256"],
                       doc["previous_epoch_sha256"],doc["source_attestation_sha256"])
        if exact!=doc:raise ValueError("RUST253_NONCANONICAL_ISSUANCE")
        key=(doc["epoch"],doc["custodian_id"])
        if key in issued or doc["custodian_id"] not in sources:
            raise ValueError("RUST253_DUPLICATE_OR_UNKNOWN_ISSUANCE")
        if doc["challenge_sha256"] in all_challenges or doc["challenge_sha256"] in known:
            raise ValueError("RUST253_REPLAYED_ISSUED_CHALLENGE")
        all_challenges.add(doc["challenge_sha256"])
        issued[key]=doc
        head=epoch_heads.setdefault(doc["epoch"],doc["previous_epoch_sha256"])
        if head!=doc["previous_epoch_sha256"]:
            raise ValueError("RUST253_EPOCH_ANCESTRY_SPLIT")
    issued_keys={str(e)+":"+s for e,s in issued}
    if set(frozen_issuance_pins)!=issued_keys:
        issuance_status="HOLD_RUST253_MISSING_OUTSIDE_ISSUANCE_PINS"
    elif any(frozen_issuance_pins[str(e)+":"+s]!=sha(canonical(doc))
             for (e,s),doc in issued.items()):
        issuance_status="HOLD_RUST253_ISSUANCE_REPIN_DETECTED"
    elif sorted(epoch_heads)!=list(range(1,len(epoch_heads)+1)):
        issuance_status="HOLD_RUST253_NONCONTIGUOUS_EPOCHS"
    else:
        issuance_status=None
    seen=set();used_roots={};reports=[];traces=defaultdict(lambda:defaultdict(list))
    for envelope in signed_responses:
        if not isinstance(envelope,dict) or set(envelope)!=SIGNED:
            raise ValueError("RUST253_INVALID_SIGNED_RESPONSE")
        d=envelope["statement"]
        if not isinstance(d,dict) or set(d)!=RESPONSE:
            raise ValueError("RUST253_INVALID_RESPONSE")
        exact=response(d["epoch"],d["custodian_id"],d["challenge_sha256"],
                       d["previous_epoch_sha256"],d["source_attestation_sha256"],
                       d["acquisition_trace_sha256"])
        if exact!=d:raise ValueError("RUST253_NONCANONICAL_RESPONSE")
        k=(d["epoch"],d["custodian_id"])
        if k in seen or k not in issued:
            raise ValueError("RUST253_DUPLICATE_OR_UNISSUED_RESPONSE")
        seen.add(k)
        root=source_signing_roots.get(d["custodian_id"])
        _hex(root,"RESPONSE_ROOT")
        if d["custodian_id"] in used_roots and used_roots[d["custodian_id"]]!=root:
            raise ValueError("RUST253_KEY_EPOCH_CONFLICT")
        used_roots[d["custodian_id"]]=root
        if not isinstance(envelope["public_key_pem"],str):
            raise ValueError("RUST253_INVALID_PUBLIC_KEY")
        _verify(canonical(d),envelope["signature_b64"],
                envelope["public_key_pem"].encode("ascii"),root)
        pin=sha(canonical(d))
        reports.append({"epoch":d["epoch"],"custodian_id":d["custodian_id"],
                        "response_sha256":pin,"acquisition_trace_sha256":d["acquisition_trace_sha256"],
                        "challenge_sha256":d["challenge_sha256"],
                        "source_attestation_sha256":d["source_attestation_sha256"],
                        "issued_matches":all(d[x]==issued[k][x] for x in
                            ("epoch","custodian_id","challenge_sha256","previous_epoch_sha256",
                             "source_attestation_sha256")),
                        "frozen_response_matches":frozen_response_pins.get(str(k[0])+":"+k[1])==pin})
        traces[d["epoch"]][d["acquisition_trace_sha256"]].append(d["custodian_id"])
    correlated=[{"epoch":e,"trace_sha256":t,"custodians":sorted(who)}
                for e,group in sorted(traces.items()) for t,who in sorted(group.items())
                if len(who)>1]
    if upstream["status"]!="HOLD_RUST252_INDEPENDENT_CONTROL_UNPROVEN":
        status="HOLD_RUST253_CUSTODY_SEPARATION_UNQUALIFIED"
    elif issuance_status:
        status=issuance_status
    elif any(doc["source_attestation_sha256"]!=sources[doc["custodian_id"]]
             for doc in issued.values()):
        status="HOLD_RUST253_SOURCE_ATTESTATION_CONFLICT"
    elif any(not r["issued_matches"] for r in reports):
        status="HOLD_RUST253_RESPONSE_NOT_BOUND_TO_ISSUANCE"
    elif any(p!=prior_epoch_sha256 for p in epoch_heads.values()):
        # Explicit epoch-parent pinning is a future chained epoch protocol;
        # this phase freezes one common ancestral highwater across challenge epochs.
        status="HOLD_RUST253_FROZEN_EPOCH_PARENT_CONFLICT"
    elif correlated:
        status="HOLD_RUST253_CORRELATED_ACQUISITION_TRACE"
    elif len(epoch_heads)<required_epochs or seen!=set(issued):
        status="HOLD_RUST253_INCOMPLETE_EPOCH_WITNESSES"
    elif set(frozen_response_pins)!={str(e)+":"+s for e,s in seen}:
        status="HOLD_RUST253_MISSING_OUTSIDE_RESPONSE_PINS"
    elif any(not r["frozen_response_matches"] for r in reports):
        status="HOLD_RUST253_COORDINATED_RESPONSE_REPIN"
    else:
        status="HOLD_RUST253_INDEPENDENT_TEMPORAL_CUSTODY_UNPROVEN"
    return {"status":status,"upstream_status":upstream["status"],
            "frozen_issuance_count":len(issued),"response_receipts":reports,
            "correlated_acquisition_traces":correlated,
            "independent_custody_verified":False,"recovery_authorized":False,
            "restoration_finality_authorized":False,
            "successor_authorized":False,"active_successors":[]}
