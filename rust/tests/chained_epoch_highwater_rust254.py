#!/usr/bin/env python3
"""RUST-254 — chained challenge epochs and frozen outside issuance custody.

All locally supplied pins are evidence only if independently retained outside.
Signature verification proves key possession, not separate beneficial custody.
No authority is ever granted. Epoch heads commit exact predecessor + issued
challenges and cannot be recomputed to replace originally frozen history.
"""
from collections import defaultdict
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from key_rotation_rust182 import _verify
from custody_separation_rust252 import qualify as qualify_custody
from temporal_custody_challenge_rust253 import issuance,response,GENESIS

SIGNED={"statement","public_key_pem","signature_b64"}
RECEIPT={"schema","epoch","epoch_head_sha256","previous_epoch_sha256",
         "issuer_id","challenge_sha256"}

def h(value,name):
    if not isinstance(value,str) or len(value)!=64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("RUST254_INVALID_"+name)

def head(epoch,parent,issued):
    if type(epoch) is not int or epoch<1:raise ValueError("RUST254_INVALID_EPOCH")
    h(parent,"PARENT")
    pins=[sha(canonical(doc)) for doc in issued]
    if len(set(pins))!=len(pins):raise ValueError("RUST254_DUPLICATE_ISSUANCE")
    return sha(canonical({"schema":"rust254-epoch-head-v1","epoch":epoch,
                         "parent_sha256":parent,"issuance_sha256":sorted(pins)}))

def issue_receipt(epoch,epoch_head_sha256,previous_epoch_sha256,
                  issuer_id,challenge_sha256):
    if type(epoch) is not int or epoch<1 or not isinstance(issuer_id,str) or not issuer_id:
        raise ValueError("RUST254_INVALID_RECEIPT_ID")
    for n,v in (("HEAD",epoch_head_sha256),("PARENT",previous_epoch_sha256),
                ("CHALLENGE",challenge_sha256)):h(v,n)
    return {"schema":"rust254-outside-issuance-receipt-v1","epoch":epoch,
            "epoch_head_sha256":epoch_head_sha256,
            "previous_epoch_sha256":previous_epoch_sha256,
            "issuer_id":issuer_id,"challenge_sha256":challenge_sha256}

def qualify(custody_args,issued_challenges,signed_responses,response_roots,
            frozen_response_pins,frozen_epoch_heads,signed_issuer_receipts,
            issuer_roots,frozen_issuer_receipt_pins,consumed_challenges=(),
            minimum_epochs=2,genesis_head=GENESIS):
    h(genesis_head,"GENESIS")
    if (not isinstance(custody_args,dict) or not isinstance(issued_challenges,list) or
        not isinstance(signed_responses,list) or not isinstance(response_roots,dict) or
        not isinstance(frozen_response_pins,dict) or
        not isinstance(frozen_epoch_heads,dict) or
        not isinstance(signed_issuer_receipts,list) or
        not isinstance(issuer_roots,dict) or
        not isinstance(frozen_issuer_receipt_pins,dict) or
        not isinstance(consumed_challenges,(list,tuple,set)) or
        type(minimum_epochs) is not int or minimum_epochs<2):
        raise ValueError("RUST254_INVALID_INPUT")
    upstream=qualify_custody(**custody_args)
    source_pins={x["source_custodian_id"]:x["attestation_sha256"]
                 for x in upstream["observed_claims"]}
    used=set(consumed_challenges)
    for c in used:h(c,"CONSUMED")
    by_epoch=defaultdict(list);issued={};issued_challenges_seen=set()
    for doc in issued_challenges:
        if not isinstance(doc,dict) or set(doc)!={
            "schema","epoch","custodian_id","challenge_sha256",
            "previous_epoch_sha256","source_attestation_sha256"}:
            raise ValueError("RUST254_INVALID_ISSUANCE")
        exact=issuance(doc["epoch"],doc["custodian_id"],doc["challenge_sha256"],
                       doc["previous_epoch_sha256"],doc["source_attestation_sha256"])
        if exact!=doc:raise ValueError("RUST254_NONCANONICAL_ISSUANCE")
        identity=(doc["epoch"],doc["custodian_id"])
        if identity in issued or doc["custodian_id"] not in source_pins:
            raise ValueError("RUST254_DUPLICATE_OR_UNKNOWN_ISSUANCE")
        if doc["challenge_sha256"] in issued_challenges_seen or doc["challenge_sha256"] in used:
            raise ValueError("RUST254_REPLAYED_CHALLENGE")
        issued_challenges_seen.add(doc["challenge_sha256"])
        issued[identity]=doc;by_epoch[doc["epoch"]].append(doc)
    epochs=sorted(by_epoch)
    history=[];previous=genesis_head;heads={}
    for epoch in epochs:
        docs=by_epoch[epoch]
        if any(doc["previous_epoch_sha256"]!=previous for doc in docs):
            return hold("HOLD_RUST254_EPOCH_ANCESTRY_CONFLICT",history,[],[])
        digest=head(epoch,previous,docs)
        heads[epoch]=digest
        history.append({"epoch":epoch,"epoch_head_sha256":digest,
                        "previous_epoch_sha256":previous,
                        "issuance_count":len(docs)})
        previous=digest
    issuer_seen=set();issuer_challenges=set();receipts=[]
    for signed in signed_issuer_receipts:
        if not isinstance(signed,dict) or set(signed)!=SIGNED:
            raise ValueError("RUST254_INVALID_SIGNED_ISSUER")
        d=signed["statement"]
        if not isinstance(d,dict) or set(d)!=RECEIPT:
            raise ValueError("RUST254_INVALID_ISSUER_RECEIPT")
        exact=issue_receipt(d["epoch"],d["epoch_head_sha256"],
                            d["previous_epoch_sha256"],d["issuer_id"],
                            d["challenge_sha256"])
        if d!=exact:raise ValueError("RUST254_NONCANONICAL_ISSUER_RECEIPT")
        identity=(d["epoch"],d["issuer_id"])
        if identity in issuer_seen or d["issuer_id"] not in issuer_roots:
            raise ValueError("RUST254_DUPLICATE_OR_UNKNOWN_ISSUER")
        issuer_seen.add(identity)
        if d["challenge_sha256"] in issuer_challenges or d["challenge_sha256"] in used:
            raise ValueError("RUST254_REPLAYED_ISSUER_CHALLENGE")
        issuer_challenges.add(d["challenge_sha256"])
        root=issuer_roots[d["issuer_id"]];h(root,"ISSUER_ROOT")
        if not isinstance(signed["public_key_pem"],str):
            raise ValueError("RUST254_INVALID_ISSUER_KEY")
        _verify(canonical(d),signed["signature_b64"],
                signed["public_key_pem"].encode("ascii"),root)
        receipts.append({"epoch":d["epoch"],"issuer_id":d["issuer_id"],
                         "epoch_head_sha256":d["epoch_head_sha256"],
                         "previous_epoch_sha256":d["previous_epoch_sha256"],
                         "receipt_sha256":sha(canonical(d))})
    responses=[];response_seen=set();traces=defaultdict(lambda:defaultdict(list))
    for signed in signed_responses:
        if not isinstance(signed,dict) or set(signed)!=SIGNED:
            raise ValueError("RUST254_INVALID_SIGNED_RESPONSE")
        d=signed["statement"]
        if not isinstance(d,dict) or set(d)!={
            "schema","epoch","custodian_id","challenge_sha256",
            "previous_epoch_sha256","source_attestation_sha256",
            "acquisition_trace_sha256"}:
            raise ValueError("RUST254_INVALID_RESPONSE")
        exact=response(d["epoch"],d["custodian_id"],d["challenge_sha256"],
                       d["previous_epoch_sha256"],d["source_attestation_sha256"],
                       d["acquisition_trace_sha256"])
        if exact!=d:raise ValueError("RUST254_NONCANONICAL_RESPONSE")
        identity=(d["epoch"],d["custodian_id"])
        if identity in response_seen or identity not in issued:
            raise ValueError("RUST254_DUPLICATE_OR_UNISSUED_RESPONSE")
        response_seen.add(identity)
        root=response_roots.get(d["custodian_id"]);h(root,"RESPONSE_ROOT")
        if not isinstance(signed["public_key_pem"],str):
            raise ValueError("RUST254_INVALID_RESPONSE_KEY")
        _verify(canonical(d),signed["signature_b64"],
                signed["public_key_pem"].encode("ascii"),root)
        pin=sha(canonical(d))
        responses.append({"epoch":d["epoch"],"custodian_id":d["custodian_id"],
                          "response_sha256":pin,"matches_issuance":all(
                              d[k]==issued[identity][k] for k in (
                                  "epoch","custodian_id","challenge_sha256",
                                  "previous_epoch_sha256","source_attestation_sha256"))})
        traces[d["epoch"]][d["acquisition_trace_sha256"]].append(d["custodian_id"])
    correlated=[{"epoch":e,"trace_sha256":t,"custodians":sorted(ids)}
                for e,g in sorted(traces.items()) for t,ids in sorted(g.items())
                if len(ids)>1]
    if upstream["status"]!="HOLD_RUST252_INDEPENDENT_CONTROL_UNPROVEN":
        status="HOLD_RUST254_UPSTREAM_CUSTODY_UNQUALIFIED"
    elif len(epochs)<minimum_epochs or epochs!=list(range(1,len(epochs)+1)):
        status="HOLD_RUST254_INCOMPLETE_EPOCH_CHAIN"
    elif any(doc["source_attestation_sha256"]!=source_pins[doc["custodian_id"]]
             for doc in issued.values()):
        status="HOLD_RUST254_SOURCE_ATTESTATION_CONFLICT"
    elif set(frozen_epoch_heads)!={str(e) for e in epochs}:
        status="HOLD_RUST254_MISSING_FROZEN_EPOCH_HEAD"
    elif any(frozen_epoch_heads[str(e)]!=heads[e] for e in epochs):
        status="HOLD_RUST254_COORDINATED_EPOCH_REPIN"
    elif any(r["epoch"] not in heads or r["epoch_head_sha256"]!=heads[r["epoch"]] or
             r["previous_epoch_sha256"]!=history[r["epoch"]-1]["previous_epoch_sha256"]
             for r in receipts):
        status="HOLD_RUST254_ISSUER_ANCESTRY_CONFLICT"
    elif len(receipts)<len(epochs):
        status="HOLD_RUST254_MISSING_OUTSIDE_ISSUER_RECEIPTS"
    elif set(frozen_issuer_receipt_pins)!={f'{r["epoch"]}:{r["issuer_id"]}' for r in receipts}:
        status="HOLD_RUST254_MISSING_FROZEN_ISSUER_PINS"
    elif any(frozen_issuer_receipt_pins[f'{r["epoch"]}:{r["issuer_id"]}']!=r["receipt_sha256"] for r in receipts):
        status="HOLD_RUST254_ISSUER_RECEIPT_REPIN"
    elif any(not r["matches_issuance"] for r in responses):
        status="HOLD_RUST254_RESPONSE_ISSUANCE_CONFLICT"
    elif correlated:
        status="HOLD_RUST254_CORRELATED_ACQUISITION"
    elif response_seen!=set(issued):
        status="HOLD_RUST254_MISSING_SOURCE_RESPONSES"
    elif set(frozen_response_pins)!={f'{r["epoch"]}:{r["custodian_id"]}' for r in responses}:
        status="HOLD_RUST254_MISSING_FROZEN_RESPONSE_PINS"
    elif any(frozen_response_pins[f'{r["epoch"]}:{r["custodian_id"]}']!=r["response_sha256"]
             for r in responses):
        status="HOLD_RUST254_RESPONSE_REPIN"
    else:
        status="HOLD_RUST254_INDEPENDENT_ISSUANCE_CUSTODY_UNPROVEN"
    return hold(status,history,receipts,responses,correlated)

def hold(status,history,receipts,responses,correlated=()):
    return {"status":status,"epoch_history":history,"signed_issuer_receipts":receipts,
            "source_responses":responses,"correlated_traces":list(correlated),
            "independent_issuance_verified":False,
            "recovery_authorized":False,"successor_authorized":False,
            "finality_authorized":False,"active_successors":[]}
