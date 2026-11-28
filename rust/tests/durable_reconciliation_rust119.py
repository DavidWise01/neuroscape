#!/usr/bin/env python3
"""RUST-119 durable reconciliation ledger and locally signed highwater.

RUST-118 observations remain HOLD. This records ancestry claims, not
independently authenticated custody; no recovery, release or fork arbitration.
"""
import argparse
import hashlib
import json
from pathlib import Path
from century_source_freeze_rust100 import canonical
from operator_continuity_rust105 import need
from rotation_rust022 import verify_key_and_signature

DOMAIN = "NEUROSCAPE_RUST119_DURABLE_RECONCILIATION_V1"
SOURCE = "NEUROSCAPE_RUST118_CROSS_CUSTODIAN_RECONCILIATION_V1"
SOURCE_HOLD = "HOLD_CROSS_CUSTODIAN_RECONCILIATION_INDEPENDENCE_UNVERIFIED"
HOLD = "HOLD_DURABLE_RECONCILIATION_INDEPENDENCE_UNVERIFIED"
ZERO = "0"*64
LIMIT = 1024
COPY_FIELDS = ("custodian_id","retrieval_id","acquisition_nonce_sha256",
               "epoch_count","head_sha256","history_sha256",
               "retained_conflicts_sha256","payload_sha256",
               "signature_receipt_sha256","signer_pin")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(c in "0123456789abcdef" for c in value),
         "lowercase SHA-256 required")
    return value

def validate_copy(copy):
    need(isinstance(copy,dict) and set(copy)==set(COPY_FIELDS),
         "custody copy schema invalid")
    for name in ("custodian_id","retrieval_id"):
        need(isinstance(copy[name],str) and 0<len(copy[name])<=128,
             "invalid custody identity")
    need(type(copy["epoch_count"]) is int and 0<copy["epoch_count"]<=LIMIT,
         "invalid observed epoch count")
    for key in COPY_FIELDS:
        if key not in ("custodian_id","retrieval_id","epoch_count"):
            sha(copy[key])

def observation(report):
    need(isinstance(report,dict) and report.get("domain")==SOURCE
         and report.get("phase")=="RUST-118" and report.get("status")==SOURCE_HOLD
         and report.get("locally_verified_byte_parity") is True,
         "valid RUST-118 HOLD report required")
    for key in ("independent_external_custody_verified",
                "global_latest_authenticated","fork_selected",
                "recovery_authorized","release_authorized",
                "live_gameplay_authorized"):
        need(report.get(key) is False,"upstream authority promotion")
    prior=sha(report.get("previous_head_sha256"))
    current=sha(report.get("current_head_sha256"))
    need(prior!=current,"upstream predecessor must differ")
    copies=report.get("retained_copies")
    ancestry=report.get("ancestry_sha256")
    reasons=report.get("retained_conflicts")
    need(isinstance(copies,list) and len(copies)==2
         and isinstance(ancestry,list) and len(ancestry)==2,
         "two custody copies and ancestry digests required")
    for item in copies: validate_copy(item)
    for pin in ancestry: sha(pin)
    need(copies[0]["head_sha256"]==prior
         and copies[1]["head_sha256"]==current
         and copies[0]["epoch_count"]<copies[1]["epoch_count"],
         "prior/current highwater order changed")
    need(isinstance(reasons,list) and reasons==sorted(set(reasons))
         and all(isinstance(s,str) and 0<len(s)<128 for s in reasons),
         "upstream conflict list invalid")
    need("STALE_PREDECESSOR_HIGHWATER" in reasons
         and "DIFFERENT_OBSERVED_HIGHWATER_HEADS" in reasons,
         "required fork and stale observations missing")
    return {"report_sha256":digest(report),
            "previous_head_sha256":prior,"current_head_sha256":current,
            "copies":[dict(x) for x in copies],
            "ancestry_sha256":list(ancestry),
            "upstream_conflicts":list(reasons)}

def correlations(ledger, obs):
    flags=set(obs["upstream_conflicts"])
    for row in ledger:
        past=row["observation"]
        if obs["report_sha256"]==past["report_sha256"]:
            flags.add("REPLAYED_RECONCILIATION_REPORT")
        if obs["current_head_sha256"]==past["previous_head_sha256"]:
            flags.add("REINTRODUCED_OLD_HIGHWATER_HEAD")
        if obs["current_head_sha256"]!=past["current_head_sha256"]:
            flags.add("UNPROVEN_CROSS_EPOCH_HEAD_ORDER")
        if set(obs["ancestry_sha256"]) & set(past["ancestry_sha256"]):
            flags.add("SHARED_CUSTODY_ANCESTRY")
        for old in past["copies"]:
            for new in obs["copies"]:
                for key,label in (
                    ("custodian_id","REUSED_CUSTODIAN_ID"),
                    ("retrieval_id","REUSED_RETRIEVAL_ID"),
                    ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                    ("payload_sha256","REINTRODUCED_SIGNED_PAYLOAD"),
                    ("signature_receipt_sha256","REPLAYED_SIGNATURE_RECEIPT"),
                    ("signer_pin","REUSED_SIGNER_PIN")):
                    if old[key]==new[key]: flags.add(label)
                if new["epoch_count"]<old["epoch_count"]:
                    flags.add("REINTRODUCED_STALE_EPOCH")
                if (new["epoch_count"]==old["epoch_count"] and
                        new["head_sha256"]!=old["head_sha256"]):
                    flags.add("CONFLICTING_HEAD_AT_SAME_EPOCH")
    return sorted(flags)

def validate(ledger):
    need(isinstance(ledger,list) and len(ledger)<=LIMIT,
         "invalid bounded reconciliation ledger")
    head=ZERO
    for i,row in enumerate(ledger):
        need(isinstance(row,dict) and set(row)=={
            "domain","index","previous_sha256","observation",
            "retained_conflicts","authority_hold","entry_sha256"},
            "durable reconciliation row schema invalid")
        core={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==i and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(core),
             "reconciliation hash chain rewritten")
        obs=row["observation"]
        need(isinstance(obs,dict) and set(obs)=={
            "report_sha256","previous_head_sha256","current_head_sha256",
            "copies","ancestry_sha256","upstream_conflicts"},
            "stored observation shape invalid")
        sha(obs["report_sha256"])
        sha(obs["previous_head_sha256"])
        sha(obs["current_head_sha256"])
        need(obs["previous_head_sha256"]!=obs["current_head_sha256"],
             "stored head order invalid")
        copies=obs["copies"]
        need(isinstance(copies,list) and len(copies)==2,
             "two historical custody copies required")
        for item in copies: validate_copy(item)
        need(copies[0]["head_sha256"]==obs["previous_head_sha256"]
             and copies[1]["head_sha256"]==obs["current_head_sha256"]
             and copies[0]["epoch_count"]<copies[1]["epoch_count"],
             "stored signed copy order invalid")
        pins=obs["ancestry_sha256"]
        need(isinstance(pins,list) and len(pins)==2,
             "stored ancestry pair invalid")
        for value in pins:sha(value)
        flags=obs["upstream_conflicts"]
        need(isinstance(flags,list) and flags==sorted(set(flags))
             and all(isinstance(x,str) and 0<len(x)<128 for x in flags)
             and "STALE_PREDECESSOR_HIGHWATER" in flags
             and "DIFFERENT_OBSERVED_HIGHWATER_HEADS" in flags,
             "upstream conflict history missing")
        need(row["retained_conflicts"]==correlations(ledger[:i],obs),
             "historical reconciliation conflicts erased")
        need(row["authority_hold"] is True,"quarantine authority promoted")
        head=row["entry_sha256"]
    return head

def append(ledger, report):
    head=validate(ledger)
    need(len(ledger)<LIMIT,"ledger capacity reached: no overwrite")
    obs=observation(report)
    core={"domain":DOMAIN,"index":len(ledger),
          "previous_sha256":head,"observation":obs,
          "retained_conflicts":correlations(ledger,obs),"authority_hold":True}
    updated=ledger+[{**core,"entry_sha256":digest(core)}]
    validate(updated)
    return updated

def checkpoint(ledger,pin,nonce):
    head=validate(ledger)
    need(bool(ledger),"empty evidence ledger cannot be signed")
    return {"phase":"RUST-119","domain":DOMAIN,
            "epoch_count":len(ledger),"head_sha256":head,
            "history_sha256":digest(ledger),
            "conflicts_sha256":digest([
                {"index":row["index"],"reasons":row["retained_conflicts"]}
                for row in ledger]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False}

def verify_signed(ledger,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed reconciliation highwater required")
    expected=checkpoint(ledger,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,
         "signed reconciliation payload differs from frozen ledger")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def audit(previous,current,prior_signed,current_signed,
          verifier=verify_key_and_signature):
    old=validate(previous);new=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "reconciliation rollback or altered prefix")
    a,receipt_a=verify_signed(previous,prior_signed,verifier)
    b,receipt_b=verify_signed(current,current_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==old,
         "signed extension breaks exact predecessor")
    need(a["signer_pin"]!=b["signer_pin"] and
         a["nonce_sha256"]!=b["nonce_sha256"],
         "replayed signing identity or nonce")
    return {"phase":"RUST-119","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":new,
            "prior_signature_receipt_sha256":receipt_a,
            "current_signature_receipt_sha256":receipt_b,
            "history_sha256":b["history_sha256"],
            "conflicts_sha256":b["conflicts_sha256"],
            "historical_quarantine_retained":True,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"release_authorized":False,
            "recovery_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-119",
            "status":"HOLD_MISSING_DURABLE_RECONCILIATION_HIGHWATER",
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"release_authorized":False,
            "recovery_authorized":False,"live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for key in ("previous","current","prior-signed","current-signed"):
        p.add_argument("--"+key)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    a=p.parse_args()
    paths=(a.previous,a.current,a.prior_signed,a.current_signed)
    need(all(paths) or not any(paths),"partial signed reconciliation bundle")
    if all(paths):
        load=lambda file:json.loads(Path(file).read_text(encoding="utf-8"))
        result=audit(load(a.previous),load(a.current),
                     load(a.prior_signed),load(a.current_signed))
    else:result=missing()
    output=Path(a.output)
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open("x",encoding="utf-8") as f:
        json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not a.allow_hold_record:
        raise SystemExit("RUST-119 HOLD: independently verified external custody absent")

if __name__=="__main__":
    main()
