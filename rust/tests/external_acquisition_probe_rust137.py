#!/usr/bin/env python3
"""RUST-137 read-only, bounded external acquisition probe.

Fetches HTTPS evidence only from allowlisted public GitHub hosts, with no
credentials or redirects. Bytes are retained in bounded base64 evidence.
A successful download is not independent custody (GitHub mirrors share ancestry).
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from pathlib import Path
from rotation_rust022 import canonical
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST137_EXTERNAL_ACQUISITION_PROBE_V1"
HOLD="HOLD_INDEPENDENT_CHANNEL_AUTHENTICATION_UNVERIFIED"
MAX_BYTES=65536
ALLOWED=("raw.githubusercontent.com","api.github.com","github.com")
ROOTS=3

def digest(data):
    return hashlib.sha256(data).hexdigest()
def object_hash(value):
    return digest(canonical(value))
def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(c in "0123456789abcdef" for c in value),
         "lowercase SHA-256 digest required")
    return value

def validate_target(url):
    need(isinstance(url,str) and len(url)<=2048,"bounded URL required")
    parts=urlsplit(url)
    need(parts.scheme=="https" and parts.hostname in ALLOWED
         and parts.port in (None,443) and parts.username is None
         and parts.password is None and not parts.fragment,
         "HTTPS public GitHub allowlist, no credentials/fragment required")
    need(parts.path.startswith("/") and parts.path!="/",
         "nonempty absolute resource path required")
    return url

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,request,fp,code,msg,headers,newurl):
        return None

def public_transport(url):
    req=urllib.request.Request(url,headers={
        "User-Agent":"neuroscape-rust137-readonly/1",
        "Accept":"application/octet-stream"},
        method="GET")
    opener=urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req,timeout=8) as response:
            status=response.status
            headers=dict(response.headers.items())
            data=response.read(MAX_BYTES+1)
            return status,headers,data
    except urllib.error.HTTPError as err:
        # Non-200 HTTP responses are evidence, not a successful acquisition.
        return err.code,dict(err.headers.items()),b""

def validate_request(item):
    need(isinstance(item,dict) and set(item)=={
         "url","witness_id","challenge_nonce_sha256","expected_sha256",
         "declared_source_root"},"acquisition request shape invalid")
    validate_target(item["url"])
    need(isinstance(item["witness_id"],str) and
         0<len(item["witness_id"])<=128,"witness ID missing")
    sha(item["challenge_nonce_sha256"])
    need(item["expected_sha256"] is None or
         sha(item["expected_sha256"]),"expected byte digest invalid")
    need(item["declared_source_root"]=="GITHUB_PUBLIC_CORPUS",
         "unknown or independent source ancestry cannot be asserted")

def acquire(request,transport=public_transport):
    validate_request(request)
    response={"request_sha256":object_hash(request),
              "url":request["url"],
              "witness_id":request["witness_id"],
              "challenge_nonce_sha256":request["challenge_nonce_sha256"],
              "declared_source_root":request["declared_source_root"],
              "response_status":None,
              "content_type":None,
              "etag":None,
              "byte_length":0,
              "payload_sha256":None,
              "payload_base64":None,
              "expected_digest_matches":None,
              "acquisition_state":"NOT_ACQUIRED"}
    try:
        status,headers,data=transport(request["url"])
        need(type(status) is int and 100<=status<=599,
             "invalid HTTP response status")
        need(isinstance(headers,dict) and isinstance(data,bytes),
             "malformed acquisition transport response")
        need(len(data)<=MAX_BYTES,"payload cap exceeded; no truncated proof")
        lower={str(k).lower():str(v) for k,v in headers.items()}
        response["response_status"]=status
        for key,field in (("content-type","content_type"),("etag","etag")):
            response[field]=lower.get(key,"")[:256]
        if status==200 and data:
            response["byte_length"]=len(data)
            response["payload_sha256"]=digest(data)
            response["payload_base64"]=base64.b64encode(data).decode("ascii")
            expected=request["expected_sha256"]
            response["expected_digest_matches"]=(
                None if expected is None else digest(data)==expected)
            response["acquisition_state"]=(
                "BOUNDED_BYTES_OBSERVED" if expected is None or
                response["expected_digest_matches"] else "SOURCE_DIGEST_MISMATCH")
        else:
            response["acquisition_state"]="HTTP_STATUS_OR_EMPTY_BODY"
    except Exception as exc:
        # Preserve a bounded reason; never convert failure into a PASS.
        response["acquisition_state"]="ACQUISITION_FAILED"
        response["failure_type"]=type(exc).__name__
    response["receipt_sha256"]=object_hash(response)
    return response

def audit(requests,transport=public_transport):
    need(isinstance(requests,list) and len(requests)==ROOTS,
         "exactly three declared root probes required")
    for req in requests:validate_request(req)
    receipts=[acquire(req,transport) for req in requests]
    flags={"COMMON_GITHUB_SOURCE_ANCESTRY"}
    for i,a in enumerate(receipts):
        for b in receipts[i+1:]:
            if a["witness_id"]==b["witness_id"]:flags.add("REUSED_WITNESS_ID")
            if a["challenge_nonce_sha256"]==b["challenge_nonce_sha256"]:
                flags.add("REPLAYED_CHALLENGE_NONCE")
            if a["url"]==b["url"]:flags.add("REUSED_ACQUISITION_URL")
            if a["payload_sha256"] is not None and a["payload_sha256"]==b["payload_sha256"]:
                flags.add("DUPLICATED_RETRIEVED_BYTES")
    acquired=sum(r["acquisition_state"]=="BOUNDED_BYTES_OBSERVED" for r in receipts)
    return {"phase":"RUST-137","domain":DOMAIN,"status":HOLD,
            "receipts":receipts,"retained_conflicts":sorted(flags),
            "bounded_public_retrievals_observed":acquired,
            "independently_authenticated_witnesses":0,
            "external_channel_independence_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-137",
            "status":"HOLD_MISSING_EXTERNAL_ACQUISITION_BYTES",
            "receipts":[],"retained_conflicts":[],
            "bounded_public_retrievals_observed":0,
            "independently_authenticated_witnesses":0,
            "external_channel_independence_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--requests")
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    if args.requests:
        req=json.loads(Path(args.requests).read_text(encoding="utf-8"))
        result=audit(req)
    else:result=missing()
    path=Path(args.output);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps({"phase":result["phase"],"status":result["status"],
                      "bounded_public_retrievals_observed":
                       result["bounded_public_retrievals_observed"]},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-137 HOLD: independently authenticated channels absent")

if __name__=="__main__":main()
