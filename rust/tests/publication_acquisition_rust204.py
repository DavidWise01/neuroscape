#!/usr/bin/env python3
"""RUST-204 — bounded HTTPS publication acquisition and custody observations.

Live acquisition is opt-in; CI uses injected fetch fixtures. A successful HTTPS
request establishes retrieval from the reported endpoint, NOT independence of
its operator. Recorded domain labels, IPs and repositories cannot establish
distinct beneficial control. Redirects, non-HTTPS sources, excess bytes,
unknown publisher IDs, noncanonical JSON, missing pin and source substitution
fail closed. Prior fixed publisher heads and checkpoint pin must be supplied.
"""
import hashlib
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from consumption_checkpoint_rust202 import digest
from external_publication_rust203 import publication,observe_publications

MAX_BYTES=262144

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError("PUBLICATION_REDIRECT_REJECTED")

def _url(url):
    if not isinstance(url,str):
        raise ValueError("INVALID_PUBLICATION_URL")
    parsed=urllib.parse.urlsplit(url)
    if (parsed.scheme!="https" or not parsed.hostname or parsed.username is not None
        or parsed.password is not None or parsed.fragment or parsed.port not in (None,443)):
        raise ValueError("PUBLICATION_REQUIRES_DIRECT_HTTPS")
    return url

def https_fetch(url,max_bytes=MAX_BYTES,timeout=8):
    _url(url)
    opener=urllib.request.build_opener(_NoRedirect(),
                    urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req=urllib.request.Request(url,headers={"Accept":"application/json",
                                             "User-Agent":"neuroscape-rust204/1"})
    with opener.open(req,timeout=timeout) as response:
        if response.status!=200 or response.geturl()!=url:
            raise ValueError("PUBLICATION_HTTP_STATUS_OR_REDIRECT")
        data=response.read(max_bytes+1)
        if len(data)>max_bytes:
            raise ValueError("PUBLICATION_SIZE_CEILING")
        return {"body":data,"url":response.geturl(),"status":response.status,
                "content_type":response.headers.get("Content-Type","")}

def acquire(sources,known_heads,fetch=https_fetch):
    if not isinstance(sources,dict) or not isinstance(known_heads,dict) or set(sources)!=set(known_heads):
        raise ValueError("INVALID_ACQUISITION_SOURCE_REGISTRY")
    if len(sources)<3:
        raise ValueError("INSUFFICIENT_ACQUISITION_SOURCES")
    transcripts={};observations={}
    for publisher,url in sorted(sources.items()):
        _url(url)
        result=fetch(url)
        if not isinstance(result,dict) or set(result)!={"body","url","status","content_type"}:
            raise ValueError("INVALID_FETCH_RESPONSE")
        if result["status"]!=200 or result["url"]!=url:
            raise ValueError("PUBLICATION_HTTP_STATUS_OR_REDIRECT")
        if not isinstance(result["body"],bytes) or len(result["body"])>MAX_BYTES:
            raise ValueError("PUBLICATION_SIZE_CEILING")
        if "application/json" not in str(result["content_type"]).lower():
            raise ValueError("PUBLICATION_CONTENT_TYPE")
        try:
            record=json.loads(result["body"].decode("utf-8"))
        except (ValueError,UnicodeError) as exc:
            raise ValueError("PUBLICATION_BODY_NOT_JSON") from exc
        if not isinstance(record,list) or not record:
            raise ValueError("INVALID_ACQUIRED_PUBLICATION")
        previous="0"*64
        for position,entry in enumerate(record):
            if not isinstance(entry,dict) or set(entry)!={"schema","publisher_id",
                "checkpoint_sha256","previous_sha256","sequence","publication_sha256"}:
                raise ValueError("INVALID_ACQUIRED_PUBLICATION_ENTRY")
            expected=publication(publisher,entry["checkpoint_sha256"],
                                 entry["previous_sha256"],entry["sequence"])
            if entry!=expected or entry["sequence"]!=position+1 or entry["previous_sha256"]!=previous:
                raise ValueError("REWRITTEN_ACQUIRED_PUBLICATION")
            previous=entry["publication_sha256"]
        if previous!=known_heads[publisher]:
            raise ValueError("EXTERNALLY_PINNED_PUBLICATION_CONFLICT")
        transcripts[publisher]=record
        observations[publisher]={"source_url":url,
            "retrieved_body_sha256":hashlib.sha256(result["body"]).hexdigest(),
            "retrieved_bytes":len(result["body"]),
            "published_head_sha256":previous,
            "http_status":200,
            "retrieval_mode":"direct-https" if fetch is https_fetch else "injected-fixture",
            "operator_independence_verified":False}
    return {"transcripts":transcripts,"observations":observations,
            "live_sources_fetched":fetch is https_fetch,
            "independent_control_verified":False}

def reconcile_acquisition(path,sources,pins,claims,trusted,external_pin,prior_pin,
                          fetch=https_fetch,required=3):
    observed=acquire(sources,pins,fetch)
    result=observe_publications(path,observed["transcripts"],pins,claims,
                                trusted,external_pin,prior_pin,required)
    result["acquisition"]=observed["observations"]
    result["live_sources_fetched"]=observed["live_sources_fetched"]
    result["independent_control_verified"]=False
    result["recovery_authorized"]=False
    return result
