#!/usr/bin/env python3
"""RUST-168 — observe a genuine, bounded bot-vs-bot match in Chromium.

No DOM injection, fake winner, direct engine mutation, or timing acceleration.
The receipt is written on failure as HOLD and never claims a live Pages deployment.
"""
import atexit
import hashlib
import json
import os
import traceback
from pathlib import Path
from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeout

ROOT = Path(__file__).resolve().parents[2]
RECEIPT = ROOT / "rust/tests/.rust168-end-to-end.json"
SOURCE = ROOT / "index.html"
record = {
    "phase": "RUST-168",
    "source_commit": os.environ.get("GITHUB_SHA", "local"),
    "arcade_source_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
    "status": "HOLD",
    "mode": "bot-versus-bot",
    "real_player_turn_observed": False,
    "real_cpu_turn_observed": False,
    "natural_terminal_observed": False,
    "winner": None,
    "max_observed_turn": 0,
    "live_pages_verified": False,
    "independent_custody_verified": False,
}

@atexit.register
def save():
    RECEIPT.write_text(json.dumps(record, sort_keys=True, indent=2) + "\n", encoding="utf-8")

with sync_playwright() as playwright:
    browser = playwright.chromium.launch(headless=True)
    try:
        page = browser.new_page(viewport={"width": 1280, "height": 900}, reduced_motion="reduce")
        errors = []
        failed_requests = []
        page.on("pageerror", lambda err: errors.append(str(err)))
        page.on("requestfailed", lambda req: failed_requests.append(req.url[:300]))
        page.goto(SOURCE.as_uri(), wait_until="load", timeout=30000)
        page.wait_for_function("() => document.querySelector('#cabinetLampPlayer')?.dataset.lit === 'true'")
        assert page.locator("#gameBoard").count() == 1
        assert page.locator("#pLanes .slot").count() == 5
        assert page.locator("#eLanes .slot").count() == 5
        page.evaluate("""() => {
          window.__rust168 = {p:false,e:false,maxTurn:0,observations:0};
          const bar=document.querySelector('#turnbar');
          const turn=document.querySelector('#turnText');
          const result=document.querySelector('#gameResult');
          const lamps=[document.querySelector('#cabinetLampPlayer'),document.querySelector('#cabinetLampCpu')];
          const scan=()=>{
            const x=window.__rust168;
            const active=bar.dataset.activeSide;
            if(active==='p' && lamps[0].dataset.lit==='true')x.p=true;
            if(active==='e' && lamps[1].dataset.lit==='true')x.e=true;
            const match=turn.textContent.match(/TURN\s+(\d+)/);
            if(match)x.maxTurn=Math.max(x.maxTurn,Number(match[1]));
            x.observations++;
          };
          const observer=new MutationObserver(scan);
          for(const node of [bar,turn,result,...lamps])observer.observe(node,{attributes:true,childList:true,characterData:true,subtree:true});
          scan();
        }""")
        page.locator("#modeAuto").click()
        page.wait_for_function("() => document.querySelector('#modeAuto').classList.contains('active')", timeout=10000)
        # A real engine terminal must appear in normal automated play.
        # The game's own 250-turn limit may generate DRAW; that is also a terminal.
        try:
            page.wait_for_function("""() => {
              const result=document.querySelector('#gameResult')?.textContent?.trim();
              return ['PLAYER WINS','BOT WINS','DRAW'].includes(result)
                && document.querySelector('#turnbar')?.dataset.rhythm==='finished'
                && document.querySelector('#cabinetTurnPhase')?.textContent==='MATCH COMPLETE';
            }""", timeout=360000)
        except PlaywrightTimeout:
            record["hold_reason"] = "NATURAL_TERMINAL_TIMEOUT"
            record["last_observed"] = page.evaluate("""() => ({
              turn: document.querySelector('#turnText')?.textContent || null,
              rhythm: document.querySelector('#turnbar')?.dataset.rhythm || null,
              active: document.querySelector('#turnbar')?.dataset.activeSide || null,
              phase: document.querySelector('#cabinetTurnPhase')?.textContent || null,
              result: document.querySelector('#gameResult')?.textContent || null,
              lamps: [document.querySelector('#cabinetLampPlayer')?.dataset.lit,
                      document.querySelector('#cabinetLampCpu')?.dataset.lit],
              observer: window.__rust168 || null
            })""")
            record["browser_errors"] = errors[:10]
            raise
        observed = page.evaluate("""() => ({
          ...window.__rust168,
          winner: document.querySelector('#gameResult').textContent.trim(),
          lamps: [document.querySelector('#cabinetLampPlayer').dataset.lit,
                  document.querySelector('#cabinetLampCpu').dataset.lit],
          phase: document.querySelector('#cabinetTurnPhase').textContent,
          board: document.querySelector('#gameBoard').dataset.rhythm
        })""")
        record.update({
            "real_player_turn_observed": observed["p"],
            "real_cpu_turn_observed": observed["e"],
            "natural_terminal_observed": True,
            "winner": observed["winner"],
            "max_observed_turn": observed["maxTurn"],
            "observer_samples": observed["observations"],
            "browser_errors": errors[:10],
        })
        assert observed["p"] and observed["e"], observed
        assert observed["lamps"] == ["false", "false"], observed
        assert observed["maxTurn"] >= 2, observed
        assert not errors, errors
        record["status"] = "PASS_LOCAL_CHROMIUM_COMPLETE_MATCH"
        print("RUST-168 PASS: genuine automated match, both sides, final outcome and dark lamps.")
        print("HOLD: deployed Pages and external custody require separate qualification.")
        page.close()
    except Exception as exc:
        record.setdefault("hold_reason", type(exc).__name__.upper())
        record["failure_type"] = type(exc).__name__
        record["failure_message"] = str(exc)[:1200]
        record["failure_traceback"] = traceback.format_exc(limit=6)[-3000:]
        record["browser_errors"] = errors[:10] if "errors" in locals() else []
        record["failed_requests"] = failed_requests[:15] if "failed_requests" in locals() else []
        if "page" in locals() and not page.is_closed():
            try:
                record.setdefault("last_observed", page.evaluate("""() => ({
                  turn: document.querySelector('#turnText')?.textContent || null,
                  rhythm: document.querySelector('#turnbar')?.dataset.rhythm || null,
                  active: document.querySelector('#turnbar')?.dataset.activeSide || null,
                  phase: document.querySelector('#cabinetTurnPhase')?.textContent || null,
                  result: document.querySelector('#gameResult')?.textContent || null,
                  lamps: [document.querySelector('#cabinetLampPlayer')?.dataset.lit,
                          document.querySelector('#cabinetLampCpu')?.dataset.lit],
                  observer: window.__rust168 || null
                })"""))
                page.screenshot(path=str(ROOT / "rust/tests/.rust171-arcade-hold.png"), full_page=False, timeout=5000)
                record["screenshot_on_failure"] = ".rust171-arcade-hold.png"
            except Exception as snapshot_exc:
                record["snapshot_error"] = str(snapshot_exc)[:300]
        raise
    finally:
        browser.close()
