#!/usr/bin/env python3
"""RUST-165 browser qualification: cabinet observer vs authoritative arcade DOM.

This verifies actual startup/restart/mode controls and separately exercises the
read-only visual observer with terminal and invalid-state DOM fixtures.
A terminal fixture is NOT evidence of a naturally completed game.
"""
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
ARCADE = ROOT / "index.html"

def snapshot(page):
    return page.evaluate("""() => ({
      source: document.querySelector('#turnbar')?.dataset.activeSide || '',
      rhythm: document.querySelector('#turnbar')?.dataset.rhythm || '',
      p: document.querySelector('#cabinetLampPlayer')?.dataset.lit,
      e: document.querySelector('#cabinetLampCpu')?.dataset.lit,
      caption: document.querySelector('#cabinetTurnPhase')?.textContent,
      round: document.querySelector('#cabinetTurnNumber')?.textContent,
      slots: document.querySelectorAll('#pLanes .slot, #eLanes .slot').length,
      turn: document.querySelector('#turnText')?.textContent,
      ready: Boolean(document.querySelector('#install')?.onclick)
    })""")

def assert_lamps(s):
    finished = s["rhythm"] == "finished" or "FINISHED" in (s["turn"] or "")
    assert s["p"] == str(not finished and s["source"] == "p").lower(), s
    assert s["e"] == str(not finished and s["source"] == "e").lower(), s
    assert not (s["p"] == "true" and s["e"] == "true"), s

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    try:
        page = browser.new_page(viewport={"width": 1440, "height": 1000}, reduced_motion="reduce")
        page.goto(ARCADE.as_uri(), wait_until="load")
        page.wait_for_function("() => document.querySelector('#cabinetLampPlayer')?.dataset.lit === 'true'", timeout=30000)
        initial = snapshot(page)
        assert initial["ready"] and initial["slots"] == 10, initial
        assert initial["source"] == "p" and initial["caption"] == "PLAYER TURN", initial
        assert_lamps(initial)
        page.locator("#install").click()
        assert_lamps(snapshot(page))
        page.locator("#restart").click()
        again = snapshot(page)
        assert again["source"] == "p" and "ROUND 1" in again["round"], again
        assert_lamps(again)
        page.locator("#modeAuto").click()
        page.wait_for_function("() => document.querySelector('#modeAuto').classList.contains('active')")
        page.wait_for_timeout(800)
        auto = snapshot(page)
        assert auto["ready"] and auto["slots"] == 10, auto
        assert_lamps(auto)
        page.locator("#modeHuman").click()
        page.wait_for_function("() => document.querySelector('#cabinetTurnPhase')?.textContent === 'PLAYER TURN'")
        human = snapshot(page)
        assert human["source"] == "p" and human["p"] == "true", human
        # Isolated observer-display fixtures: no game-state or match authority claims.
        page.evaluate("""() => {
          const bar=document.querySelector('#turnbar');
          const turn=document.querySelector('#turnText');
          bar.dataset.activeSide='e'; bar.dataset.rhythm='phase-2';
          turn.textContent='TURN 7 / BOT / COMBAT';
        }""")
        page.wait_for_function("() => document.querySelector('#cabinetLampCpu')?.dataset.lit === 'true'")
        cpu = snapshot(page)
        assert cpu["caption"] == "CPU TURN" and "ROUND 7" in cpu["round"], cpu
        assert_lamps(cpu)
        page.evaluate("""() => {
          const bar=document.querySelector('#turnbar');
          bar.dataset.rhythm='finished';
          document.querySelector('#turnText').textContent='TURN 7 / FINISHED';
        }""")
        page.wait_for_function("() => document.querySelector('#cabinetTurnPhase')?.textContent === 'MATCH COMPLETE'")
        terminal = snapshot(page)
        assert terminal["p"] == "false" and terminal["e"] == "false", terminal
        page.evaluate("""() => {
          const bar=document.querySelector('#turnbar');
          bar.dataset.activeSide='unknown'; bar.dataset.rhythm='';
          document.querySelector('#turnText').textContent='ARCADE INITIALIZATION FAILED';
        }""")
        page.wait_for_function("() => document.querySelector('#cabinetTurnPhase')?.textContent === 'AWAITING GAME'")
        invalid = snapshot(page)
        assert invalid["p"] == "false" and invalid["e"] == "false", invalid
        page.locator("#restart").click()
        page.wait_for_function("() => document.querySelector('#cabinetLampPlayer')?.dataset.lit === 'true'")
        assert_lamps(snapshot(page))
        print("RUST-165 PASS: startup, actual restart, actual mode toggles, 10 slots, observed lamps.")
        print("RUST-165 PASS: synthetic CPU, terminal, and invalid-state observer fixtures.")
        print("BOUNDARY: no naturally completed match or deployed Pages session certified.")
        page.close()
    finally:
        browser.close()
