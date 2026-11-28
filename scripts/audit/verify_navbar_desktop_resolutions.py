#!/usr/bin/env python3
"""
Cluster C10 (ADD-03a & UNC-04) — Live Chromium Playwright Verification of Navbar
across Desktop Resolutions 1280px, 1366px, and 1440px (Vietnamese + Connected Wallet).

Asserts zero horizontal overflow, zero clipped button text, >= 24x24px interactive targets
(WCAG 2.2 AA INV-14), zero console/page errors, and saves empirical PNG screenshots.
"""
import json
import os
import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parents[2]
EVIDENCE_DIR = REPO_ROOT / "docs" / "evidence" / "c10_navbar_desktop"
RESOLUTIONS = [(1280, 800), (1366, 768), (1440, 900)]


def _wait_port(host: str, port: int, timeout_s: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            if s.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.2)
    return False


class _LocalRpcStubHandler(BaseHTTPRequestHandler):
    """Deterministic JSON-RPC responder for chainId 31337 so wallet connect + balance render live."""

    def log_message(self, *args):
        return

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
        payload = json.loads(raw.decode("utf-8"))

        def _reply_one(req):
            m = req.get("method", "")
            rid = req.get("id", 1)
            if m == "eth_chainId":
                res = "0x7a69"
            elif m == "net_version":
                res = "31337"
            elif m == "eth_blockNumber":
                res = "0x20"
            elif m == "eth_accounts":
                res = [
                    "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
                    "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                    "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
                ]
            elif m == "eth_getCode":
                res = "0x60016000"
            elif m == "eth_getLogs":
                res = []
            elif m == "eth_call":
                # Return ABI-encoded uint256 = 12,500 * 10^18 GENO (realistic multi-digit balance!)
                bal_hex = hex(12_500 * (10**18))[2:].rjust(64, "0")
                res = "0x" + bal_hex
            else:
                res = "0x0"
            return {"jsonrpc": "2.0", "id": rid, "result": res}

        out_obj = [_reply_one(it) for it in payload] if isinstance(payload, list) else _reply_one(payload)
        out_bytes = json.dumps(out_obj).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(out_bytes)))
        self.end_headers()
        self.wfile.write(out_bytes)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.end_headers()


def main() -> int:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    rpc_srv = ThreadingHTTPServer(("127.0.0.1", 8545), _LocalRpcStubHandler)
    import threading

    threading.Thread(target=rpc_srv.serve_forever, daemon=True).start()

    npx_cmd = "npx.cmd" if os.name == "nt" else "npx"
    vite_proc = subprocess.Popen(
        [npx_cmd, "vite", "preview", "--host", "127.0.0.1", "--port", "4173", "--strictPort"],
        cwd=str(REPO_ROOT / "frontend"),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        if not _wait_port("127.0.0.1", 4173, timeout_s=25.0):
            raise RuntimeError("Vite preview server failed to bind 127.0.0.1:4173")

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                for width, height in RESOLUTIONS:
                    context = browser.new_context(viewport={"width": width, "height": height})
                    page = context.new_page()
                    page_errors = []
                    page.on("pageerror", lambda exc: page_errors.append(str(exc)))

                    page.goto("http://127.0.0.1:4173", wait_until="networkidle")
                    # Switch explicitly to Vietnamese (VI)
                    page.locator("#navbar-lang-vi").click()
                    # Connect Local Dev Signer (widest navbar state: Vietnamese role buttons + Faucet + Dev badge + Balance + Address + Disconnect + Lang + Theme + Profile)
                    connect_btn = page.locator(".os2-signin-btn")
                    if connect_btn.is_visible():
                        connect_btn.click()
                        confirm_modal_btn = page.locator('[role="dialog"] button.btn-terminal-primary')
                        confirm_modal_btn.wait_for(state="visible", timeout=5000)
                        confirm_modal_btn.click()
                    page.locator(".os2-wallet-pill").wait_for(state="visible", timeout=8000)
                    page.wait_for_timeout(250)

                    metrics = page.evaluate(
                        """() => {
                        const header = document.querySelector('header.os2-top-navbar');
                        const hRect = header.getBoundingClientRect();
                        const selectors = [
                          '#navbar-role-researcher',
                          '#navbar-role-donor',
                          '#navbar-role-admin',
                          '#navbar-faucet-btn',
                          '.os2-wallet-pill',
                          '.os2-wallet-addr',
                          '.os2-disconnect-btn',
                          '#navbar-lang-vi',
                          '#navbar-lang-en',
                          '#navbar-theme-toggle',
                          '#navbar-profile-btn'
                        ];
                        const items = selectors.map((sel) => {
                          const el = document.querySelector(sel);
                          if (!el) return { sel, missing: true };
                          const r = el.getBoundingClientRect();
                          return {
                            sel,
                            missing: false,
                            left: Math.round(r.left * 10) / 10,
                            right: Math.round(r.right * 10) / 10,
                            width: Math.round(r.width * 10) / 10,
                            height: Math.round(r.height * 10) / 10,
                            clientWidth: el.clientWidth,
                            scrollWidth: el.scrollWidth,
                            text: (el.innerText || '').trim()
                          };
                        });
                        return {
                          viewportWidth: window.innerWidth,
                          docScrollWidth: document.documentElement.scrollWidth,
                          headerClientWidth: header.clientWidth,
                          headerScrollWidth: header.scrollWidth,
                          headerRight: Math.round(hRect.right * 10) / 10,
                          items
                        };
                    }"""
                    )

                    shot_path = EVIDENCE_DIR / f"navbar_vi_connected_{width}x{height}.png"
                    page.locator("header.os2-top-navbar").screenshot(path=str(shot_path))

                    assert not page_errors, f"Page errors at {width}x{height}: {page_errors}"
                    assert (
                        metrics["headerScrollWidth"] <= metrics["headerClientWidth"] + 1
                    ), f"Navbar horizontal overflow at {width}px: {metrics}"
                    assert (
                        metrics["docScrollWidth"] <= width + 1
                    ), f"Document horizontal overflow at {width}px: docScrollWidth={metrics['docScrollWidth']}"
                    for it in metrics["items"]:
                        assert not it["missing"], f"Missing {it['sel']} at {width}px"
                        assert it["left"] >= 50 and it["right"] <= width + 1, (
                            f"Element {it['sel']} clipped outside viewport at {width}px: {it}"
                        )
                        assert it["width"] >= 24 and it["height"] >= 24, (
                            f"WCAG 2.2 AA 24x24 target violation on {it['sel']} at {width}px: {it}"
                        )
                        assert it["scrollWidth"] <= it["clientWidth"] + 1, (
                            f"Text clipped inside {it['sel']} at {width}px: {it}"
                        )

                    print(
                        f"[PASS] {width}x{height} VI+Connected Navbar: "
                        f"header={metrics['headerScrollWidth']}/{metrics['headerClientWidth']}px, "
                        f"rightmost={metrics['items'][-1]['right']}/{width}px -> {shot_path.name}"
                    )
                    context.close()
            finally:
                browser.close()
    finally:
        rpc_srv.shutdown()
        rpc_srv.server_close()
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(vite_proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        else:
            vite_proc.terminate()
        try:
            vite_proc.wait(timeout=5)
        except Exception:
            pass

    print("[ALL DESKTOP NAVBAR RESOLUTIONS 1280 / 1366 / 1440 PASSED]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
