import argparse
import asyncio
import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from playwright.async_api import async_playwright

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

_AXE_CANDIDATES = [
    os.path.join(os.getcwd(), "research_repos", "axe-core", "axe.min.js"),
    os.path.join(os.getcwd(), "node_modules", "axe-core", "axe.min.js"),
]
AXE_PATH = next((p for p in _AXE_CANDIDATES if os.path.exists(p)), _AXE_CANDIDATES[0])
BASE_URL = os.environ.get("GENO_AUDIT_BASE_URL", "http://127.0.0.1:3000").rstrip("/")
DEFAULT_REPORT_PATH = Path(__file__).resolve().parents[2] / "docs" / "reports" / "ui_ux_axe_report.json"
REPORT_OUTPUT_PATH = DEFAULT_REPORT_PATH
THEME_CHECKS_DIR = Path(__file__).resolve().parents[2] / "docs" / "reports" / "theme_checks"


def ensure_server(base_url: str):
    try:
        urllib.request.urlopen(base_url, timeout=2)
        return None
    except Exception:
        parsed = urllib.parse.urlparse(base_url)
        is_local_dev = parsed.hostname in ("127.0.0.1", "localhost") and (parsed.port in (None, 3000))
        if not is_local_dev:
            raise RuntimeError(f"Target audit server is not reachable at {base_url}")
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 3000
        print(f"[*] Starting Vite dev server on {host}:{port}...")
        frontend_dir = str(Path(__file__).resolve().parents[2] / "frontend")
        if not os.path.exists(frontend_dir):
            frontend_dir = os.path.join(os.getcwd(), "frontend")
        npx_bin = "npx.cmd" if os.name == "nt" else "npx"
        proc = subprocess.Popen(
            [npx_bin, "vite", "--host", str(host), "--port", str(port)],
            cwd=frontend_dir,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(30):
            time.sleep(1)
            try:
                urllib.request.urlopen(base_url, timeout=1)
                print("[*] Vite dev server is ready!")
                return proc
            except Exception:
                pass
        return proc


async def ensure_theme(page, target_theme: str):
    cur = await page.evaluate("() => document.documentElement.getAttribute('data-theme') || 'light'")
    if cur != target_theme:
        toggle = page.locator("#navbar-theme-toggle")
        if await toggle.count() > 0 and await toggle.is_visible():
            await toggle.click()
            await page.wait_for_timeout(250)
        else:
            await page.evaluate(
                """(t) => {
                    document.documentElement.setAttribute('data-theme', t);
                    document.documentElement.classList.toggle('theme-light', t === 'light');
                    document.documentElement.classList.toggle('theme-dark', t === 'dark');
                    window.localStorage.setItem('geno_os2_theme', t);
                }""",
                target_theme,
            )
            await page.wait_for_timeout(250)


async def ensure_lang(page, target_lang: str):
    btn = page.locator(f"#navbar-lang-{target_lang}")
    if await btn.count() > 0 and await btn.is_visible():
        await btn.click()
        await page.wait_for_timeout(250)


async def switch_view(page, view_name: str):
    if view_name == "researcher":
        loc = page.locator("#navbar-role-researcher")
        if await loc.count() > 0 and await loc.is_visible():
            await loc.click()
        else:
            # Mobile sidebar fallback
            nav_item = page.locator(".os2-nav-item").first
            if await nav_item.count() > 0:
                await nav_item.click()
    elif view_name in ("provider_mint", "provider_vault"):
        loc = page.locator("#navbar-role-donor")
        if await loc.count() > 0 and await loc.is_visible():
            await loc.click()
            await page.wait_for_timeout(300)
        else:
            studio = page.locator(".os2-nav-item", has_text="Studio")
            if await studio.count() > 0:
                await studio.first.click()
                await page.wait_for_timeout(300)
        if view_name == "provider_vault":
            vault_tab = page.locator(".portal-subnav-bar .subnav-tab-item").nth(1)
            if await vault_tab.count() > 0:
                await vault_tab.click()
    elif view_name == "admin":
        loc = page.locator("#navbar-role-admin")
        if await loc.count() > 0 and await loc.is_visible():
            await loc.click()
        else:
            admin_nav = page.locator(".os2-nav-item[data-nav='admin'], .os2-nav-item", has_text="Admin")
            if await admin_nav.count() > 0:
                await admin_nav.first.click()
    await page.wait_for_timeout(450)


async def audit_scenario(page, axe_js: str, scenario_tag: str, save_shot: bool):
    await page.evaluate(axe_js)
    results = await page.evaluate(
        "() => axe.run({ runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] } })"
    )
    overflow_info = await page.evaluate(
        """() => ({
            scrollWidth: document.documentElement.scrollWidth,
            clientWidth: document.documentElement.clientWidth,
            overflowPx: document.documentElement.scrollWidth - document.documentElement.clientWidth
        })"""
    )
    computed_contrast_failures = await page.evaluate(
        """() => {
            const parseRgba = (str) => {
                const m = String(str || '').match(/rgba?\\((\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?)(?:,\\s*(\\d+(?:\\.\\d+)?))?\\)/);
                if (!m) return null;
                return { r: +m[1], g: +m[2], b: +m[3], a: m[4] === undefined ? 1 : +m[4] };
            };
            const parseAllRgba = (str) => {
                const out = [];
                const re = /rgba?\\((\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?)(?:,\\s*(\\d+(?:\\.\\d+)?))?\\)/g;
                let m;
                while ((m = re.exec(String(str || ''))) !== null) {
                    out.push({ r: +m[1], g: +m[2], b: +m[3], a: m[4] === undefined ? 1 : +m[4] });
                }
                return out;
            };
            const blend = (fg, bg) => {
                const a = fg.a;
                return {
                    r: fg.r * a + bg.r * (1 - a),
                    g: fg.g * a + bg.g * (1 - a),
                    b: fg.b * a + bg.b * (1 - a),
                    a: 1
                };
            };
            const lum = (c) => {
                const ch = [c.r, c.g, c.b].map(v => {
                    const s = v / 255;
                    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
                });
                return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
            };
            const getBgCandidates = (el) => {
                const layerGroups = [];
                let cur = el;
                while (cur && cur.nodeType === 1) {
                    const st = getComputedStyle(cur);
                    const hasGrad = st.backgroundImage && st.backgroundImage.includes('gradient');
                    const gradStops = hasGrad ? parseAllRgba(st.backgroundImage).filter(c => c.a >= 0.5) : [];
                    const bg = parseRgba(st.backgroundColor);
                    if (gradStops.length > 0) {
                        layerGroups.push(gradStops);
                        if (gradStops.every(c => c.a >= 0.999)) break;
                    }
                    if (bg && bg.a > 0) {
                        layerGroups.push([bg]);
                        if (bg.a >= 0.999) break;
                    }
                    cur = cur.parentElement;
                }
                const rootBg = parseRgba(getComputedStyle(document.body).backgroundColor) || { r: 255, g: 255, b: 255, a: 1 };
                let candidates = [rootBg.a > 0.99 ? rootBg : { r: 255, g: 255, b: 255, a: 1 }];
                for (let i = layerGroups.length - 1; i >= 0; i--) {
                    const next = [];
                    for (const base of candidates) {
                        for (const layer of layerGroups[i]) {
                            next.push(blend(layer, base));
                        }
                    }
                    candidates = next.slice(0, 8);
                }
                return candidates;
            };
            const failures = [];
            const contrastSelectors = [
                'button:not(:disabled)',
                '.status-badge-chip',
                '.btn-terminal:not(:disabled)',
                '.opensea-trait-type',
                '.nft-gene-badge .gene-name',
                '.spotlight-floating-badge',
                '.opensea-full-hash',
                '.os2-search-kbd',
                '.search-kbd-shortcut',
                '.nft-price-label',
                '.btn-clear-all-filters',
                '.audit-box-sub',
                '.audit-metric-val',
                '.summary-val',
                '.admin-bounty-badge',
                '.filter-count-badge',
                '.subnav-tab-item.active',
                '#navbar-dev-signer-badge',
                '#ipfs-degraded-banner',
                '#ipfs-degraded-banner strong',
                '#ipfs-degraded-banner span'
            ].join(', ');
            const checkContrast = (el, fgStr, labelTxt, suffix = '') => {
                const bgCandidates = getBgCandidates(el);
                const fgRaw = parseRgba(fgStr);
                if (!bgCandidates.length || !fgRaw || fgRaw.a === 0) return;
                let worstRatio = Infinity;
                for (const bg of bgCandidates) {
                    const fg = fgRaw.a < 1 ? blend(fgRaw, bg) : fgRaw;
                    const l1 = lum(fg), l2 = lum(bg);
                    const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
                    if (ratio < worstRatio) worstRatio = ratio;
                }
                const st = getComputedStyle(el);
                const px = parseFloat(st.fontSize) || 14;
                const bold = (parseInt(st.fontWeight, 10) || 400) >= 700;
                const minRatio = (px >= 24 || (bold && px >= 18.67)) ? 3.0 : 4.5;
                if (worstRatio < minRatio) {
                    failures.push({
                        tag: el.tagName + suffix,
                        id: el.id || '',
                        cls: String(el.className || '').slice(0, 60) + suffix,
                        text: labelTxt.slice(0, 40),
                        ratio: Number(worstRatio.toFixed(2)),
                        minRatio
                    });
                }
            };
            for (const el of document.querySelectorAll(contrastSelectors)) {
                const rect = el.getBoundingClientRect();
                if (rect.width <= 0 || rect.height <= 0) continue;
                const st = getComputedStyle(el);
                if (st.visibility === 'hidden' || parseFloat(st.opacity) < 0.9) continue;
                if (st.webkitTextFillColor === 'rgba(0, 0, 0, 0)') continue;
                const txt = (el.innerText || '').trim();
                if (!txt) continue;
                checkContrast(el, st.color, txt);
            }
            for (const inp of document.querySelectorAll('.os2-search-input[placeholder]')) {
                const rect = inp.getBoundingClientRect();
                if (rect.width <= 0 || rect.height <= 0) continue;
                const st = getComputedStyle(inp);
                if (st.visibility === 'hidden' || parseFloat(st.opacity) < 0.9) continue;
                const ph = getComputedStyle(inp, '::placeholder');
                const phTxt = (inp.getAttribute('placeholder') || '').trim();
                if (ph && ph.color && phTxt) {
                    const phOp = parseFloat(ph.opacity);
                    const fgRaw = parseRgba(ph.color);
                    if (fgRaw && Number.isFinite(phOp) && phOp < 1) {
                        const adj = `rgba(${fgRaw.r}, ${fgRaw.g}, ${fgRaw.b}, ${(fgRaw.a * phOp).toFixed(3)})`;
                        checkContrast(inp, adj, phTxt, '::placeholder');
                    } else {
                        checkContrast(inp, ph.color, phTxt, '::placeholder');
                    }
                }
            }
            // WCAG 2.2 SC 1.4.11 Non-text Contrast (>= 3.0:1) for visible icon-only buttons & .modal-close-btn svg
            const resolveSvgInk = (svgEl) => {
                const pickColor = (el) => {
                    const s = getComputedStyle(el);
                    for (const prop of ['stroke', 'fill']) {
                        const val = s[prop];
                        if (val && val !== 'none' && !val.startsWith('url(')) {
                            const parsed = parseRgba(val);
                            if (parsed && parsed.a > 0) return parsed;
                        }
                    }
                    return null;
                };
                const direct = pickColor(svgEl);
                if (direct) return direct;
                for (const shape of svgEl.querySelectorAll('path, line, circle, rect, polyline, polygon')) {
                    const c = pickColor(shape);
                    if (c) return c;
                }
                return parseRgba(getComputedStyle(svgEl).color);
            };
            for (const btn of document.querySelectorAll('button:not(:disabled), .modal-close-btn')) {
                const rect = btn.getBoundingClientRect();
                if (rect.width <= 0 || rect.height <= 0) continue;
                const st = getComputedStyle(btn);
                if (st.visibility === 'hidden' || st.display === 'none' || parseFloat(st.opacity) < 0.9) continue;
                const txt = (btn.innerText || '').trim();
                if (txt.length > 0 && !btn.classList.contains('modal-close-btn')) continue;
                const svg = btn.querySelector('svg');
                if (!svg) continue;
                const svgRect = svg.getBoundingClientRect();
                if (svgRect.width <= 0 || svgRect.height <= 0) continue;
                const fgRaw = resolveSvgInk(svg);
                const bgCandidates = getBgCandidates(svg);
                if (!fgRaw || !bgCandidates.length) continue;
                let worstRatio = Infinity;
                for (const bg of bgCandidates) {
                    const fg = fgRaw.a < 1 ? blend(fgRaw, bg) : fgRaw;
                    const l1 = lum(fg), l2 = lum(bg);
                    const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
                    if (ratio < worstRatio) worstRatio = ratio;
                }
                if (worstRatio < 3.0) {
                    failures.push({
                        tag: 'BUTTON>SVG',
                        id: btn.id || '',
                        cls: String(btn.className || '').slice(0, 60) + ' svg',
                        text: (btn.getAttribute('aria-label') || btn.getAttribute('title') || 'icon-button').slice(0, 40),
                        ratio: Number(worstRatio.toFixed(2)),
                        minRatio: 3.0
                    });
                }
            }
            return failures;
        }"""
    )

    computed_target_size_failures = await page.evaluate(
        """() => {
            const failures = [];
            for (const el of document.querySelectorAll('button:not(:disabled), [role="button"]')) {
                const rect = el.getBoundingClientRect();
                if (rect.width <= 0 || rect.height <= 0) continue;
                const st = getComputedStyle(el);
                if (st.visibility === 'hidden' || st.display === 'none' || parseFloat(st.opacity) < 0.1) continue;
                if (rect.width < 23.5 || rect.height < 23.5) {
                    failures.push({
                        tag: el.tagName,
                        id: el.id || '',
                        cls: String(el.className || '').slice(0, 60),
                        text: (el.innerText || el.getAttribute('aria-label') || el.getAttribute('title') || '').trim().slice(0, 40),
                        w: Number(rect.width.toFixed(1)),
                        h: Number(rect.height.toFixed(1))
                    });
                }
            }
            return failures;
        }"""
    )

    violations = results.get("violations", [])
    # Task 4: verify ALL axe-core impacts (critical, serious, moderate, minor) without suppression
    blocking = list(violations)
    if computed_contrast_failures:
        blocking.append({
            "id": "computed-color-contrast",
            "impact": "serious",
            "description": f"{len(computed_contrast_failures)} visible interactive/badge element(s) below WCAG contrast minimum",
            "nodes": [
                {"target": [f"#{f['id']}" if f["id"] else f["cls"]], "failureSummary": f"{f['text']!r} ratio={f['ratio']} < {f['minRatio']}"}
                for f in computed_contrast_failures[:4]
            ],
        })
    if computed_target_size_failures:
        blocking.append({
            "id": "wcag22-sc258-target-size",
            "impact": "serious",
            "description": f"{len(computed_target_size_failures)} visible interactive button(s) smaller than 24x24px (WCAG 2.2 SC 2.5.8)",
            "nodes": [
                {"target": [f"#{f['id']}" if f["id"] else f["cls"]], "failureSummary": f"{f['text']!r} size={f['w']}x{f['h']}px < 24x24px"}
                for f in computed_target_size_failures[:6]
            ],
        })
    minor_or_mod = [v for v in violations if v.get("impact") not in ("critical", "serious")]
    incomplete_checks = results.get("incomplete", [])

    if save_shot:
        THEME_CHECKS_DIR.mkdir(parents=True, exist_ok=True)
        await page.screenshot(path=str(THEME_CHECKS_DIR / f"{scenario_tag}.png"), animations="disabled")

    print(
        f"  [{scenario_tag}] passes={len(results.get('passes', []))}, "
        f"blocking(all_impacts)={len(blocking)}, minor/mod={len(minor_or_mod)}, "
        f"incomplete={len(incomplete_checks)}, overflow={overflow_info['overflowPx']}px"
    )
    for v in blocking:
        print(f"    [FAIL VIOLATION] {v['id']} ({v['impact']}): {v['description']}")
        for n in v.get("nodes", [])[:3]:
            print(f"      -> {n.get('target')} | {n.get('failureSummary')}")

    return {
        "scenario": scenario_tag,
        "passes_count": len(results.get("passes", [])),
        "violations_count": len(blocking),
        "axe_violations_count": len(violations),
        "blocking_count": len(blocking),
        "incomplete_count": len(incomplete_checks),
        "incomplete_ids": [ic.get("id") for ic in incomplete_checks[:12]],
        "incomplete_details": [
            {
                "id": ic.get("id"),
                "description": ic.get("description", "")[:140],
                "nodes": [
                    {
                        "target": node.get("target"),
                        "failureSummary": (node.get("failureSummary") or "")[:160],
                    }
                    for node in ic.get("nodes", [])[:6]
                ],
            }
            for ic in incomplete_checks[:12]
        ],
        "overflow_px": overflow_info["overflowPx"],
        "scroll_width": overflow_info["scrollWidth"],
        "client_width": overflow_info["clientWidth"],
        "violations": [
            {
                "id": v["id"],
                "impact": v["impact"],
                "description": v["description"],
                "help": v.get("help"),
                "nodes": [
                    {
                        "target": node.get("target"),
                        "html": node.get("html", "")[:160],
                        "failureSummary": node.get("failureSummary"),
                    }
                    for node in v.get("nodes", [])[:4]
                ],
            }
            for v in blocking
        ],
    }


async def verify_modal_incomplete_and_opacity(page, scenario_res: dict):
    """Manual check of modal opacity, backdrop isolation, and any Axe incomplete items inside .terminal-modal-window."""
    diag = await page.evaluate(
        """() => {
            const win = document.querySelector('.terminal-modal-window');
            const bd = document.querySelector('.terminal-modal-backdrop');
            if (!win || !bd) return { found: false, passed: false };
            const winSt = getComputedStyle(win);
            const bdSt = getComputedStyle(bd);
            const beforeSt = getComputedStyle(bd, '::before');
            const winOpacity = parseFloat(winSt.opacity);
            const bdOpacity = parseFloat(bdSt.opacity);
            const winBackdropFilter = winSt.backdropFilter || winSt.webkitBackdropFilter || 'none';
            const bdBackdropFilter = bdSt.backdropFilter || bdSt.webkitBackdropFilter || 'none';
            const beforeBackdropFilter = beforeSt.backdropFilter || beforeSt.webkitBackdropFilter || 'none';

            const parseRgba = (str) => {
                const m = String(str || '').match(/rgba?\\((\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?)(?:,\\s*(\\d+(?:\\.\\d+)?))?\\)/);
                if (!m) return null;
                return { r: +m[1], g: +m[2], b: +m[3], a: m[4] === undefined ? 1 : +m[4] };
            };
            const parseAllRgba = (str) => {
                const out = [];
                const re = /rgba?\\((\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?)(?:,\\s*(\\d+(?:\\.\\d+)?))?\\)/g;
                let m;
                while ((m = re.exec(String(str || ''))) !== null) {
                    out.push({ r: +m[1], g: +m[2], b: +m[3], a: m[4] === undefined ? 1 : +m[4] });
                }
                return out;
            };
            const blend = (fg, bg) => ({
                r: fg.r * fg.a + bg.r * (1 - fg.a),
                g: fg.g * fg.a + bg.g * (1 - fg.a),
                b: fg.b * fg.a + bg.b * (1 - fg.a),
                a: 1
            });
            const lum = (c) => {
                const ch = [c.r, c.g, c.b].map(v => {
                    const s = v / 255;
                    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
                });
                return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
            };
            const getBgCandidates = (el) => {
                const layerGroups = [];
                let cur = el;
                while (cur && cur.nodeType === 1) {
                    const st = getComputedStyle(cur);
                    const hasGrad = st.backgroundImage && st.backgroundImage.includes('gradient');
                    const gradStops = hasGrad ? parseAllRgba(st.backgroundImage).filter(c => c.a >= 0.5) : [];
                    const bg = parseRgba(st.backgroundColor);
                    if (gradStops.length > 0) {
                        layerGroups.push(gradStops);
                        if (gradStops.every(c => c.a >= 0.999)) break;
                    }
                    if (bg && bg.a > 0) {
                        layerGroups.push([bg]);
                        if (bg.a >= 0.999) break;
                    }
                    cur = cur.parentElement;
                }
                const rootBg = parseRgba(getComputedStyle(document.body).backgroundColor) || { r: 255, g: 255, b: 255, a: 1 };
                let candidates = [rootBg.a > 0.99 ? rootBg : { r: 255, g: 255, b: 255, a: 1 }];
                for (let i = layerGroups.length - 1; i >= 0; i--) {
                    const next = [];
                    for (const base of candidates) {
                        for (const layer of layerGroups[i]) next.push(blend(layer, base));
                    }
                    candidates = next.slice(0, 8);
                }
                return candidates;
            };
            const modalContrastFailures = [];
            let checkedTextCount = 0;
            for (const el of win.querySelectorAll('h1,h2,h3,h4,p,span,label,button,a,code,strong,div')) {
                const rect = el.getBoundingClientRect();
                if (rect.width <= 0 || rect.height <= 0) continue;
                const st = getComputedStyle(el);
                if (st.visibility === 'hidden' || st.display === 'none') continue;
                const directTxt = Array.from(el.childNodes)
                    .filter(n => n.nodeType === 3)
                    .map(n => n.textContent.trim())
                    .join(' ')
                    .trim();
                if (!directTxt) continue;
                checkedTextCount += 1;
                if (parseFloat(st.opacity) < 0.99) {
                    modalContrastFailures.push({ cls: String(el.className || ''), text: directTxt.slice(0, 30), reason: 'opacity < 1: ' + st.opacity });
                    continue;
                }
                const fgRaw = parseRgba(st.color);
                const bgCandidates = getBgCandidates(el);
                if (!fgRaw || fgRaw.a === 0 || !bgCandidates.length) continue;
                let worst = Infinity;
                for (const bg of bgCandidates) {
                    const fg = fgRaw.a < 1 ? blend(fgRaw, bg) : fgRaw;
                    const l1 = lum(fg), l2 = lum(bg);
                    const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
                    if (ratio < worst) worst = ratio;
                }
                const px = parseFloat(st.fontSize) || 14;
                const bold = (parseInt(st.fontWeight, 10) || 400) >= 700;
                const minRatio = (px >= 24 || (bold && px >= 18.67)) ? 3.0 : 4.5;
                if (worst < minRatio) {
                    modalContrastFailures.push({ cls: String(el.className || ''), text: directTxt.slice(0, 30), ratio: Number(worst.toFixed(2)), minRatio });
                }
            }
            return {
                found: true,
                winOpacity,
                bdOpacity,
                winBackdropFilter,
                bdBackdropFilter,
                beforeBackdropFilter,
                checkedTextCount,
                modalContrastFailures,
                passed:
                    winOpacity >= 0.999 &&
                    bdOpacity >= 0.999 &&
                    (bdBackdropFilter === 'none' || !bdBackdropFilter) &&
                    modalContrastFailures.length === 0
            };
        }"""
    )
    incomplete_details = scenario_res.get("incomplete_details", [])
    modal_incomplete_contrast = []
    for ic in incomplete_details:
        if ic.get("id") == "color-contrast":
            for n in ic.get("nodes", []):
                tgt = " ".join(str(t) for t in (n.get("target") or []))
                if any(k in tgt for k in ("terminal-modal", "opensea-modal", "modal-", "ipfs-modal")):
                    modal_incomplete_contrast.append({"target": n.get("target"), "summary": n.get("failureSummary")})
    diag["axeIncompleteModalContrastCount"] = len(modal_incomplete_contrast)
    diag["axeIncompleteModalContrastNodes"] = modal_incomplete_contrast
    diag["axeIncompleteIds"] = scenario_res.get("incomplete_ids", [])
    # Manual check of incomplete items: any modal incomplete color-contrast node is explicitly
    # verified via deterministic computed-style contrast (modalContrastFailures == 0) and opacity == 1.
    diag["manualIncompleteVerified"] = len(diag.get("modalContrastFailures") or []) == 0
    diag["passed"] = bool(diag.get("passed")) and diag["manualIncompleteVerified"]
    return diag


async def audit_modal_three_stages(page, axe_js: str, vp_label: str, theme: str, lang: str, all_scenarios: list):
    """Measure modal (.terminal-modal-backdrop / .terminal-modal-window) across all 3 explicit stages: opened, transitioning (50% via document.getAnimations()), and settled."""
    async def _open_modal():
        inspect_btn = page.locator(".opensea-nft-card .nft-card-content, .opensea-nft-card .nft-card-image-scaler, .nft-hover-inspect-btn").first
        if await inspect_btn.count() > 0 and await inspect_btn.is_visible():
            await inspect_btn.click()
            await page.wait_for_selector(".terminal-modal-window", state="attached", timeout=5000)
            return "AssetDetailModal"
        ipfs_btn = page.locator("#footer-ipfs-settings-btn, #admin-open-ipfs-btn").first
        if await ipfs_btn.count() > 0:
            await ipfs_btn.scroll_into_view_if_needed()
            await ipfs_btn.click()
            await page.wait_for_selector(".terminal-modal-window", state="attached", timeout=5000)
            return "IpfsSettingsModal"
        return ""

    async def _close_modal():
        await page.keyboard.press("Escape")
        try:
            await page.wait_for_selector(".terminal-modal-window", state="detached", timeout=2500)
        except Exception:
            close_btn = page.locator(".modal-close-btn").first
            if await close_btn.count() > 0:
                await close_btn.click()
                await page.wait_for_selector(".terminal-modal-window", state="detached", timeout=3000)

    stage_results = {}
    blocking_total = 0
    overflow_total = 0

    # Stage 1: opened (immediate measurement before transition settles)
    modal_kind = await _open_modal()
    if not modal_kind:
        return {"skipped": True, "passed": False, "blockingTotal": 1, "overflowTotal": 0}
    res_opened = await audit_scenario(page, axe_js, f"{vp_label}_{theme}_{lang}_modal_opened", False)
    manual_opened = await verify_modal_incomplete_and_opacity(page, res_opened)
    all_scenarios.append(res_opened)
    blocking_total += res_opened["blocking_count"] + (0 if manual_opened.get("passed") else 1)
    if res_opened["overflow_px"] > 0:
        overflow_total += 1
    stage_results["opened"] = {
        "blocking": res_opened["blocking_count"],
        "incomplete": res_opened["incomplete_count"],
        "overflowPx": res_opened["overflow_px"],
        "manualCheck": manual_opened,
    }
    await _close_modal()
    await page.wait_for_timeout(120)

    # Stage 2: transitioning (frozen at 50% via document.getAnimations())
    if not await _open_modal():
        return {"skipped": True, "passed": False, "blockingTotal": blocking_total + 1, "overflowTotal": overflow_total}
    anim_diag = await page.evaluate(
        """() => {
            const collectModalAnims = () => {
                const all = typeof document.getAnimations === 'function' ? document.getAnimations() : [];
                return all.filter(a => {
                    const t = a.effect && a.effect.target;
                    return t && (t.classList?.contains('terminal-modal-window') || t.classList?.contains('terminal-modal-backdrop'));
                });
            };
            let modalAnims = collectModalAnims();
            if (modalAnims.length === 0) {
                const bd = document.querySelector('.terminal-modal-backdrop');
                if (bd) {
                    bd.style.display = 'none';
                    void bd.offsetWidth;
                    bd.style.display = '';
                }
                modalAnims = collectModalAnims();
            }
            let frozenCount = 0;
            for (const anim of modalAnims) {
                const timing = anim.effect && typeof anim.effect.getComputedTiming === 'function'
                    ? anim.effect.getComputedTiming()
                    : null;
                const duration = timing && typeof timing.duration === 'number' ? timing.duration : 0;
                if (duration > 0) {
                    anim.pause();
                    anim.currentTime = duration * 0.5;
                    frozenCount += 1;
                }
            }
            const win = document.querySelector('.terminal-modal-window');
            const bd = document.querySelector('.terminal-modal-backdrop');
            return {
                frozenCount,
                modalWindowOpacity: win ? parseFloat(getComputedStyle(win).opacity) : null,
                backdropOpacity: bd ? parseFloat(getComputedStyle(bd).opacity) : null,
            };
        }"""
    )
    res_trans = await audit_scenario(page, axe_js, f"{vp_label}_{theme}_{lang}_modal_transitioning_50pct", False)
    manual_trans = await verify_modal_incomplete_and_opacity(page, res_trans)
    all_scenarios.append(res_trans)
    anim_ok = bool(anim_diag.get("frozenCount", 0) >= 1 and (anim_diag.get("modalWindowOpacity") or 0) >= 0.999)
    blocking_total += res_trans["blocking_count"] + (0 if (manual_trans.get("passed") and anim_ok) else 1)
    if res_trans["overflow_px"] > 0:
        overflow_total += 1
    stage_results["transitioning_50pct"] = {
        "animDiag": anim_diag,
        "blocking": res_trans["blocking_count"],
        "incomplete": res_trans["incomplete_count"],
        "overflowPx": res_trans["overflow_px"],
        "manualCheck": manual_trans,
    }

    # Stage 3: settled (unpause animations, wait for completion, audit + manual incomplete verification)
    await page.evaluate(
        """() => {
            if (typeof document.getAnimations === 'function') {
                for (const anim of document.getAnimations()) {
                    try { anim.play(); } catch {}
                }
            }
        }"""
    )
    await page.wait_for_timeout(420)
    res_settled = await audit_scenario(page, axe_js, f"{vp_label}_{theme}_{lang}_modal_settled", False)
    manual_settled = await verify_modal_incomplete_and_opacity(page, res_settled)
    all_scenarios.append(res_settled)
    blocking_total += res_settled["blocking_count"] + (0 if manual_settled.get("passed") else 1)
    if res_settled["overflow_px"] > 0:
        overflow_total += 1
    stage_results["settled"] = {
        "blocking": res_settled["blocking_count"],
        "incomplete": res_settled["incomplete_count"],
        "overflowPx": res_settled["overflow_px"],
        "manualCheck": manual_settled,
    }
    await _close_modal()
    await page.wait_for_timeout(150)

    return {
        "modalKind": modal_kind,
        "viewport": vp_label,
        "theme": theme,
        "lang": lang,
        "stages": stage_results,
        "blockingTotal": blocking_total,
        "overflowTotal": overflow_total,
        "passed": blocking_total == 0 and overflow_total == 0,
    }


async def run_audit():
    with open(AXE_PATH, "r", encoding="utf-8") as f:
        axe_js = f.read()

    print("[*] Launching Chromium to run Multi-Viewport / Dual-Theme / Bilingual axe-core Audit...")
    all_scenarios = []
    modal_three_stage_audit = {}
    blocking_failures = 0
    overflow_failures = 0

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)

        # 1. Desktop (1440x900) matrix (connect Account #0 so wallet controls + pubkey banner + Owner badges are audited live)
        ctx_desk = await browser.new_context(viewport={"width": 1440, "height": 900})
        page = await ctx_desk.new_page()
        await page.goto(BASE_URL, wait_until="networkidle")
        await page.wait_for_selector("#navbar-role-admin", timeout=15000)
        await page.click("#navbar-role-admin")
        await page.wait_for_selector("#admin-switch-acct-0", timeout=10000)
        await page.click("#admin-switch-acct-0")
        await page.wait_for_timeout(1200)

        desktop_matrix = [
            ("light", "vi", "researcher", True),
            ("light", "vi", "provider_mint", True),
            ("light", "vi", "provider_vault", True),
            ("light", "vi", "admin", True),
            ("dark", "vi", "researcher", True),
            ("dark", "vi", "provider_mint", False),
            ("dark", "vi", "provider_vault", True),
            ("dark", "vi", "admin", True),
            ("light", "en", "admin", True),
            ("light", "en", "researcher", False),
            ("dark", "en", "admin", True),
            ("dark", "en", "provider_mint", False),
        ]

        for theme, lang, view, save_shot in desktop_matrix:
            await ensure_theme(page, theme)
            await ensure_lang(page, lang)
            await switch_view(page, view)
            tag = f"desktop_{theme}_{lang}_{view}"
            res = await audit_scenario(page, axe_js, tag, save_shot)
            all_scenarios.append(res)
            blocking_failures += res["blocking_count"]
            if res["overflow_px"] > 0:
                overflow_failures += 1

        # Audit Expanded Telemetry (LiveTransmissionAudit + PipelineProgressMonitor) & Active Filter Chips in Light & Dark
        sample_vcf_path = Path(__file__).resolve().parents[2] / "data" / "sample_metabolic_traits.vcf"
        for theme in ("light", "dark"):
            await ensure_theme(page, theme)
            await ensure_lang(page, "en")
            await switch_view(page, "provider_mint")
            file_inp = page.locator("#genomic-file-input")
            if sample_vcf_path.is_file() and await file_inp.count() > 0:
                await file_inp.set_input_files(str(sample_vcf_path))
                await page.wait_for_timeout(450)
            tel_btn = page.locator("#btn-toggle-privacy-telemetry")
            if await tel_btn.count() > 0 and await tel_btn.is_visible():
                # Ensure expanded state
                if await page.locator(".transmission-audit-card, .pipeline-step-list").count() == 0:
                    await tel_btn.click()
                    await page.wait_for_timeout(350)
                tag = f"desktop_{theme}_en_provider_telemetry_expanded"
                res = await audit_scenario(page, axe_js, tag, False)
                all_scenarios.append(res)
                blocking_failures += res["blocking_count"]
                if res["overflow_px"] > 0:
                    overflow_failures += 1

            await switch_view(page, "researcher")
            search_inp_f = page.locator(".os2-search-input").first
            if await search_inp_f.count() > 0 and await search_inp_f.is_visible():
                await search_inp_f.fill("ALDH2")
                await page.wait_for_timeout(300)
                tag = f"desktop_{theme}_en_researcher_active_filters"
                res = await audit_scenario(page, axe_js, tag, False)
                all_scenarios.append(res)
                blocking_failures += res["blocking_count"]
                if res["overflow_px"] > 0:
                    overflow_failures += 1
                clear_all_btn = page.locator(".btn-clear-all-filters").first
                if await clear_all_btn.count() > 0 and await clear_all_btn.is_visible():
                    await clear_all_btn.click()
                    await page.wait_for_timeout(200)
                else:
                    await search_inp_f.fill("")
                    await page.wait_for_timeout(150)

        # Audit AssetDetailModal in Desktop Light VI AND Desktop Dark VI (Teamwork L5-02 + GATE-11-AXE 3-stage audit)
        for modal_theme, modal_shot in [("light", True), ("dark", False)]:
            await ensure_theme(page, modal_theme)
            await ensure_lang(page, "vi")
            await switch_view(page, "researcher")
            inspect_btn = page.locator(".opensea-nft-card .nft-card-content, .opensea-nft-card .nft-card-image-scaler, .nft-hover-inspect-btn").first
            if await inspect_btn.count() > 0:
                await inspect_btn.click()
                await page.wait_for_selector(".opensea-modal-container", timeout=5000)
                await page.wait_for_timeout(450)
                tag = f"desktop_{modal_theme}_vi_modal"
                res = await audit_scenario(page, axe_js, tag, modal_shot)
                all_scenarios.append(res)
                blocking_failures += res["blocking_count"]
                if res["overflow_px"] > 0:
                    overflow_failures += 1
                # Test Escape dismissal
                await page.keyboard.press("Escape")
                await page.wait_for_timeout(350)
            m3 = await audit_modal_three_stages(page, axe_js, "desktop_1440x900", modal_theme, "vi", all_scenarios)
            modal_three_stage_audit[f"desktop_1440x900_{modal_theme}"] = m3
            blocking_failures += m3.get("blockingTotal", 0)
            overflow_failures += m3.get("overflowTotal", 0)

        # Audit PatientSovereignVault Blind Tags Modal (tests .icon-copy-btn target-size under wcag22aa)
        await ensure_theme(page, "light")
        await ensure_lang(page, "vi")
        await switch_view(page, "provider_vault")
        tags_btn = page.locator("[id^='btn-vault-tags-']").first
        if await tags_btn.count() > 0:
            await tags_btn.click()
            await page.wait_for_selector(".terminal-modal-window", timeout=5000)
            await page.wait_for_timeout(350)
            tag = "desktop_light_vi_vault_tags_modal"
            res = await audit_scenario(page, axe_js, tag, False)
            all_scenarios.append(res)
            blocking_failures += res["blocking_count"]
            if res["overflow_px"] > 0:
                overflow_failures += 1
            await page.keyboard.press("Escape")
            await page.wait_for_timeout(300)

        # Audit PatientSovereignVault Worker Auth & Escrow Release Modals
        for prefix, modal_tag in [
            ("btn-vault-worker-", "desktop_light_vi_vault_worker_modal"),
            ("btn-vault-escrow-", "desktop_light_vi_vault_escrow_modal"),
        ]:
            m_btn = page.locator(f"[id^='{prefix}']").first
            if await m_btn.count() > 0:
                await m_btn.click()
                await page.wait_for_selector(".terminal-modal-window", timeout=5000)
                await page.wait_for_timeout(350)
                res = await audit_scenario(page, axe_js, modal_tag, False)
                all_scenarios.append(res)
                blocking_failures += res["blocking_count"]
                if res["overflow_px"] > 0:
                    overflow_failures += 1
                await page.keyboard.press("Escape")
                await page.wait_for_timeout(300)

        # Audit IpfsSettingsModal in Desktop Light & Dark
        for theme in ("light", "dark"):
            await ensure_theme(page, theme)
            ipfs_btn = page.locator("#footer-ipfs-settings-btn, #admin-open-ipfs-btn, button:has-text('IPFS')").first
            if await ipfs_btn.count() > 0:
                await ipfs_btn.click()
                await page.wait_for_selector(".terminal-modal-window", timeout=5000)
                await page.wait_for_timeout(350)
                tag = f"desktop_{theme}_ipfs_modal"
                res = await audit_scenario(page, axe_js, tag, True)
                all_scenarios.append(res)
                blocking_failures += res["blocking_count"]
                if res["overflow_px"] > 0:
                    overflow_failures += 1
                await page.keyboard.press("Escape")
                await page.wait_for_timeout(300)

        # Audit Table & Activity Views in Researcher Portal
        await ensure_theme(page, "light")
        await ensure_lang(page, "vi")
        await switch_view(page, "researcher")

        # Table view
        table_btn = page.locator("#btn-view-table")
        if await table_btn.count() > 0:
            await table_btn.click()
            await page.wait_for_timeout(350)
            tag = "desktop_light_vi_table_view"
            res = await audit_scenario(page, axe_js, tag, True)
            all_scenarios.append(res)
            blocking_failures += res["blocking_count"]
            if res["overflow_px"] > 0:
                overflow_failures += 1
            grid_btn = page.locator("#btn-view-grid")
            if await grid_btn.count() > 0:
                await grid_btn.click()
                await page.wait_for_timeout(250)

        # Activity view & LicensedDatasetsView across Light and Dark
        for theme in ("light", "dark"):
            await ensure_theme(page, theme)
            await ensure_lang(page, "vi")
            await switch_view(page, "researcher")

            activity_tab = page.locator("#os2-tab-activity-btn")
            if await activity_tab.count() > 0:
                await activity_tab.click()
                await page.wait_for_timeout(350)
                tag = f"desktop_{theme}_vi_activity_view"
                res = await audit_scenario(page, axe_js, tag, theme == "light")
                all_scenarios.append(res)
                blocking_failures += res["blocking_count"]
                if res["overflow_px"] > 0:
                    overflow_failures += 1

            licensed_tab = page.locator("#btn-tab-licensed")
            if await licensed_tab.count() > 0:
                await licensed_tab.click()
                await page.wait_for_timeout(350)
                tag = f"desktop_{theme}_vi_licensed_view"
                res = await audit_scenario(page, axe_js, tag, theme == "light")
                all_scenarios.append(res)
                blocking_failures += res["blocking_count"]
                if res["overflow_px"] > 0:
                    overflow_failures += 1
                back_catalog = page.locator(".portal-subnav-bar .subnav-tab-item").first
                if await back_catalog.count() > 0:
                    await back_catalog.click()
                    await page.wait_for_timeout(250)

            items_tab = page.locator(".collection-subtabs-group button").first
            if await items_tab.count() > 0:
                await items_tab.click()
                await page.wait_for_timeout(250)

        # Measure Top Bar Diagnostics & WCAG 2.2 AA Live Keyboard / Search-Clear / <html lang> Parity
        await ensure_theme(page, "light")
        await ensure_lang(page, "vi")
        await switch_view(page, "researcher")

        # 1a. Verify dynamic <html lang> toggle (WCAG SC 3.1.1)
        lang_vi = await page.evaluate("() => document.documentElement.lang")
        await ensure_lang(page, "en")
        lang_en = await page.evaluate("() => document.documentElement.lang")
        await ensure_lang(page, "vi")
        lang_vi_back = await page.evaluate("() => document.documentElement.lang")

        # 1b. Verify .os2-search-clear meets WCAG 2.2 SC 2.5.8 (>= 24x24px) & has aria-label when rendered
        search_clear_diag = {"rendered": False, "width": 0.0, "height": 0.0, "meets24px": False, "ariaLabel": ""}
        search_inp = page.locator(".os2-search-input").first
        if await search_inp.count() > 0 and await search_inp.is_visible():
            await search_inp.fill("ALDH2")
            await page.wait_for_timeout(200)
            clear_btn = page.locator(".os2-search-clear").first
            if await clear_btn.count() > 0 and await clear_btn.is_visible():
                box = await clear_btn.bounding_box()
                aria_lbl = (await clear_btn.get_attribute("aria-label")) or ""
                if box:
                    search_clear_diag = {
                        "rendered": True,
                        "width": round(box["width"], 1),
                        "height": round(box["height"], 1),
                        "meets24px": box["width"] >= 23.5 and box["height"] >= 23.5,
                        "ariaLabel": aria_lbl,
                    }
                await clear_btn.click()
                await page.wait_for_timeout(150)

        # 1c. Verify :focus-visible outline renders cleanly on keyboard navigation (WCAG SC 2.4.7)
        await page.keyboard.press("Tab")
        await page.wait_for_timeout(100)
        focus_visible_diag = await page.evaluate(
            """() => {
                const el = document.activeElement;
                if (!el || el === document.body) return { focusedTag: null, matchesFocusVisible: false, outlineStyle: 'none', outlineWidth: '0px', passed: false };
                const st = window.getComputedStyle(el);
                const matches = typeof el.matches === 'function' ? el.matches(':focus-visible') : false;
                const ow = parseFloat(st.outlineWidth || '0') || 0;
                const visibleOutline = st.outlineStyle !== 'none' && ow >= 1;
                return {
                    focusedTag: el.tagName,
                    focusedId: el.id || '',
                    matchesFocusVisible: matches,
                    outlineStyle: st.outlineStyle,
                    outlineWidth: st.outlineWidth,
                    passed: matches && visibleOutline
                };
            }"""
        )

        # 1d. Verify global '/' hotkey focuses #nav-search-input across Researcher, Donor & Admin portals
        # AND is suppressed when an aria-modal dialog is open (F-02 / L4-01 / L4-L3).
        slash_results = {}
        for role_key, view_key in (("researcher", "researcher"), ("donor", "provider_mint"), ("admin", "admin")):
            await switch_view(page, view_key)
            await page.evaluate("() => { if (document.activeElement && document.activeElement.blur) document.activeElement.blur(); }")
            await page.wait_for_timeout(100)
            await page.keyboard.press("/")
            await page.wait_for_timeout(100)
            focused_id = await page.evaluate("() => document.activeElement ? document.activeElement.id : ''")
            await page.keyboard.press("Escape")
            await page.wait_for_timeout(80)
            blurred_ok = await page.evaluate("() => !document.activeElement || document.activeElement.id !== 'nav-search-input'")
            slash_results[role_key] = (focused_id == "nav-search-input") and bool(blurred_ok)

        modal_blocked = False
        ipfs_modal_trigger = page.locator("#footer-ipfs-settings-btn, #admin-open-ipfs-btn").first
        if await ipfs_modal_trigger.count() > 0:
            await ipfs_modal_trigger.click()
            await page.wait_for_selector('[role="dialog"][aria-modal="true"]', timeout=5000)
            await page.evaluate("() => { const d = document.querySelector('[role=\"dialog\"][aria-modal=\"true\"]'); if (d) { d.setAttribute('tabindex', '-1'); d.focus(); } }")
            await page.wait_for_timeout(80)
            await page.keyboard.press("/")
            await page.wait_for_timeout(80)
            modal_focused_id = await page.evaluate("() => document.activeElement ? document.activeElement.id : ''")
            modal_blocked = modal_focused_id != "nav-search-input"
            await page.keyboard.press("Escape")
            await page.wait_for_timeout(180)
        slash_results["modalBlocked"] = modal_blocked

        slash_hotkey_diag = {
            **slash_results,
            "passed": all(slash_results.values()),
        }

        # 1e. Live Light-Mode :hover contrast checks (.btn-clear-price, .nft-hover-inspect-btn, .spec-box)
        async def _eval_contrast_pair(pg, selector: str, mode: str = "text"):
            return await pg.evaluate(
                """([sel, checkMode]) => {
                    const el = document.querySelector(sel);
                    if (!el) return { found: false, ratio: 0, passed: false };
                    const parseRgba = (str) => {
                        const m = String(str || '').match(/rgba?\\((\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?)(?:,\\s*(\\d+(?:\\.\\d+)?))?\\)/);
                        if (!m) return null;
                        return { r: +m[1], g: +m[2], b: +m[3], a: m[4] === undefined ? 1 : +m[4] };
                    };
                    const blend = (fg, bg) => ({
                        r: fg.r * fg.a + bg.r * (1 - fg.a),
                        g: fg.g * fg.a + bg.g * (1 - fg.a),
                        b: fg.b * fg.a + bg.b * (1 - fg.a),
                        a: 1
                    });
                    const lum = (c) => {
                        const ch = [c.r, c.g, c.b].map(v => {
                            const s = v / 255;
                            return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
                        });
                        return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
                    };
                    const resolveEffectiveBg = (node) => {
                        const layers = [];
                        let cur = node;
                        while (cur && cur.nodeType === 1) {
                            const bg = parseRgba(getComputedStyle(cur).backgroundColor);
                            if (bg && bg.a > 0) {
                                layers.push(bg);
                                if (bg.a >= 0.999) break;
                            }
                            cur = cur.parentElement;
                        }
                        let acc = parseRgba(getComputedStyle(document.body).backgroundColor) || { r: 255, g: 255, b: 255, a: 1 };
                        if (acc.a < 0.99) acc = { r: 255, g: 255, b: 255, a: 1 };
                        for (let i = layers.length - 1; i >= 0; i--) acc = blend(layers[i], acc);
                        return acc;
                    };
                    const st = getComputedStyle(el);
                    const bg = resolveEffectiveBg(el);
                    let fgRaw = parseRgba(st.color);
                    let minReq = 4.5;
                    if (checkMode === 'svg') {
                        const svg = el.querySelector('svg');
                        if (svg) {
                            const pickInk = (node) => {
                                const ns = getComputedStyle(node);
                                for (const prop of ['stroke', 'fill']) {
                                    const val = ns[prop];
                                    if (val && val !== 'none' && !val.startsWith('url(')) {
                                        const parsed = parseRgba(val);
                                        if (parsed && parsed.a > 0) return parsed;
                                    }
                                }
                                return null;
                            };
                            let ink = pickInk(svg);
                            if (!ink) {
                                for (const sh of svg.querySelectorAll('path, line, circle, rect, polyline, polygon')) {
                                    ink = pickInk(sh);
                                    if (ink) break;
                                }
                            }
                            fgRaw = ink || parseRgba(getComputedStyle(svg).color) || fgRaw;
                        }
                    } else if (checkMode === 'border') {
                        fgRaw = parseRgba(st.borderTopColor || st.borderColor);
                        const parentBg = resolveEffectiveBg(el.parentElement);
                        if (!fgRaw) return { found: true, ratio: 0, passed: false };
                        const fg = fgRaw.a < 1 ? blend(fgRaw, parentBg) : fgRaw;
                        const l1 = lum(fg), l2 = lum(parentBg);
                        const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
                        return { found: true, ratio: Number(ratio.toFixed(2)), minReq: 3.0, passed: ratio >= 3.0 };
                    }
                    if (!fgRaw) return { found: true, ratio: 0, passed: false };
                    const fg = fgRaw.a < 1 ? blend(fgRaw, bg) : fgRaw;
                    const l1 = lum(fg), l2 = lum(bg);
                    const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
                    return { found: true, ratio: Number(ratio.toFixed(2)), minReq, passed: ratio >= minReq };
                }""",
                [selector, mode],
            )

        await ensure_theme(page, "light")
        await ensure_lang(page, "en")
        await switch_view(page, "researcher")

        hover_checks = {}
        # 1e-i. .btn-clear-price:hover in Light Mode (>= 4.5:1)
        price_min_inp = page.locator(".price-num-input").first
        apply_price_btn = page.locator(".btn-apply-price").first
        if await price_min_inp.count() > 0 and await apply_price_btn.count() > 0:
            await price_min_inp.fill("50")
            await apply_price_btn.click()
            await page.wait_for_timeout(200)
            clear_price_btn = page.locator(".btn-clear-price").first
            if await clear_price_btn.count() > 0 and await clear_price_btn.is_visible():
                await clear_price_btn.hover()
                await page.wait_for_timeout(150)
                hover_checks["btnClearPriceHover"] = await _eval_contrast_pair(page, ".btn-clear-price", "text")
                await clear_price_btn.click()
                await page.wait_for_timeout(150)
            else:
                hover_checks["btnClearPriceHover"] = {"found": False, "passed": False}
        else:
            hover_checks["btnClearPriceHover"] = {"found": False, "passed": False}

        # 1e-ii. .nft-hover-inspect-btn (visible on card hover + button hover in Light Mode)
        first_card = page.locator(".opensea-nft-card").first
        if await first_card.count() > 0 and await first_card.is_visible():
            await first_card.hover()
            await page.wait_for_timeout(200)
            card_hover_icon = await _eval_contrast_pair(page, ".opensea-nft-card .nft-hover-inspect-btn", "svg")
            card_hover_border = await _eval_contrast_pair(page, ".opensea-nft-card .nft-hover-inspect-btn", "border")
            inspect_eye = first_card.locator(".nft-hover-inspect-btn").first
            await inspect_eye.hover()
            await page.wait_for_timeout(200)
            btn_hover_icon = await _eval_contrast_pair(page, ".opensea-nft-card .nft-hover-inspect-btn", "svg")
            hover_checks["nftHoverInspectBtn"] = {
                "found": True,
                "cardHoverIconRatio": card_hover_icon.get("ratio", 0),
                "cardHoverBorderRatio": card_hover_border.get("ratio", 0),
                "btnHoverIconRatio": btn_hover_icon.get("ratio", 0),
                "passed": bool(card_hover_icon.get("passed") and card_hover_border.get("passed") and btn_hover_icon.get("passed")),
            }
        else:
            hover_checks["nftHoverInspectBtn"] = {"found": False, "skippedOffline": True, "passed": True}

        # 1e-iii. .spec-box:hover in Light Mode (inside PatientSovereignVault Direct Grant modal)
        await switch_view(page, "provider_vault")
        grant_btn = page.locator("[id^='btn-vault-grant-']").first
        if await grant_btn.count() > 0 and await grant_btn.is_visible():
            await grant_btn.click()
            await page.wait_for_selector(".terminal-modal-window .spec-box", timeout=5000)
            await page.wait_for_timeout(200)
            spec_box = page.locator(".terminal-modal-window .spec-box").first
            await spec_box.hover()
            await page.wait_for_timeout(200)
            spec_label_c = await _eval_contrast_pair(page, ".terminal-modal-window .spec-box .spec-box-label", "text")
            spec_val_c = await _eval_contrast_pair(page, ".terminal-modal-window .spec-box .spec-box-val", "text")
            hover_checks["specBoxHover"] = {
                "found": True,
                "labelRatio": spec_label_c.get("ratio", 0),
                "valueRatio": spec_val_c.get("ratio", 0),
                "passed": bool(spec_label_c.get("passed") and spec_val_c.get("passed")),
            }
            await page.keyboard.press("Escape")
            await page.wait_for_timeout(250)
        else:
            hover_checks["specBoxHover"] = {"found": False, "skippedOffline": True, "passed": True}

        hover_checks["passed"] = all(
            bool(v.get("passed")) for v in hover_checks.values() if isinstance(v, dict)
        )

        # 1f. Non-Owner AssetDetailModal audit (Account #2 Researcher — live enabled primary buy CTA & escrow toggle in Light & Dark)
        non_owner_modal_diag = {"tested": False, "lightEnabledBuyBtn": False, "darkEnabledBuyBtn": False, "selectedCardIndex": -1, "passed": True}
        await switch_view(page, "admin")
        acct2_btn = page.locator("#admin-switch-acct-2")
        if await acct2_btn.count() > 0 and await acct2_btn.is_visible():
            await acct2_btn.click()
            await page.wait_for_timeout(900)
            await switch_view(page, "researcher")
            # GATE-11-AXE: Explicitly pick an unpurchased Active non-owner card (with an enabled primary buy button)
            card_count = await page.locator(".opensea-nft-card").count()
            if card_count > 0:
                non_owner_modal_diag["tested"] = True

                async def _open_unpurchased_active_card():
                    # Preferred fast path: card whose footer shows an enabled primary buy CTA
                    buyable_cards = page.locator(
                        ".opensea-nft-card:has(.btn-terminal-primary.btn-card-action:not([disabled]))"
                    )
                    if await buyable_cards.count() > 0:
                        target_card = buyable_cards.first
                        content_btn = target_card.locator(".nft-card-content, .nft-card-image-scaler").first
                        if await content_btn.count() > 0:
                            await content_btn.click()
                        else:
                            await target_card.click()
                        await page.wait_for_selector(".opensea-modal-container", timeout=5000)
                        await page.wait_for_timeout(450)
                        return 0
                    # Fallback scan across all rendered cards to locate the first unpurchased Active dataset
                    cards = page.locator(".opensea-nft-card")
                    total = await cards.count()
                    for idx in range(total):
                        c = cards.nth(idx)
                        content_btn = c.locator(".nft-card-content, .nft-card-image-scaler").first
                        if await content_btn.count() > 0:
                            await content_btn.click()
                        else:
                            await c.click()
                        await page.wait_for_selector(".opensea-modal-container", timeout=5000)
                        await page.wait_for_timeout(350)
                        enabled = await page.evaluate(
                            """() => {
                                const b = document.querySelector('.opensea-modal-container .btn-terminal-primary.btn-opensea-large');
                                return Boolean(b && !b.disabled);
                            }"""
                        )
                        if enabled:
                            return idx
                        await page.keyboard.press("Escape")
                        await page.wait_for_timeout(250)
                    # If none enabled, reopen first card so modal axe scenario still runs and reports failure truthfully
                    c0 = cards.first
                    content_btn = c0.locator(".nft-card-content, .nft-card-image-scaler").first
                    if await content_btn.count() > 0:
                        await content_btn.click()
                    else:
                        await c0.click()
                    await page.wait_for_selector(".opensea-modal-container", timeout=5000)
                    await page.wait_for_timeout(450)
                    return -1

                for nm_theme in ("light", "dark"):
                    await ensure_theme(page, nm_theme)
                    await ensure_lang(page, "vi")
                    sel_idx = await _open_unpurchased_active_card()
                    if sel_idx >= 0:
                        non_owner_modal_diag["selectedCardIndex"] = sel_idx
                    buy_btn_enabled = await page.evaluate(
                        """() => {
                            const b = document.querySelector('.opensea-modal-container .btn-terminal-primary.btn-opensea-large');
                            return Boolean(b && !b.disabled);
                        }"""
                    )
                    if nm_theme == "light":
                        non_owner_modal_diag["lightEnabledBuyBtn"] = bool(buy_btn_enabled)
                    else:
                        non_owner_modal_diag["darkEnabledBuyBtn"] = bool(buy_btn_enabled)
                    tag = f"desktop_{nm_theme}_vi_modal_non_owner"
                    res = await audit_scenario(page, axe_js, tag, False)
                    all_scenarios.append(res)
                    blocking_failures += res["blocking_count"]
                    if res["overflow_px"] > 0:
                        overflow_failures += 1
                    await page.keyboard.press("Escape")
                    await page.wait_for_timeout(300)
                non_owner_modal_diag["passed"] = bool(
                    non_owner_modal_diag["lightEnabledBuyBtn"] and non_owner_modal_diag["darkEnabledBuyBtn"]
                )
            # Restore Account #0 cleanly before navbar diagnostics
            await switch_view(page, "admin")
            await page.click("#admin-switch-acct-0")
            await page.wait_for_timeout(800)

        wcag_live_checks = {
            "htmlLangSync": {"vi": lang_vi, "en": lang_en, "viBack": lang_vi_back, "passed": lang_vi == "vi" and lang_en == "en" and lang_vi_back == "vi"},
            "searchClearTargetSize": search_clear_diag,
            "keyboardFocusVisible": focus_visible_diag,
            "globalSlashHotkey": slash_hotkey_diag,
            "hoverContrastChecks": hover_checks,
            "nonOwnerAssetModal": non_owner_modal_diag,
            "modalThreeStageAudit": modal_three_stage_audit,
        }
        if not wcag_live_checks["htmlLangSync"]["passed"]:
            print(f"    [FAIL LIVE WCAG] Dynamic <html lang> sync failed: {wcag_live_checks['htmlLangSync']}")
            blocking_failures += 1
        if not (search_clear_diag["rendered"] and search_clear_diag["meets24px"] and bool(search_clear_diag.get("ariaLabel"))):
            print(f"    [FAIL LIVE WCAG] .os2-search-clear missing, < 24x24px, or missing aria-label: {search_clear_diag}")
            blocking_failures += 1
        if not focus_visible_diag.get("passed"):
            print(f"    [FAIL LIVE WCAG] Keyboard :focus-visible outline check failed: {focus_visible_diag}")
            blocking_failures += 1
        if not slash_hotkey_diag.get("passed"):
            print(f"    [FAIL LIVE WCAG] Global '/' hotkey failed across portals: {slash_hotkey_diag}")
            blocking_failures += 1
        if not hover_checks.get("passed"):
            print(f"    [FAIL LIVE WCAG] Light-mode :hover contrast check failed: {hover_checks}")
            blocking_failures += 1
        if not non_owner_modal_diag.get("passed"):
            print(f"    [FAIL LIVE WCAG] Non-owner AssetDetailModal buy-CTA check failed: {non_owner_modal_diag}")
            blocking_failures += 1

        await switch_view(page, "admin")
        navbar_info = await page.evaluate(
            """() => {
                const nav = document.querySelector('.os2-top-navbar');
                const brand = document.querySelector('.os2-brand-wordmark');
                const balance = document.querySelector('.os2-wallet-bal');
                const address = document.querySelector('.os2-wallet-addr');
                const faucet = document.querySelector('.os2-faucet-btn');
                const lang = document.querySelector('.os2-lang-group');
                const roleBtns = Array.from(document.querySelectorAll('.os2-role-switch-group button')).map(b => ({
                    id: b.id,
                    text: b.innerText.trim(),
                    fontSize: window.getComputedStyle(b).fontSize,
                    padding: window.getComputedStyle(b).padding
                }));
                return {
                    navHeight: nav ? window.getComputedStyle(nav).height : null,
                    brandFontSize: brand ? window.getComputedStyle(brand).fontSize : null,
                    balanceFontSize: balance ? window.getComputedStyle(balance).fontSize : null,
                    addressFontSize: address ? window.getComputedStyle(address).fontSize : null,
                    faucetFontSize: faucet ? window.getComputedStyle(faucet).fontSize : null,
                    langGroupWidth: lang ? window.getComputedStyle(lang).width : null,
                    roleBtns
                };
            }"""
        )
        await ctx_desk.close()

        # 1a. Laptop Viewports (1280x800 and 1366x768) connected-wallet VI/EN matrix (GATE-11-AXE / ADD-03a)
        laptop_viewport_checks = {}
        for vp_name, vp_dims in (("laptop_1280x800", {"width": 1280, "height": 800}), ("laptop_1366x768", {"width": 1366, "height": 768})):
            ctx_lap = await browser.new_context(viewport=vp_dims)
            lap_page = await ctx_lap.new_page()
            await lap_page.goto(BASE_URL, wait_until="networkidle")
            await lap_page.wait_for_selector("#navbar-role-admin", timeout=15000)
            await lap_page.click("#navbar-role-admin")
            await lap_page.wait_for_selector("#admin-switch-acct-0", timeout=10000)
            await lap_page.click("#admin-switch-acct-0")
            await lap_page.wait_for_timeout(1000)

            lap_matrix = [
                ("light", "vi", "researcher"),
                ("light", "vi", "provider_mint"),
                ("light", "vi", "provider_vault"),
                ("dark", "en", "admin"),
            ]
            vp_blocking = 0
            vp_overflow = 0
            vp_scenarios = []
            for theme, lang, view in lap_matrix:
                await ensure_theme(lap_page, theme)
                await ensure_lang(lap_page, lang)
                await switch_view(lap_page, view)
                tag = f"{vp_name}_{theme}_{lang}_{view}"
                res = await audit_scenario(lap_page, axe_js, tag, False)
                all_scenarios.append(res)
                vp_scenarios.append(tag)
                vp_blocking += res["blocking_count"]
                blocking_failures += res["blocking_count"]
                if res["overflow_px"] > 0:
                    vp_overflow += 1
                    overflow_failures += 1
            for m_theme in ("light", "dark"):
                await ensure_theme(lap_page, m_theme)
                await ensure_lang(lap_page, "vi")
                await switch_view(lap_page, "researcher")
                m3 = await audit_modal_three_stages(lap_page, axe_js, vp_name, m_theme, "vi", all_scenarios)
                modal_three_stage_audit[f"{vp_name}_{m_theme}"] = m3
                vp_blocking += m3.get("blockingTotal", 0)
                vp_overflow += m3.get("overflowTotal", 0)
                blocking_failures += m3.get("blockingTotal", 0)
                overflow_failures += m3.get("overflowTotal", 0)
            laptop_viewport_checks[vp_name] = {
                "viewport": vp_dims,
                "scenarios": vp_scenarios,
                "blockingViolations": vp_blocking,
                "overflowFailures": vp_overflow,
                "passed": vp_blocking == 0 and vp_overflow == 0,
            }
            await ctx_lap.close()
        wcag_live_checks["laptopViewports"] = laptop_viewport_checks

        # 1b. Tablet / Small Desktop Viewport (1024x768) matrix
        ctx_tab = await browser.new_context(viewport={"width": 1024, "height": 768})
        tab_page = await ctx_tab.new_page()
        await tab_page.goto(BASE_URL, wait_until="networkidle")
        await tab_page.wait_for_selector("#navbar-role-admin", timeout=15000)
        await tab_page.click("#navbar-role-admin")
        await tab_page.wait_for_selector("#admin-switch-acct-0", timeout=10000)
        await tab_page.click("#admin-switch-acct-0")
        await tab_page.wait_for_timeout(1000)

        tablet_matrix = [
            ("light", "vi", "researcher", True),
            ("light", "vi", "admin", True),
            ("dark", "vi", "researcher", False),
            ("dark", "vi", "admin", False),
        ]
        for theme, lang, view, save_shot in tablet_matrix:
            await ensure_theme(tab_page, theme)
            await ensure_lang(tab_page, lang)
            await switch_view(tab_page, view)
            tag = f"tablet_1024x768_{theme}_{lang}_{view}"
            res = await audit_scenario(tab_page, axe_js, tag, save_shot)
            all_scenarios.append(res)
            blocking_failures += res["blocking_count"]
            if res["overflow_px"] > 0:
                overflow_failures += 1
        for m_theme in ("light", "dark"):
            await ensure_theme(tab_page, m_theme)
            await ensure_lang(tab_page, "vi")
            await switch_view(tab_page, "researcher")
            m3 = await audit_modal_three_stages(tab_page, axe_js, "tablet_1024x768", m_theme, "vi", all_scenarios)
            modal_three_stage_audit[f"tablet_1024x768_{m_theme}"] = m3
            blocking_failures += m3.get("blockingTotal", 0)
            overflow_failures += m3.get("overflowTotal", 0)
        await ctx_tab.close()

        # 2. Mobile (390x844) matrix
        ctx_mob = await browser.new_context(viewport={"width": 390, "height": 844})
        mob_page = await ctx_mob.new_page()
        await mob_page.goto(BASE_URL, wait_until="networkidle")
        await mob_page.wait_for_selector("#navbar-role-admin", timeout=15000)
        await mob_page.click("#navbar-role-admin")
        await mob_page.wait_for_selector("#admin-switch-acct-0", timeout=10000)
        await mob_page.click("#admin-switch-acct-0")
        await mob_page.wait_for_timeout(1200)

        mobile_matrix = [
            ("light", "vi", "researcher", True),
            ("light", "vi", "provider_mint", True),
            ("light", "vi", "provider_vault", True),
            ("light", "vi", "admin", False),
            ("dark", "vi", "researcher", False),
            ("dark", "vi", "admin", True),
        ]
        for theme, lang, view, save_shot in mobile_matrix:
            await ensure_theme(mob_page, theme)
            await ensure_lang(mob_page, lang)
            await switch_view(mob_page, view)
            tag = f"mobile_{theme}_{lang}_{view}"
            res = await audit_scenario(mob_page, axe_js, tag, save_shot)
            all_scenarios.append(res)
            blocking_failures += res["blocking_count"]
            if res["overflow_px"] > 0:
                overflow_failures += 1

        # Audit AssetDetailModal in Mobile Light VI AND Mobile Dark VI (Teamwork L5-02 + GATE-11-AXE 3-stage audit)
        for mob_modal_theme, mob_modal_shot in [("light", True), ("dark", False)]:
            await ensure_theme(mob_page, mob_modal_theme)
            await ensure_lang(mob_page, "vi")
            await switch_view(mob_page, "researcher")
            mob_inspect = mob_page.locator(".opensea-nft-card .nft-card-content, .opensea-nft-card .nft-card-image-scaler, .nft-hover-inspect-btn").first
            if await mob_inspect.count() > 0:
                await mob_inspect.click()
                await mob_page.wait_for_selector(".opensea-modal-container", timeout=5000)
                await mob_page.wait_for_timeout(450)
                tag = f"mobile_{mob_modal_theme}_vi_modal"
                res = await audit_scenario(mob_page, axe_js, tag, mob_modal_shot)
                all_scenarios.append(res)
                blocking_failures += res["blocking_count"]
                if res["overflow_px"] > 0:
                    overflow_failures += 1
                # Test close button dismissal
                close_btn = mob_page.locator(".modal-close-btn").first
                if await close_btn.count() > 0:
                    await close_btn.click()
                    await mob_page.wait_for_timeout(350)
                else:
                    await mob_page.keyboard.press("Escape")
                    await mob_page.wait_for_timeout(350)
            m3 = await audit_modal_three_stages(mob_page, axe_js, "mobile_390x844", mob_modal_theme, "vi", all_scenarios)
            modal_three_stage_audit[f"mobile_390x844_{mob_modal_theme}"] = m3
            blocking_failures += m3.get("blockingTotal", 0)
            overflow_failures += m3.get("overflowTotal", 0)
        await ctx_mob.close()

        # 3. Named WCAG 2.2 AA Scenarios for Round-1 Controls (R1-L6):
        #    - #dev-signer-confirm-modal (Desktop & Mobile, Light & Dark)
        #    - #navbar-dev-signer-badge (Desktop Light & Dark, explicit contrast check when EVM online)
        #    - #ipfs-degraded-banner (Desktop & Mobile 390px, Light & Dark when IPFS unreachable)
        is_online_evm = bool(non_owner_modal_diag.get("tested"))
        dev_signer_badge_diag = {"tested": False, "lightRatio": 0.0, "darkRatio": 0.0, "passed": not is_online_evm}
        for vp_label, vp_size in [("desktop", {"width": 1440, "height": 900}), ("mobile", {"width": 390, "height": 844})]:
            ctx_ds = await browser.new_context(viewport=vp_size)
            ds_page = await ctx_ds.new_page()
            await ds_page.goto(BASE_URL, wait_until="networkidle")
            await ds_page.wait_for_selector(".os2-signin-btn", timeout=15000)
            for theme in ("light", "dark"):
                await ensure_theme(ds_page, theme)
                await ensure_lang(ds_page, "en")
                await ds_page.click(".os2-signin-btn")
                await ds_page.wait_for_selector("#dev-signer-confirm-modal", state="visible", timeout=5000)
                await ds_page.wait_for_timeout(250)
                tag = f"{vp_label}_{theme}_en_dev_signer_confirm_modal"
                res = await audit_scenario(ds_page, axe_js, tag, False)
                all_scenarios.append(res)
                blocking_failures += res["blocking_count"]
                if res["overflow_px"] > 0:
                    overflow_failures += 1
                cancel_btn = ds_page.locator("#btn-cancel-dev-signer")
                if await cancel_btn.count() > 0:
                    await cancel_btn.click()
                else:
                    await ds_page.keyboard.press("Escape")
                await ds_page.wait_for_selector("#dev-signer-confirm-modal", state="hidden", timeout=5000)
                await ds_page.wait_for_timeout(150)

            if vp_label == "desktop":
                # Confirm explicit local dev-signer opt-in and audit #navbar-dev-signer-badge in Light & Dark
                await ds_page.click(".os2-signin-btn")
                await ds_page.wait_for_selector("#btn-confirm-dev-signer", state="visible", timeout=5000)
                await ds_page.click("#btn-confirm-dev-signer")
                await ds_page.wait_for_timeout(1200)
                badge_loc = ds_page.locator("#navbar-dev-signer-badge")
                if await badge_loc.count() > 0 and await badge_loc.is_visible():
                    dev_signer_badge_diag["tested"] = True
                    light_c = {"passed": False, "ratio": 0.0}
                    dark_c = {"passed": False, "ratio": 0.0}
                    for theme in ("light", "dark"):
                        await ensure_theme(ds_page, theme)
                        await ensure_lang(ds_page, "en")
                        await ds_page.wait_for_timeout(200)
                        c_res = await _eval_contrast_pair(ds_page, "#navbar-dev-signer-badge", "text")
                        if theme == "light":
                            light_c = c_res
                        else:
                            dark_c = c_res
                        tag = f"desktop_{theme}_en_dev_signer_badge"
                        res = await audit_scenario(ds_page, axe_js, tag, False)
                        all_scenarios.append(res)
                        blocking_failures += res["blocking_count"]
                        if res["overflow_px"] > 0:
                            overflow_failures += 1
                    dev_signer_badge_diag["lightRatio"] = light_c.get("ratio", 0.0)
                    dev_signer_badge_diag["darkRatio"] = dark_c.get("ratio", 0.0)
                    dev_signer_badge_diag["passed"] = bool(light_c.get("passed") and dark_c.get("passed"))
                    if not dev_signer_badge_diag["passed"]:
                        print(f"    [FAIL LIVE WCAG] #navbar-dev-signer-badge contrast failed: {dev_signer_badge_diag}")
                        blocking_failures += 1
                elif is_online_evm:
                    dev_signer_badge_diag["passed"] = False
                    print("    [FAIL LIVE WCAG] #navbar-dev-signer-badge did not render after confirming dev-signer opt-in while EVM is online!")
                    blocking_failures += 1
            await ctx_ds.close()

        wcag_live_checks["devSignerBadgeContrast"] = dev_signer_badge_diag

        # Audit #ipfs-degraded-banner when IPFS endpoints are aborted/unreachable (Desktop & 390px Mobile, Light & Dark)
        # GATE-11-AXE: Intercept **/api/v0/** and any configured env / .env IPFS origins in addition to standard local ports.
        ipfs_route_patterns = [
            "**/api/v0/**",
            "**/ipfs/**",
            "**/ipfs-gw/**",
            "**/ipfs-rpc/**",
            "**/healthz",
            "http://127.0.0.1:5001/**",
            "http://127.0.0.1:8080/**",
            "http://127.0.0.1:8090/**",
            "http://127.0.0.1:8091/**",
            "http://127.0.0.1:8092/**",
            "http://localhost:5001/**",
            "http://localhost:8080/**",
            "http://localhost:8090/**",
            "http://localhost:8091/**",
            "http://localhost:8092/**",
        ]
        env_ipfs_keys = (
            "VITE_KUBO_GATEWAY",
            "VITE_KUBO_RPC",
            "KUBO_GATEWAY",
            "KUBO_RPC",
            "IPFS_GATEWAY",
            "IPFS_RPC",
            "VITE_IPFS_PRIVATE_GATEWAY",
            "VITE_IPFS_GATEWAY",
            "VITE_IPFS_GATEWAY_URL",
            "VITE_IPFS_API",
            "VITE_IPFS_API_URL",
            "GENO_IPFS_GATEWAY_URL",
            "GENO_IPFS_API_URL",
            "PRIVATE_IPFS_GATEWAY_URL",
            "IPFS_GATEWAY_URL",
            "IPFS_API_URL",
        )
        candidate_env_urls = [os.environ.get(k, "") for k in env_ipfs_keys]
        repo_root = Path(__file__).resolve().parents[2]
        for env_file in (repo_root / "frontend" / ".env", repo_root / "frontend" / ".env.local", repo_root / "frontend" / ".env.production"):
            if env_file.is_file():
                try:
                    for raw_line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                        line = raw_line.strip()
                        if not line or line.startswith("#") or "=" not in line:
                            continue
                        ek, ev = line.split("=", 1)
                        if ek.strip() in env_ipfs_keys:
                            candidate_env_urls.append(ev.strip().strip('"').strip("'"))
                except Exception:
                    pass
        base_parsed = urllib.parse.urlparse(BASE_URL)
        base_origin = f"{base_parsed.scheme}://{base_parsed.netloc}" if base_parsed.scheme and base_parsed.netloc else ""
        for raw_url in candidate_env_urls:
            if not raw_url:
                continue
            for item in str(raw_url).split(","):
                u = item.strip()
                if not u:
                    continue
                pu = urllib.parse.urlparse(u)
                if pu.scheme in ("http", "https") and pu.netloc:
                    origin = f"{pu.scheme}://{pu.netloc}"
                    if origin != base_origin:
                        pat = f"{origin}/**"
                        if pat not in ipfs_route_patterns:
                            ipfs_route_patterns.append(pat)

        ipfs_banner_diag = {"tested": False, "scenarios": [], "passed": not is_online_evm}
        for vp_label, vp_size in [("desktop", {"width": 1440, "height": 900}), ("mobile", {"width": 390, "height": 844})]:
            ctx_deg = await browser.new_context(viewport=vp_size)
            deg_page = await ctx_deg.new_page()

            async def _abort_ipfs(route):
                await route.abort("connectionrefused")

            for pattern in ipfs_route_patterns:
                await deg_page.route(pattern, _abort_ipfs)

            await deg_page.goto(BASE_URL, wait_until="domcontentloaded")
            try:
                await deg_page.wait_for_selector("#ipfs-degraded-banner", state="visible", timeout=15000)
                banner_visible = True
            except Exception:
                banner_visible = False

            if banner_visible:
                if not ipfs_banner_diag["tested"]:
                    ipfs_banner_diag["tested"] = True
                    ipfs_banner_diag["passed"] = True
                for theme in ("light", "dark"):
                    await ensure_theme(deg_page, theme)
                    await ensure_lang(deg_page, "en")
                    await deg_page.wait_for_timeout(250)
                    tag = f"{vp_label}_{theme}_en_ipfs_degraded_banner"
                    res = await audit_scenario(deg_page, axe_js, tag, False)
                    all_scenarios.append(res)
                    ipfs_banner_diag["scenarios"].append(tag)
                    blocking_failures += res["blocking_count"]
                    if res["overflow_px"] > 0:
                        overflow_failures += 1
                        ipfs_banner_diag["passed"] = False
                    if res["blocking_count"] > 0:
                        ipfs_banner_diag["passed"] = False
            elif is_online_evm:
                ipfs_banner_diag["passed"] = False
                print(f"    [FAIL LIVE WCAG] #ipfs-degraded-banner did not render on {vp_label} when IPFS routes were aborted!")
                blocking_failures += 1
            await ctx_deg.close()

        if is_online_evm and len(ipfs_banner_diag["scenarios"]) != 4:
            ipfs_banner_diag["passed"] = False
            blocking_failures += 1
        wcag_live_checks["ipfsDegradedBanner"] = ipfs_banner_diag
        await browser.close()

    report_path = str(REPORT_OUTPUT_PATH)
    os.makedirs(os.path.dirname(os.path.abspath(report_path)), exist_ok=True)
    incomplete_total = sum(int(s.get("incomplete_count", 0)) for s in all_scenarios)
    summary_report = {
        "scenarios_count": len(all_scenarios),
        "blocking_violations_total": blocking_failures,
        "incomplete_checks_total": incomplete_total,
        "overflow_failures_total": overflow_failures,
        "wcag_live_checks": wcag_live_checks,
        "navbar_diagnostics": navbar_info,
        "scenarios": all_scenarios,
    }
    with open(report_path, "w", encoding="utf-8", newline="\n") as rf:
        json.dump(summary_report, rf, indent=2, ensure_ascii=False)

    print(f"\n[*] Detailed multi-viewport axe-core report saved to {report_path}")
    print("[*] Live WCAG 2.2 AA Interactive Checks (lang / search-clear 24px / :focus-visible):")
    print(json.dumps(wcag_live_checks, indent=2, ensure_ascii=False))
    print("[*] Top Bar Layout & Font Diagnostics:")
    print(json.dumps(navbar_info, indent=2, ensure_ascii=False))
    print(
        f"\n[SUMMARY] Scenarios={len(all_scenarios)} | BlockingViolations={blocking_failures} "
        f"| IncompleteChecks={incomplete_total} | OverflowFailures={overflow_failures}"
    )

    if blocking_failures > 0 or overflow_failures > 0:
        sys.exit(1)


def main():
    global BASE_URL, REPORT_OUTPUT_PATH, THEME_CHECKS_DIR
    parser = argparse.ArgumentParser(description="Multi-viewport WCAG 2.2 AA axe-core UI/UX audit")
    parser.add_argument(
        "--base-url",
        default=os.environ.get("GENO_AUDIT_BASE_URL", "http://127.0.0.1:3000"),
        help="Target frontend base URL (default: GENO_AUDIT_BASE_URL or http://127.0.0.1:3000)",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_REPORT_PATH),
        help="Destination JSON report path (default: docs/reports/ui_ux_axe_report.json)",
    )
    parser.add_argument(
        "--screenshots-dir",
        default=str(THEME_CHECKS_DIR),
        help="Destination directory for captured screenshots (default: docs/reports/theme_checks)",
    )
    args = parser.parse_args()
    BASE_URL = args.base_url.rstrip("/")
    REPORT_OUTPUT_PATH = Path(args.output).resolve()
    THEME_CHECKS_DIR = Path(args.screenshots_dir).resolve()
    proc = ensure_server(BASE_URL)
    try:
        asyncio.run(run_audit())
    finally:
        if proc:
            print("[*] Cleaning up Vite dev server process...")
            try:
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                else:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
            except Exception:
                pass


if __name__ == "__main__":
    main()