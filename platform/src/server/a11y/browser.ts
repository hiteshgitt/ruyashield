import { existsSync, readdirSync, readFileSync, type Dirent } from "node:fs";
import { join } from "node:path";
import { createRequire } from "node:module";
import { chromium, type Browser, type Page } from "playwright-core";
import { resolvePublic } from "../net/egress";

/**
 * Rendered accessibility checks that HTML alone cannot answer, for WebMonitor's accessibility scan:
 *  - 1.4.3 Contrast (Minimum): axe-core's color-contrast rule on the rendered page.
 *  - 1.4.10 Reflow: the page at 320 CSS px wide must not need horizontal scrolling.
 *  - 2.4.7 Focus Visible: Tab through up to 40 elements; each focused element must look different from unfocused.
 *  - 2.1.1 Keyboard (partly): Tab must keep moving (no keyboard trap); how much of the page Tab reaches is reported.
 * Every request the browser makes is checked first: only http(s) to public addresses (no private, loopback or
 * metadata addresses), no downloads, no form submission. One scan at a time; at most 2 pages per request.
 */

export interface PageResult {
  url: string;
  error?: string;
  contrast?: { failures: number; examples: string[] };
  /** Every WCAG 2.0/2.1 A and AA axe-core rule that failed (contrast included above as well). */
  axe?: { id: string; impact: string | null; help: string; wcag: string[]; nodes: number; examples: string[] }[];
  reflow?: { ok: boolean; overflowPx: number };
  focus?: { checked: number; missing: number; examples: string[] };
  keyboard?: { trap: boolean; reached: number; focusable: number };
}

let axeSource: string | null = null;
function axe(): string {
  if (axeSource) return axeSource;
  const local = join(process.cwd(), "node_modules", "axe-core", "axe.min.js"); // the app's own copy (bundles move import.meta.url)
  axeSource = readFileSync(existsSync(local) ? local : createRequire(import.meta.url).resolve("axe-core/axe.min.js"), "utf8");
  return axeSource;
}
const BROWSERS_DIR = "/srv/ruyashield/ms-playwright";
/**
 * The browser to launch: A11Y_CHROMIUM_PATH, else the headless shell the deploy installed under BROWSERS_DIR (found by
 * name, so x64 and arm64 layouts both work), else Playwright's default. Playwright reads PLAYWRIGHT_BROWSERS_PATH when
 * it is first imported, so setting it later has no effect: the exact executable is passed instead.
 */
export function findExecutable(root = process.env.PLAYWRIGHT_BROWSERS_PATH || BROWSERS_DIR): string | undefined {
  if (process.env.A11Y_CHROMIUM_PATH) return process.env.A11Y_CHROMIUM_PATH;
  const walk = (dir: string, depth: number): string | undefined => {
    let entries: Dirent[];
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return undefined; }
    for (const e of entries) {
      const full = join(dir, e.name);
      if (e.isFile() && /^(headless_shell|chrome-headless-shell)$/.test(e.name)) return full;
      if (e.isDirectory() && depth > 0 && (depth < 3 || e.name.startsWith("chromium_headless_shell"))) { const f = walk(full, depth - 1); if (f) return f; }
    }
    return undefined;
  };
  return walk(root, 3);
}
let busy = false;
export const isBusy = () => busy;

async function guard(page: Page) {
  const ok = new Map<string, boolean>();
  await page.route("**/*", async (route) => {
    let u: URL;
    try { u = new URL(route.request().url()); } catch { return route.abort(); }
    if (u.protocol === "data:" || u.protocol === "blob:") return route.continue();
    if (u.protocol !== "http:" && u.protocol !== "https:") return route.abort();
    if (route.request().method() !== "GET") return route.abort();
    let allowed = ok.get(u.hostname);
    if (allowed === undefined) {
      try { await resolvePublic(u.hostname); allowed = true; } catch { allowed = false; }
      ok.set(u.hostname, allowed);
    }
    return allowed ? route.continue() : route.abort();
  });
}

// In-page code is passed as strings so bundlers cannot add helpers (e.g. __name) that do not exist in the page.
const AXE_JS = `(async () => {
  const res = await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] }, resultTypes: ["violations"] });
  const ex = (n) => (n.target.join(" ") + ": " + (n.failureSummary || "").split("\\n").slice(-1)[0]).slice(0, 160);
  return res.violations.map((v) => ({ id: v.id, impact: v.impact || null, help: v.help, wcag: v.tags.filter((t) => /^wcag\\d{3,4}$/.test(t)), nodes: v.nodes.length, examples: v.nodes.slice(0, 3).map(ex) }));
})()`;
const FOCUSABLE_JS = `[...document.querySelectorAll("a[href], button, input:not([type=hidden]), select, textarea, [tabindex]:not([tabindex='-1'])")]
  .filter((el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 && !el.hasAttribute("disabled"); }).length`;
const ACTIVE_JS = `(() => {
  const el = document.activeElement;
  if (!el || el === document.body) return null;
  const key = el.tagName + ":" + el.id + ":" + (el.getAttribute("href") || "") + ":" + (el.textContent || "").trim().slice(0, 30);
  const pick = (s) => [s.outlineStyle, s.outlineWidth, s.outlineColor, s.boxShadow, s.borderColor, s.backgroundColor, s.color, s.textDecorationLine].join("|");
  const focused = pick(getComputedStyle(el));
  el.blur();
  const blurred = pick(getComputedStyle(el));
  el.focus({ preventScroll: true });
  const s = getComputedStyle(el);
  const outline = s.outlineStyle !== "none" && parseFloat(s.outlineWidth) > 0;
  return { key, visible: outline || focused !== blurred, label: el.tagName.toLowerCase() + ' "' + (el.getAttribute("aria-label") || el.textContent || "").trim().slice(0, 40) + '"' };
})()`;
const OVERFLOW_JS = "Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth)";

async function axeRun(page: Page) {
  await page.addScriptTag({ content: axe() });
  const violations = (await page.evaluate(AXE_JS)) as NonNullable<PageResult["axe"]>;
  const c = violations.find((v) => v.id === "color-contrast");
  return { axe: violations, contrast: { failures: c?.nodes ?? 0, examples: c?.examples ?? [] } };
}

async function focusWalk(page: Page) {
  // Themes often fade focus styles in (transition: border-color .2s). Reading the style mid-transition would report
  // a visible focus as missing, so transitions and animations are switched off for this check.
  await page.addStyleTag({ content: "*, *::before, *::after { transition: none !important; animation: none !important; }" });
  const focusable = (await page.evaluate(FOCUSABLE_JS)) as number;
  const seen = new Set<string>();
  let missing = 0; let checked = 0; let same = 0; let last = ""; let trap = false;
  const examples: string[] = [];
  for (let i = 0; i < 40; i++) {
    await page.keyboard.press("Tab");
    const info = (await page.evaluate(ACTIVE_JS)) as { key: string; visible: boolean; label: string } | null;
    if (!info) continue;
    same = info.key === last ? same + 1 : 0;
    last = info.key;
    if (same >= 3) { trap = true; break; }
    if (seen.has(info.key)) continue;
    seen.add(info.key);
    checked++;
    if (!info.visible) { missing++; if (examples.length < 3) examples.push(info.label); }
  }
  return { focus: { checked, missing, examples }, keyboard: { trap, reached: seen.size, focusable } };
}

async function scanOne(browser: Browser, url: string): Promise<PageResult> {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, userAgent: "RuyaShield-A11y (+https://ruyashield.ruyalab.com)", acceptDownloads: false, javaScriptEnabled: true });
  try {
    const page = await ctx.newPage();
    await guard(page);
    const resp = await page.goto(url, { waitUntil: "load", timeout: 25_000 });
    if (!resp || resp.status() >= 400) return { url, error: `HTTP ${resp?.status() ?? "no response"}` };
    await page.waitForTimeout(800);
    const result: PageResult = { url: page.url(), ...(await axeRun(page)) };
    Object.assign(result, await focusWalk(page));
    await page.setViewportSize({ width: 320, height: 800 });
    await page.waitForTimeout(500);
    const overflow = (await page.evaluate(OVERFLOW_JS)) as number;
    result.reflow = { ok: overflow <= 5, overflowPx: overflow };
    return result;
  } catch (e) {
    return { url, error: e instanceof Error ? e.message.split("\n")[0].slice(0, 200) : "scan failed" };
  } finally {
    await ctx.close().catch(() => {});
  }
}

/** Scans up to two public pages. Throws "busy" when another scan is running. */
export async function renderedA11yScan(urls: string[]): Promise<PageResult[]> {
  if (busy) throw new Error("busy");
  busy = true;
  let browser: Browser | null = null;
  try {
    for (const u of urls) await resolvePublic(new URL(u).hostname);
    browser = await chromium.launch({ executablePath: findExecutable(), headless: true, args: ["--disable-dev-shm-usage", "--disable-gpu"] });
    const out: PageResult[] = [];
    for (const u of urls.slice(0, 2)) out.push(await scanOne(browser, u));
    return out;
  } finally {
    await browser?.close().catch(() => {});
    busy = false;
  }
}
