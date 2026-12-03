import { z } from "zod";
import { webmonitorAdapter } from "../webmonitor/adapter";
import { isBusy, renderedA11yScan, type PageResult } from "./browser";

const input = z.object({ urls: z.array(z.string().url().max(500).refine((u) => /^https?:\/\//i.test(u))).min(1).max(2) });
type Result = { status: number; body: Record<string, unknown> };

/** Signed WebMonitor request: render up to two public pages and return contrast, reflow, focus and keyboard results. */
export async function handleA11yScan(h: { timestamp?: string | null; signature?: string | null }, body: string, now = new Date()): Promise<Result> {
  const auth = webmonitorAdapter().verifyHandoff(h, body, now.getTime());
  if (!auth.ok) return { status: auth.status, body: { error: { code: auth.code } } };
  let urls: string[];
  try {
    const p = input.safeParse(JSON.parse(body));
    if (!p.success) return { status: 422, body: { error: { code: "invalid_request" } } };
    urls = p.data.urls;
  } catch { return { status: 422, body: { error: { code: "invalid_request" } } }; }
  if (isBusy()) return { status: 429, body: { error: { code: "busy" } } };
  let timer: NodeJS.Timeout | undefined;
  try {
    const results: PageResult[] = await Promise.race([
      renderedA11yScan(urls),
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("timeout")), 150_000); }),
    ]);
    return { status: 200, body: { results } };
  } catch (e) {
    const code = e instanceof Error && ["busy", "timeout"].includes(e.message) ? e.message : "scan_failed";
    // The first line of the error (e.g. "Executable doesn't exist at …") tells the customer why the browser check did not run.
    const detail = e instanceof Error ? e.message.split("\n")[0].replace(/\/srv\/[^\s]*/g, "…").slice(0, 160) : null;
    return { status: code === "busy" ? 429 : 502, body: { error: { code, detail } } };
  } finally {
    clearTimeout(timer);
  }
}
