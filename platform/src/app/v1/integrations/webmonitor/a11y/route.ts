import { NextResponse } from "next/server";
import { handleA11yScan } from "@/server/a11y/endpoint";
import { log } from "@/server/log";

const NO_STORE = { "Cache-Control": "no-store" };

/** Signed WebMonitor request for rendered accessibility checks (contrast, reflow, focus, keyboard) of up to two pages. */
export async function POST(req: Request) {
  const body = await req.text();
  if (body.length > 4096) return NextResponse.json({ error: { code: "too_large" } }, { status: 413, headers: NO_STORE });
  try {
    const r = await handleA11yScan({ timestamp: req.headers.get("x-webmonitor-timestamp"), signature: req.headers.get("x-webmonitor-signature") }, body);
    return NextResponse.json(r.body, { status: r.status, headers: NO_STORE });
  } catch (e) {
    log.error("webmonitor.a11y_error", { error: e instanceof Error ? e.message : String(e) });
    return NextResponse.json({ error: { code: "internal" } }, { status: 500, headers: NO_STORE });
  }
}
