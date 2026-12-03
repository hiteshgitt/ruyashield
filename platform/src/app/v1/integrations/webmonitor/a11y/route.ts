import { NextResponse } from "next/server";
import { a11yJobStatus, submitA11yJob } from "@/server/a11y/endpoint";
import { log } from "@/server/log";

const NO_STORE = { "Cache-Control": "no-store" };
const sig = (req: Request) => ({ timestamp: req.headers.get("x-webmonitor-timestamp"), signature: req.headers.get("x-webmonitor-signature") });

/** Signed WebMonitor request for rendered accessibility checks: POST submits a job, GET ?job= polls it. */
export async function POST(req: Request) {
  const body = await req.text();
  if (body.length > 4096) return NextResponse.json({ error: { code: "too_large" } }, { status: 413, headers: NO_STORE });
  try {
    const r = await submitA11yJob(sig(req), body);
    return NextResponse.json(r.body, { status: r.status, headers: NO_STORE });
  } catch (e) {
    log.error("webmonitor.a11y_error", { error: e instanceof Error ? e.message : String(e) });
    return NextResponse.json({ error: { code: "internal" } }, { status: 500, headers: NO_STORE });
  }
}

export async function GET(req: Request) {
  try {
    const r = await a11yJobStatus(sig(req), new URL(req.url).searchParams.get("job") ?? "");
    return NextResponse.json(r.body, { status: r.status, headers: NO_STORE });
  } catch (e) {
    log.error("webmonitor.a11y_status_error", { error: e instanceof Error ? e.message : String(e) });
    return NextResponse.json({ error: { code: "internal" } }, { status: 500, headers: NO_STORE });
  }
}
