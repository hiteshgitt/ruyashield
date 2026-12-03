import { sql } from "drizzle-orm";
import { z } from "zod";
import { db } from "../db/client";
import { log } from "../log";
import { webmonitorAdapter } from "../webmonitor/adapter";
import { renderedA11yScan } from "./browser";

// WebMonitor submits pages (POST, signed) and polls for the result (GET ?job=, signed over "job:<id>"). The background
// worker runs the browser, so a heavy page can never take the website process down or hit a proxy timeout.

const input = z.object({ urls: z.array(z.string().url().max(500).refine((u) => /^https?:\/\//i.test(u))).min(1).max(2) });
type Result = { status: number; body: Record<string, unknown> };
type Sig = { timestamp?: string | null; signature?: string | null };
const err = (status: number, code: string, detail?: string): Result => ({ status, body: { error: { code, ...(detail ? { detail } : {}) } } });

export async function submitA11yJob(h: Sig, body: string, now = new Date()): Promise<Result> {
  const auth = webmonitorAdapter().verifyHandoff(h, body, now.getTime());
  if (!auth.ok) return err(auth.status, auth.code);
  let urls: string[];
  try {
    const p = input.safeParse(JSON.parse(body));
    if (!p.success) return err(422, "invalid_request");
    urls = p.data.urls;
  } catch { return err(422, "invalid_request"); }
  const waiting = await db.execute<{ n: number }>(sql`SELECT count(*)::int AS n FROM a11y_jobs WHERE status IN ('queued','running')`);
  if (Number(waiting.rows[0]?.n ?? 0) >= 10) return err(429, "busy");
  const row = await db.execute<{ id: string }>(sql`INSERT INTO a11y_jobs (urls) VALUES (${JSON.stringify(urls)}::jsonb) RETURNING id`);
  return { status: 202, body: { job: row.rows[0].id } };
}

export async function a11yJobStatus(h: Sig, job: string, now = new Date()): Promise<Result> {
  const auth = webmonitorAdapter().verifyHandoff(h, `job:${job}`, now.getTime());
  if (!auth.ok) return err(auth.status, auth.code);
  if (!/^[0-9a-f-]{36}$/i.test(job)) return err(404, "not_found");
  const r = await db.execute<{ status: string; results: unknown; error: string | null }>(sql`SELECT status, results, error FROM a11y_jobs WHERE id = ${job}`);
  const j = r.rows[0];
  if (!j) return err(404, "not_found");
  if (j.status === "done") return { status: 200, body: { status: "done", results: j.results } };
  if (j.status === "failed") return { status: 200, body: { status: "failed", error: j.error } };
  return { status: 200, body: { status: j.status } };
}

/** Worker: runs the oldest queued job, if any. Stale running jobs fail; old jobs are purged. */
export async function runA11yJobs(): Promise<number> {
  await db.execute(sql`UPDATE a11y_jobs SET status = 'failed', error = 'the browser scan did not finish', updated_at = now() WHERE status = 'running' AND updated_at < now() - interval '5 minutes'`);
  await db.execute(sql`DELETE FROM a11y_jobs WHERE created_at < now() - interval '1 day'`);
  const claimed = await db.execute<{ id: string; urls: string[] }>(sql`
    UPDATE a11y_jobs SET status = 'running', updated_at = now()
    WHERE id = (SELECT id FROM a11y_jobs WHERE status = 'queued' ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
    RETURNING id, urls`);
  const job = claimed.rows[0];
  if (!job) return 0;
  try {
    const results = await renderedA11yScan(job.urls);
    await db.execute(sql`UPDATE a11y_jobs SET status = 'done', results = ${JSON.stringify(results)}::jsonb, updated_at = now() WHERE id = ${job.id}`);
  } catch (e) {
    const detail = e instanceof Error ? e.message.split("\n")[0].replace(/\/srv\/[^\s]*/g, "…").slice(0, 280) : "scan failed";
    log.warn("a11y.job_failed", { id: job.id, error: detail });
    await db.execute(sql`UPDATE a11y_jobs SET status = 'failed', error = ${detail}, updated_at = now() WHERE id = ${job.id}`);
  }
  return 1;
}
