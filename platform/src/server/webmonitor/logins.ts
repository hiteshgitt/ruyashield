import { sql } from "drizzle-orm";
import { z } from "zod";
import { db } from "../db/client";
import { parseHost } from "../assets/host";
import { isAppError } from "../errors";
import { webmonitorAdapter } from "./adapter";

// WordPress login signals from WebMonitor (failed logins per day, brute force, suspicious logins, new admins), signed
// like file reports and stored by host. Incidents use them only for assets the organization verified.

export const MAX_LOGIN_REPORT_BYTES = 64 * 1024;
const KEEP_DAYS = 30;

const signal = z.object({
  id: z.string().regex(/^[\w:.-]{1,60}$/),
  at: z.iso.datetime({ offset: true }),
  kind: z.enum(["bruteforce", "suspicious_login", "admin_change"]),
  title: z.string().min(1).max(240),
  ip: z.string().max(45).nullable().optional(),
});
export const loginReportSchema = z.object({
  host: z.string().min(1).max(300),
  observedAt: z.iso.datetime({ offset: true }),
  failedByDay: z.record(z.string().regex(/^\d{4}-\d{2}-\d{2}$/), z.number().int().min(0).max(10_000_000)).default({}),
  signals: z.array(signal).max(100).default([]),
});

type Result = { status: number; body: Record<string, unknown> };
const err = (status: number, code: string): Result => ({ status, body: { error: { code } } });

export async function receiveLoginReport(h: { timestamp?: string | null; signature?: string | null }, body: string, now = new Date()): Promise<Result> {
  const auth = webmonitorAdapter().verifyHandoff(h, body, now.getTime());
  if (!auth.ok) return err(auth.status, auth.code);
  let r: z.infer<typeof loginReportSchema>;
  let host: string;
  try {
    const parsed = loginReportSchema.safeParse(JSON.parse(body));
    if (!parsed.success) return err(422, "invalid_report");
    r = parsed.data;
    host = parseHost(r.host);
  } catch (e) {
    return err(422, isAppError(e) ? "invalid_host" : "invalid_report");
  }
  const future = now.getTime() + 5 * 60_000;
  for (const s of r.signals) {
    const at = new Date(s.at);
    if (at.getTime() > future) continue;
    await db.execute(sql`INSERT INTO webmonitor_login_signals (host, id, at, kind, title, ip) VALUES (${host}, ${s.id}, ${at}, ${s.kind}, ${s.title}, ${s.ip ?? null})
      ON CONFLICT (host, id) DO NOTHING`);
  }
  for (const [day, failed] of Object.entries(r.failedByDay)) {
    await db.execute(sql`INSERT INTO webmonitor_login_days (host, day, failed) VALUES (${host}, ${day}::date, ${failed})
      ON CONFLICT (host, day) DO UPDATE SET failed = GREATEST(webmonitor_login_days.failed, excluded.failed)`);
  }
  const cutoff = new Date(now.getTime() - KEEP_DAYS * 86_400_000);
  await db.execute(sql`DELETE FROM webmonitor_login_signals WHERE host = ${host} AND at < ${cutoff}`);
  await db.execute(sql`DELETE FROM webmonitor_login_days WHERE host = ${host} AND day < ${cutoff}::date`);
  return { status: 202, body: { status: "received", host, signals: r.signals.length, days: Object.keys(r.failedByDay).length } };
}
