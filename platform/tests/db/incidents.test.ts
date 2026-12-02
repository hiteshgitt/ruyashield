import { randomUUID } from "node:crypto";
import { eq, sql } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { db, withOrg } from "@/server/db/client";
import { assets, attackEvents, attackSources, incidents, users } from "@/server/db/schema";
import { createOrg } from "@/server/orgs/orgs";
import { loadPrincipal, type LoadedPrincipal } from "@/server/principal";
import { launchAssessment, runAssessment } from "@/server/assessments/assessments";
import type { CheckAdapter, CheckResult } from "@/server/assessments/checks";
import type { SessionInfo } from "@/server/auth/session";
import { correlate, getIncident, listIncidents, setIncidentStatus } from "@/server/incidents/incidents";

// Needs a migrated database reachable as the runtime role (ruya_app). Skipped otherwise. Stop the worker first.
const run = process.env.DATABASE_URL ? describe : describe.skip;

async function fixture() {
  const email = `t-${randomUUID()}@ruya-tests.invalid`;
  const [u] = await db.insert(users).values({ email, displayName: "Test", idpIssuer: "test", idpSubject: email }).returning();
  const user: SessionInfo = { idHash: "x", userId: u.id, email, displayName: "Test", activeOrgId: null, mfa: true, amr: ["mfa"], authTime: new Date() };
  const org = await createOrg(user, { name: `Inc ${randomUUID().slice(0, 8)}` });
  const ctx = (await loadPrincipal(user, org.id))!;
  const [asset] = await withOrg(org.id, (tx) => tx.insert(assets).values({
    orgId: org.id, host: `inc-${randomUUID().slice(0, 8)}.example.com`, displayName: "app", environment: "production", createdBy: user.userId, status: "verified",
  }).returning());
  return { user, ctx, asset, pro: { ...ctx, org: { ...ctx.org, plan: "pro" as const } } };
}
const stub = (id: string, result: CheckResult): CheckAdapter => ({ id, checkKey: id.split("@")[0], run: async () => result });
async function scan(ctx: LoadedPrincipal, assetId: string, headers: CheckResult) {
  const { assessment } = await launchAssessment(ctx, { assetId, idempotencyKey: `k-${randomUUID()}`, checkIds: ["dns.caa@1", "http.security_headers@1"] });
  const job = await withOrg(ctx.org.id, (tx) => tx.execute<{ payload: { assessmentId: string; token: string } }>(sql`SELECT payload FROM outbox WHERE business_key = ${`assessment:${assessment.id}:1`}`));
  const adapters = new Map([["dns.caa@1", stub("dns.caa@1", { status: "ok", findings: [], evidence: {} })], ["http.security_headers@1", stub("http.security_headers@1", headers)]]);
  await runAssessment(ctx.org.id, job.rows[0].payload, { adapters, minIntervalMs: 0 });
}
const high = (host: string): CheckResult => ({ status: "ok", evidence: {}, findings: [{ issueKey: "missing_csp", title: "No Content-Security-Policy", severity: "high", location: `https://${host}/`, evidence: {}, remediation: "Add a CSP." }] });

run("incidents (database)", () => {
  it("opens an incident for a high finding, attaches an attack spike, and resolves when the finding goes away", async () => {
    const { user, ctx, asset, pro } = await fixture();
    await scan(ctx, asset.id, high(asset.host));
    await withOrg(ctx.org.id, (tx) => correlate(tx, ctx.org.id));
    let rows = await withOrg(ctx.org.id, (tx) => tx.select().from(incidents).where(eq(incidents.assetId, asset.id)));
    expect(rows).toHaveLength(1);
    expect(rows[0].severity).toBe("high");
    expect(rows[0].findingIds).toHaveLength(1);

    // 150 attack events today: a spike that joins the same incident.
    const [src] = await withOrg(ctx.org.id, (tx) => tx.insert(attackSources).values({ orgId: ctx.org.id, assetId: asset.id, kind: "log_agent", name: "agent", createdBy: user.userId, status: "active", ingestTokenHash: randomUUID().replace(/-/g, "").repeat(2), ingestPrefix: "rsa_test" }).returning());
    const now = new Date();
    await withOrg(ctx.org.id, (tx) => tx.insert(attackEvents).values(Array.from({ length: 150 }, (_, i) => ({
      orgId: ctx.org.id, assetId: asset.id, sourceId: src.id, occurredAt: new Date(now.getTime() - i * 1000), ip: "203.0.113.9", action: "logged", attackType: "sqli", dedupeKey: `k${i}`,
    }))));
    const list = await listIncidents(pro);
    expect(list).toHaveLength(1);
    expect(list[0].attackEvents).toBe(150);
    expect(list[0].title).toContain("150 sqli events");
    const detail = await getIncident(pro, list[0].id);
    expect(detail.timeline.map((t) => t.kind)).toContain("attack");
    expect(detail.summary[0]).toContain("1 related finding");

    await setIncidentStatus(pro, list[0].id, "investigating", "Looking at the CSP");
    rows = await withOrg(ctx.org.id, (tx) => tx.select().from(incidents).where(eq(incidents.id, list[0].id)));
    expect(rows[0].status).toBe("investigating");

    // The finding stops appearing (stale after two clean runs) and attacks age out: the incident resolves itself.
    await scan(ctx, asset.id, { status: "ok", findings: [], evidence: {} });
    await scan(ctx, asset.id, { status: "ok", findings: [], evidence: {} });
    const later = new Date(Date.now() + 10 * 86_400_000); // the attacks are now outside the 7-day spike window
    await withOrg(ctx.org.id, (tx) => correlate(tx, ctx.org.id, later));
    rows = await withOrg(ctx.org.id, (tx) => tx.select().from(incidents).where(eq(incidents.id, list[0].id)));
    expect(rows[0].status).toBe("resolved");
    expect(rows[0].resolvedAt).not.toBeNull();
  });

  it("opens a high incident for a suspicious WordPress login on a verified host, and does not auto-resolve it", async () => {
    const { ctx, asset, pro } = await fixture();
    const host = asset.host;
    await db.execute(sql`INSERT INTO webmonitor_login_signals (host, id, at, kind, title, ip) VALUES (${host}, ${`s-${randomUUID().slice(0, 8)}`}, now(), 'suspicious_login', 'Suspicious login: admin signed in from 203.0.113.9 after 7 failed attempts', '203.0.113.9')`);
    await db.execute(sql`INSERT INTO webmonitor_login_days (host, day, failed) VALUES (${`www.${host}`}, current_date, 60)`);
    const list = await listIncidents(pro);
    expect(list).toHaveLength(1);
    expect(list[0].severity).toBe("high");
    expect(list[0].title).toContain("Suspicious login");
    expect(list[0].attackEvents).toBe(60);
    const detail = await getIncident(pro, list[0].id);
    expect(detail.summary[0]).toContain("WordPress reported");
    expect(detail.timeline.some((t) => t.text.startsWith("WordPress: Suspicious login"))).toBe(true);
    await withOrg(ctx.org.id, (tx) => correlate(tx, ctx.org.id, new Date(Date.now() + 10 * 86_400_000)));
    const rows = await withOrg(ctx.org.id, (tx) => tx.select().from(incidents).where(eq(incidents.id, list[0].id)));
    expect(rows[0].status).toBe("open"); // a person must close it
  });

  it("ignores login signals for hosts the organization has not verified", async () => {
    const { pro } = await fixture();
    await db.execute(sql`INSERT INTO webmonitor_login_signals (host, id, at, kind, title) VALUES (${`other-${randomUUID().slice(0, 8)}.example.com`}, 'x1', now(), 'admin_change', 'New administrator')`);
    expect(await listIncidents(pro)).toHaveLength(0);
  });

  it("does not open an incident for a single medium finding", async () => {
    const { ctx, asset } = await fixture();
    await scan(ctx, asset.id, { status: "ok", evidence: {}, findings: [{ issueKey: "missing_nosniff", title: "No nosniff", severity: "medium", location: `https://${asset.host}/`, evidence: {}, remediation: "x" }] });
    await withOrg(ctx.org.id, (tx) => correlate(tx, ctx.org.id));
    const rows = await withOrg(ctx.org.id, (tx) => tx.select().from(incidents).where(eq(incidents.assetId, asset.id)));
    expect(rows).toHaveLength(0);
  });
});
