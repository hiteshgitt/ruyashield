import { and, desc, eq, gte, inArray, sql } from "drizzle-orm";
import { playbookFor } from "./playbook";
import { withOrg, type Tx } from "../db/client";
import { assets, attackEvents, findings, incidents, type IncidentStatus, type Severity } from "../db/schema";
import { audit } from "../audit/audit";
import { AppError } from "../errors";
import { assertPro, authorize, decide, type OrgFlags, type Principal } from "../policy/policy";
import { OPEN_STATUSES } from "../findings/lifecycle";
import { findingCvss } from "../assessments/ratings";
import { owaspOf } from "../assessments/owasp";

export type Ctx = { principal: Principal; org: OrgFlags & { id: string } };

export const WINDOW_MS = 48 * 3600_000;
export const SPIKE_EVENTS = 100; // attack events on one asset in one UTC day that count as a spike
export const LOGIN_SPIKE = 50;   // failed WordPress logins on one site in one UTC day that count as a spike
const RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const INCLUDED: Severity[] = ["medium", "high", "critical"];

export interface Item { kind: "finding" | "attack" | "signal"; assetId: string; at: Date; severity: Severity; id: string; title: string; events?: number; attackType?: string }
export interface Active { id: string | null; assetId: string; lastActivityAt: Date; itemIds: Set<string> }

/**
 * Incremental grouping. Each new item joins its asset's active incident when it arrived within WINDOW_MS of that
 * incident's last activity, otherwise it starts a new one. Items already in an incident are skipped. Pure.
 * Returns, per incident (existing ones keep their id), the items to add.
 */
export function assign(active: Active[], items: Item[]): { incident: Active; added: Item[] }[] {
  const out = new Map<Active, Item[]>();
  const byAsset = new Map<string, Active[]>();
  for (const a of active) { if (!byAsset.has(a.assetId)) byAsset.set(a.assetId, []); byAsset.get(a.assetId)!.push(a); }
  for (const it of [...items].sort((x, y) => x.at.getTime() - y.at.getTime())) {
    const list = byAsset.get(it.assetId) ?? [];
    if (list.some((a) => a.itemIds.has(it.id))) continue;
    let target = list.filter((a) => Math.abs(it.at.getTime() - a.lastActivityAt.getTime()) <= WINDOW_MS).sort((x, y) => y.lastActivityAt.getTime() - x.lastActivityAt.getTime())[0];
    if (!target) { target = { id: null, assetId: it.assetId, lastActivityAt: it.at, itemIds: new Set() }; list.push(target); byAsset.set(it.assetId, list); }
    target.itemIds.add(it.id);
    if (it.at > target.lastActivityAt) target.lastActivityAt = it.at;
    out.set(target, [...(out.get(target) ?? []), it]);
  }
  return [...out].map(([incident, added]) => ({ incident, added }));
}

/** Whether a new group deserves an incident: something high or critical, three or more findings, or an attack spike. Pure. */
export const worthOpening = (items: Item[]) => items.some((i) => i.kind === "attack" || i.kind === "signal" || RANK[i.severity] >= RANK.high) || items.filter((i) => i.kind === "finding").length >= 3;

export function titleFor(host: string, findingsIn: { title: string; severity: Severity }[], attackEventsN: number, topType: string | null, signalTitles: string[] = []): string {
  const top = [...findingsIn].sort((a, b) => RANK[b.severity] - RANK[a.severity])[0];
  const parts: string[] = [];
  if (signalTitles.length) parts.push(signalTitles[0].slice(0, 120));
  if (findingsIn.length) parts.push(`${findingsIn.length} finding${findingsIn.length === 1 ? "" : "s"}${top ? ` (${top.title.slice(0, 90)})` : ""}`);
  if (attackEventsN) parts.push(`${attackEventsN} ${topType ?? "attack"} events`);
  return `${host}: ${parts.join(" and ")}`.slice(0, 240);
}

const spikeSeverity = (events: number): Severity => (events >= 1000 ? "high" : "medium");

/** Brings incidents up to date for the org: new findings and attack spikes are grouped, finished incidents resolve. */
export async function correlate(tx: Tx, orgId: string, now = new Date()): Promise<void> {
  const since = new Date(now.getTime() - 7 * 86_400_000);
  const open = await tx.select({ id: findings.id, assetId: findings.assetId, severity: findings.severity, firstSeen: findings.firstSeen, title: findings.title })
    .from(findings).where(and(eq(findings.orgId, orgId), inArray(findings.status, [...OPEN_STATUSES]), inArray(findings.severity, INCLUDED)));
  const days = await tx.execute<{ asset_id: string; day: string; events: number; top_type: string }>(sql`
    SELECT asset_id, to_char(date_trunc('day', occurred_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day, count(*)::int AS events,
      mode() WITHIN GROUP (ORDER BY attack_type) AS top_type
    FROM ${attackEvents} WHERE org_id = ${orgId} AND occurred_at >= ${since}
    GROUP BY asset_id, day HAVING count(*) >= ${SPIKE_EVENTS}`);
  // WordPress login signals and failed-login days from WebMonitor, for verified assets only (matched by host, with or
  // without "www.").
  const verified = await tx.select({ id: assets.id, host: assets.host }).from(assets).where(and(eq(assets.orgId, orgId), eq(assets.status, "verified")));
  const assetByHost = new Map<string, string>();
  for (const a of verified) { const bare = a.host.replace(/^www\./, ""); assetByHost.set(bare, a.id); assetByHost.set(`www.${bare}`, a.id); }
  const hostList = [...assetByHost.keys()];
  const signals = hostList.length ? (await tx.execute<{ host: string; id: string; at: Date; kind: string; title: string }>(sql`
    SELECT host, id, at, kind, title FROM webmonitor_login_signals WHERE host IN (${sql.join(hostList.map((h) => sql`${h}`), sql`, `)}) AND at >= ${since}`)).rows : [];
  const loginDays = hostList.length ? (await tx.execute<{ host: string; day: string; failed: number }>(sql`
    SELECT host, to_char(day, 'YYYY-MM-DD') AS day, failed FROM webmonitor_login_days WHERE host IN (${sql.join(hostList.map((h) => sql`${h}`), sql`, `)}) AND day >= ${since}::date AND failed >= ${LOGIN_SPIKE}`)).rows : [];
  const items: Item[] = [
    ...signals.map((s) => ({ kind: "signal" as const, assetId: assetByHost.get(s.host)!, at: new Date(s.at), severity: (s.kind === "bruteforce" ? "medium" : "high") as Severity, id: `wm:${s.id}`, title: s.title })),
    ...loginDays.map((d) => ({ kind: "attack" as const, assetId: assetByHost.get(d.host)!, at: new Date(`${d.day}T12:00:00Z`), severity: (Number(d.failed) >= 500 ? "high" : "medium") as Severity, id: `login:${d.day}`, title: `${d.failed} failed WordPress logins`, events: Number(d.failed), attackType: "wordpress login failures" })),
    ...open.map((f) => ({ kind: "finding" as const, assetId: f.assetId, at: f.firstSeen, severity: f.severity, id: f.id, title: f.title })),
    ...days.rows.map((d) => ({ kind: "attack" as const, assetId: d.asset_id, at: new Date(`${d.day}T12:00:00Z`), severity: spikeSeverity(Number(d.events)), id: `attack:${d.day}`, title: `${d.events} ${d.top_type} events`, events: Number(d.events), attackType: d.top_type })),
  ];
  const current = await tx.select().from(incidents).where(and(eq(incidents.orgId, orgId), sql`(${incidents.status} <> 'resolved' OR ${incidents.lastActivityAt} >= ${new Date(now.getTime() - WINDOW_MS)})`));
  const active: Active[] = current.map((i) => ({ id: i.id, assetId: i.assetId, lastActivityAt: i.lastActivityAt, itemIds: new Set([...i.findingIds, ...i.attackDays.map((d) => `attack:${d}`), ...i.signalIds]) }));
  const hosts = new Map((await tx.select({ id: assets.id, host: assets.host }).from(assets).where(eq(assets.orgId, orgId))).map((a) => [a.id, a.host]));
  const findingTitle = new Map(open.map((f) => [f.id, { title: f.title, severity: f.severity }]));

  for (const { incident, added } of assign(active, items)) {
    const row = incident.id ? current.find((c) => c.id === incident.id)! : null;
    const allFindings = [...new Set([...(row?.findingIds ?? []), ...added.filter((a) => a.kind === "finding").map((a) => a.id)])];
    const attacksAdded = added.filter((a) => a.kind === "attack");
    const attackDays = [...new Set([...(row?.attackDays ?? []), ...attacksAdded.filter((a) => a.id.startsWith("attack:")).map((a) => a.id.slice(7))])];
    const signalIds = [...new Set([...(row?.signalIds ?? []), ...added.filter((a) => a.kind === "signal" || a.id.startsWith("login:")).map((a) => a.id)])];
    const signalTitles = added.filter((a) => a.kind === "signal").map((a) => a.title);
    const attackN = (row?.attackEvents ?? 0) + attacksAdded.reduce((n, a) => n + (a.events ?? 0), 0);
    const types = [...new Set([...(row?.attackTypes ?? []), ...attacksAdded.map((a) => a.attackType!).filter(Boolean)])].slice(0, 8);
    const sev = [row?.severity, ...added.map((a) => a.severity)].filter(Boolean).reduce((m, s) => (RANK[s as Severity] > RANK[m as Severity] ? s : m), "info") as Severity;
    const known = allFindings.map((id) => findingTitle.get(id)).filter(Boolean) as { title: string; severity: Severity }[];
    const title = row && !signalTitles.length && row.signalIds.some((x) => x.startsWith("wm:")) && !known.length ? row.title : titleFor(hosts.get(incident.assetId) ?? "asset", known, attackN, types[0] ?? null, signalTitles);
    if (row) {
      await tx.update(incidents).set({
        findingIds: allFindings, attackDays, signalIds, attackEvents: attackN, attackTypes: types, severity: sev, title, lastActivityAt: incident.lastActivityAt,
        ...(row.status === "resolved" ? { status: "open" as const, resolvedAt: null, statusChangedBy: null } : {}),
      }).where(eq(incidents.id, row.id));
    } else if (worthOpening(added)) {
      await tx.insert(incidents).values({
        orgId, assetId: incident.assetId, title, severity: sev, openedAt: added[0].at, lastActivityAt: incident.lastActivityAt,
        findingIds: allFindings, attackDays, signalIds, attackEvents: attackN, attackTypes: types,
      });
    }
  }
  // Resolve incidents whose findings are all closed and whose last attack spike is older than the window.
  const openIds = new Set(open.map((f) => f.id));
  const spikeDays = new Set(days.rows.map((d) => `${d.asset_id}:${d.day}`));
  const recentLoginDays = new Set(loginDays.map((d) => `${assetByHost.get(d.host)}:login:${d.day}`));
  for (const i of current) {
    if (i.status === "resolved") continue;
    // A suspicious login, new administrator or brute-force signal needs a person to close the incident.
    if (i.signalIds.some((x) => x.startsWith("wm:"))) continue;
    if (i.signalIds.some((x) => recentLoginDays.has(`${i.assetId}:${x}`) && now.getTime() - Date.parse(`${x.slice(6)}T23:59:59Z`) < WINDOW_MS)) continue;
    const stillOpen = i.findingIds.some((id) => openIds.has(id));
    const recentAttack = i.attackDays.some((d) => spikeDays.has(`${i.assetId}:${d}`) && now.getTime() - Date.parse(`${d}T23:59:59Z`) < WINDOW_MS);
    if (!stillOpen && !recentAttack) await tx.update(incidents).set({ status: "resolved", resolvedAt: now, statusChangedBy: null }).where(eq(incidents.id, i.id));
  }
}

async function viewGate(c: Ctx) {
  assertPro(c.org);
  const p = c.principal;
  if (!decide(p, "dashboard.view", { type: "org", ownerId: p.userId }, c.org).allow) throw new AppError(403, "forbidden", "You cannot view incidents.");
  await authorize(p, "dashboard.view", { type: "org", id: c.org.id, ownerId: p.userId }, c.org);
}

export interface IncidentListItem { id: string; title: string; severity: Severity; status: IncidentStatus; host: string; openedAt: Date; lastActivityAt: Date; resolvedAt: Date | null; findings: number; attackEvents: number }

export async function listIncidents(c: Ctx, now = new Date()): Promise<IncidentListItem[]> {
  await viewGate(c);
  return withOrg(c.org.id, async (tx) => {
    await correlate(tx, c.org.id, now);
    const rows = await tx.select({ i: incidents, host: assets.host }).from(incidents).innerJoin(assets, eq(assets.id, incidents.assetId))
      .where(eq(incidents.orgId, c.org.id)).orderBy(sql`CASE ${incidents.status} WHEN 'resolved' THEN 1 ELSE 0 END`, desc(incidents.lastActivityAt)).limit(200);
    return rows.map(({ i, host }) => ({ id: i.id, title: i.title, severity: i.severity, status: i.status, host, openedAt: i.openedAt, lastActivityAt: i.lastActivityAt, resolvedAt: i.resolvedAt, findings: i.findingIds.length, attackEvents: i.attackEvents }));
  });
}

export interface TimelineEntry { at: Date; kind: "finding" | "attack" | "opened" | "resolved"; text: string; severity?: Severity; href?: string; open?: boolean }

export async function getIncident(c: Ctx, id: string) {
  await viewGate(c);
  if (!/^[0-9a-f-]{36}$/i.test(id)) throw new AppError(404, "not_found", "Incident not found.");
  return withOrg(c.org.id, async (tx) => {
    const row = (await tx.select({ i: incidents, host: assets.host }).from(incidents).innerJoin(assets, eq(assets.id, incidents.assetId)).where(eq(incidents.id, id)))[0];
    if (!row) throw new AppError(404, "not_found", "Incident not found.");
    const fs = row.i.findingIds.length ? await tx.select().from(findings).where(inArray(findings.id, row.i.findingIds)) : [];
    const sigIds = row.i.signalIds.filter((x) => x.startsWith("wm:")).map((x) => x.slice(3));
    const bare = row.host.replace(/^www\./, "");
    const sigRows = sigIds.length ? (await tx.execute<{ at: Date; title: string; kind: string }>(sql`
      SELECT at, title, kind FROM webmonitor_login_signals WHERE host IN (${bare}, ${`www.${bare}`}) AND id IN (${sql.join(sigIds.map((x) => sql`${x}`), sql`, `)}) ORDER BY at`)).rows : [];
    const list = fs.map((f) => ({ id: f.id, title: f.title, severity: f.severity, status: f.status, firstSeen: f.firstSeen, open: (OPEN_STATUSES as readonly string[]).includes(f.status), cvss: findingCvss(f), owasp: owaspOf(f.checkKey, f.issueKey), remediation: f.remediation, checkKey: f.checkKey, issueKey: f.issueKey }))
      .sort((a, b) => RANK[b.severity] - RANK[a.severity]);
    const timeline: TimelineEntry[] = [
      { at: row.i.openedAt, kind: "opened" as const, text: "Incident opened" },
      ...list.map((f) => ({ at: f.firstSeen, kind: "finding" as const, text: f.title, severity: f.severity, href: `/findings/${f.id}`, open: f.open })),
      ...row.i.attackDays.map((d) => ({ at: new Date(`${d}T12:00:00Z`), kind: "attack" as const, text: `Attack spike on ${d}` })),
      ...sigRows.map((s) => ({ at: new Date(s.at), kind: "attack" as const, text: `WordPress: ${s.title}` })),
      ...row.i.signalIds.filter((x) => x.startsWith("login:")).map((x) => ({ at: new Date(`${x.slice(6)}T12:00:00Z`), kind: "attack" as const, text: `Many failed WordPress logins on ${x.slice(6)}` })),
      ...(row.i.resolvedAt ? [{ at: row.i.resolvedAt, kind: "resolved" as const, text: row.i.statusChangedBy ? "Resolved" : "Resolved automatically: findings closed and attacks stopped" }] : []),
    ].sort((a, b) => a.at.getTime() - b.at.getTime());
    const summary = summaryOf(row.host, list, row.i.attackEvents, row.i.attackTypes);
    if (sigRows.length) summary.unshift(`WordPress reported: ${sigRows.map((s) => s.title).slice(0, 3).join("; ")}. Check the account and the site's administrators, then mark this incident resolved yourself.`);
    const playbook = playbookFor({ signalKinds: sigRows.map((s) => s.kind), loginSpike: row.i.signalIds.some((x) => x.startsWith("login:")), attackEvents: row.i.attackEvents, attackTypes: row.i.attackTypes, findings: list });
    return { incident: { ...row.i, host: row.host }, findings: list, timeline, summary, playbook };
  });
}

/** A plain-language summary built from the data (deterministic; the AI incident summary needs its own released prompt). Pure. */
export function summaryOf(host: string, list: { title: string; severity: Severity; open: boolean; cvss: { score: number | null }; owasp: { id: string; name: string } }[], attackN: number, types: string[]): string[] {
  const out: string[] = [];
  const openList = list.filter((f) => f.open);
  if (list.length) {
    const cats = [...new Set(list.map((f) => `${f.owasp.id} ${f.owasp.name}`))].slice(0, 3);
    const worst = Math.max(...list.map((f) => f.cvss.score ?? 0));
    out.push(`${list.length} related finding${list.length === 1 ? "" : "s"} on ${host} (${openList.length} still open), highest CVSS ${worst.toFixed(1)}, in ${cats.join(", ")}.`);
  }
  if (attackN) out.push(`${attackN} attack events were recorded during the incident${types.length ? `, mostly ${types.slice(0, 3).join(", ")}` : ""}.`);
  const next = openList[0];
  if (next) out.push(`Start with "${next.title}" (${next.severity}); its finding page has the fix steps and a re-test.`);
  else if (list.length) out.push("All findings in this incident are closed.");
  return out;
}

export async function setIncidentStatus(c: Ctx, id: string, status: IncidentStatus, note: string | null) {
  assertPro(c.org);
  if (!["open", "investigating", "resolved"].includes(status)) throw new AppError(422, "invalid_status", "Unknown status.");
  return withOrg(c.org.id, async (tx) => {
    const row = (await tx.select().from(incidents).where(eq(incidents.id, id)))[0];
    if (!row) throw new AppError(404, "not_found", "Incident not found.");
    await authorize(c.principal, "finding.triage", { type: "org", id: c.org.id, ownerId: c.principal.userId }, c.org);
    await tx.update(incidents).set({ status, note: note?.slice(0, 2000) ?? row.note, statusChangedBy: c.principal.userId, resolvedAt: status === "resolved" ? new Date() : null }).where(eq(incidents.id, id));
    await audit(tx, { actor: { type: "user", id: c.principal.userId, ip: c.principal.ip }, action: `incident.${status}`, target: { type: "incident", id }, details: { from: row.status, note: note ? note.slice(0, 200) : null } });
  });
}
