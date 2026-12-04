/**
 * "What to do": response steps for an incident, chosen from what it contains (WordPress login signals, attack spikes,
 * open findings by OWASP category). Fixed, reviewed text: nothing is generated, so nothing can be made up. Pure.
 */

export interface PlaybookInput {
  signalKinds: string[];            // webmonitor_login_signals.kind: bruteforce | suspicious_login | admin_change
  loginSpike: boolean;              // a day with many failed WordPress logins
  attackEvents: number;             // attack events from the RuyaShield agent / WAF feed
  attackTypes: string[];
  findings: { open: boolean; severity: string; owasp: { id: string }; checkKey?: string; issueKey?: string | null; title: string }[];
}
export interface Play { id: string; title: string; urgent?: boolean; steps: string[] }

const SEVERE = new Set(["critical", "high"]);

export function playbookFor(x: PlaybookInput): Play[] {
  const out: Play[] = [];
  const kinds = new Set(x.signalKinds);
  const open = x.findings.filter((f) => f.open);
  const openIn = (id: string) => open.filter((f) => f.owasp.id === id);
  const attacked = x.attackEvents > 0 || x.loginSpike || kinds.has("bruteforce");
  const tampering = open.filter((f) => f.owasp.id === "A08");

  if (kinds.has("admin_change")) out.push({ id: "admin_change", title: "Check the administrator change", urgent: true, steps: [
    "Ask whoever manages the site whether the new administrator or role change was intended.",
    "If nobody made it: remove that account, reset every administrator's password and log out all sessions.",
    "Then treat the site as possibly compromised (see below): check plugins and files added the same day.",
  ] });
  if (kinds.has("suspicious_login")) out.push({ id: "suspicious_login", title: "Confirm the unusual login", urgent: true, steps: [
    "Ask the account owner whether the login (time, IP, country) was them.",
    "If not: reset that password, log out all sessions and turn on two-factor authentication for the account.",
    "Review what the account changed after it signed in (posts, users, plugins, settings).",
  ] });
  if (x.loginSpike || kinds.has("bruteforce")) out.push({ id: "bruteforce", title: "Stop the password-guessing attack", steps: [
    "Block the top attacking IPs in the firewall (Cloudflare, Wordfence or the host's panel).",
    "Limit login attempts and turn on two-factor authentication for every administrator.",
    "Make sure no administrator uses a weak or reused password; disable XML-RPC if nothing needs it.",
  ] });
  if (x.attackEvents > 0 && !(x.loginSpike && x.attackTypes.every((t) => t.includes("login")))) out.push({ id: "attack_spike", title: "Contain the attack traffic", steps: [
    `Check the firewall or WAF is on and blocking${x.attackTypes.length ? ` (${x.attackTypes.slice(0, 3).join(", ")})` : ""}; add a rate limit for the targeted paths.`,
    "Look at the most-hit URLs in the attack list: fix any matching open finding first.",
    "If the traffic keeps the site slow or down, turn on the CDN's attack mode until it stops.",
  ] });
  if (tampering.length || (attacked && open.some((f) => f.severity === "critical"))) out.push({ id: "compromise", title: "Check whether the site was changed", urgent: true, steps: [
    "Take a backup now (files and database) before changing anything, and keep it apart from older backups.",
    "Run the Web Monitor file scan and look for unknown PHP files, unknown administrators and plugins nobody installed.",
    "If anything was changed: restore a clean backup from before the incident, then update everything and change all passwords and keys.",
  ] });
  if (openIn("A05").length) out.push({ id: "injection", title: "Fix the injection flaw first", urgent: true, steps: [
    `Fix ${openIn("A05").map((f) => `"${f.title}"`).slice(0, 2).join(" and ")}: use prepared statements and encode output, as the finding page describes.`,
    "Until it is fixed, block the affected parameter with a WAF rule or take the page offline.",
  ] });
  if (openIn("A03").length) out.push({ id: "components", title: "Update the vulnerable software", steps: [
    `Update ${openIn("A03").length === 1 ? "the component" : `the ${openIn("A03").length} components`} to the fixed versions shown on each finding${openIn("A03").some((f) => SEVERE.has(f.severity)) ? ", the critical and high ones today" : ""}.`,
    "Delete plugins and themes that are not used instead of leaving them deactivated.",
  ] });
  if (openIn("A01").length || openIn("A07").length) out.push({ id: "access", title: "Close the access and login weaknesses", steps: [
    "Apply the fix on each access-control and authentication finding (open installers, user listing, redirects, XML-RPC).",
  ] });
  if (openIn("A02").length || openIn("A04").length) out.push({ id: "config", title: "Fix the configuration", steps: [
    "Add the missing security headers, fix TLS and remove exposed files as each finding describes (usually in the server, CDN or a headers plugin).",
  ] });
  out.push({ id: "close", title: "Close the incident", steps: [
    open.length ? "Re-test each fixed finding from its page so the fix is proven, not assumed." : "All related findings are closed.",
    "Write what you did in the note above and set the status to Resolved.",
  ] });
  return out;
}
