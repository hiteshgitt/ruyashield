import { describe, expect, it } from "vitest";
import { playbookFor, type PlaybookInput } from "@/server/incidents/playbook";

const base: PlaybookInput = { signalKinds: [], loginSpike: false, attackEvents: 0, attackTypes: [], findings: [] };
const f = (owasp: string, severity = "high", open = true) => ({ open, severity, owasp: { id: owasp }, title: `finding ${owasp}` });
const ids = (x: PlaybookInput) => playbookFor(x).map((p) => p.id);

describe("incident playbook", () => {
  it("always ends with closing the incident", () => {
    expect(ids(base)).toEqual(["close"]);
    expect(playbookFor(base)[0].steps[0]).toMatch(/All related findings are closed/);
  });
  it("login spike: stop the guessing, no separate attack-traffic step", () => {
    expect(ids({ ...base, loginSpike: true, attackEvents: 120, attackTypes: ["wordpress login failures"] })).toEqual(["bruteforce", "close"]);
  });
  it("admin change comes first and is urgent", () => {
    const p = playbookFor({ ...base, signalKinds: ["admin_change", "bruteforce"] });
    expect(p[0]).toMatchObject({ id: "admin_change", urgent: true });
    expect(p.map((x) => x.id)).toContain("bruteforce");
  });
  it("vulnerable plugins: update step names how many and urgency", () => {
    const p = playbookFor({ ...base, findings: [f("A03", "critical"), f("A03", "medium"), f("A02", "medium")] });
    expect(p.map((x) => x.id)).toEqual(["components", "config", "close"]);
    expect(p[0].steps[0]).toMatch(/the 2 components.*today/);
  });
  it("closed findings do not create steps", () => {
    expect(ids({ ...base, findings: [f("A03", "high", false)] })).toEqual(["close"]);
  });
  it("attack plus an open critical finding: check for compromise", () => {
    expect(ids({ ...base, attackEvents: 300, attackTypes: ["sqli"], findings: [f("A05", "critical")] })).toEqual(["attack_spike", "compromise", "injection", "close"]);
  });
  it("integrity findings (suspicious files) always trigger the compromise check", () => {
    expect(ids({ ...base, findings: [f("A08", "medium")] })).toEqual(["compromise", "close"]);
  });
});
