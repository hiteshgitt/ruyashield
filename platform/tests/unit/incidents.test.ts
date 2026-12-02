import { describe, expect, it } from "vitest";
import { assign, summaryOf, titleFor, worthOpening, WINDOW_MS, type Active, type Item } from "@/server/incidents/incidents";

const t0 = new Date("2026-12-01T00:00:00Z");
const at = (h: number) => new Date(t0.getTime() + h * 3600_000);
const f = (id: string, h: number, severity: Item["severity"] = "medium", assetId = "a1"): Item => ({ kind: "finding", assetId, at: at(h), severity, id, title: `F ${id}` });

describe("incident grouping", () => {
  it("groups items on one asset while they arrive within 48 hours, and starts a new incident after a gap", () => {
    const groups = assign([], [f("1", 0), f("2", 30), f("3", 70), f("4", 200)]);
    expect(groups.map((g) => g.added.map((i) => i.id))).toEqual([["1", "2", "3"], ["4"]]);
  });
  it("keeps assets apart and joins existing incidents without repeating items", () => {
    const active: Active[] = [{ id: "inc-1", assetId: "a1", lastActivityAt: at(0), itemIds: new Set(["1"]) }];
    const groups = assign(active, [f("1", 0), f("2", 10), f("9", 10, "high", "a2")]);
    expect(groups.find((g) => g.incident.id === "inc-1")!.added.map((i) => i.id)).toEqual(["2"]);
    expect(groups.find((g) => g.incident.id === null)!.incident.assetId).toBe("a2");
    expect(WINDOW_MS).toBe(48 * 3600_000);
  });
  it("opens only for high/critical, three findings, or an attack spike", () => {
    expect(worthOpening([f("1", 0)])).toBe(false);
    expect(worthOpening([f("1", 0, "high")])).toBe(true);
    expect(worthOpening([f("1", 0), f("2", 1), f("3", 2)])).toBe(true);
    expect(worthOpening([{ kind: "attack", assetId: "a1", at: at(0), severity: "medium", id: "attack:2026-12-01", title: "x", events: 150 }])).toBe(true);
  });
  it("titles and summaries say what happened", () => {
    expect(titleFor("shop.example", [{ title: "SQL injection", severity: "critical" }, { title: "XSS", severity: "medium" }], 340, "sqli"))
      .toBe("shop.example: 2 findings (SQL injection) and 340 sqli events");
    const s = summaryOf("shop.example", [
      { title: "SQL injection", severity: "critical", open: true, cvss: { score: 9.8 }, owasp: { id: "A05", name: "Injection" } },
      { title: "Old plugin", severity: "high", open: false, cvss: { score: 7.5 }, owasp: { id: "A03", name: "Software Supply Chain Failures" } },
    ], 120, ["sqli"]);
    expect(s[0]).toContain("2 related findings on shop.example (1 still open), highest CVSS 9.8");
    expect(s[1]).toContain("120 attack events");
    expect(s[2]).toContain('Start with "SQL injection"');
  });
});
