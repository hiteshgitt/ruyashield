import { describe, expect, it } from "vitest";
import { owaspOf } from "@/server/assessments/owasp";

describe("OWASP Top 10:2025 mapping", () => {
  it("maps checks and specific issues", () => {
    expect(owaspOf("deps.osv", "vulnerable_dependency").id).toBe("A03");
    expect(owaspOf("http.security_headers", "missing_csp").id).toBe("A02");
    expect(owaspOf("http.security_headers", "http_no_redirect").id).toBe("A04");
    expect(owaspOf("pt.inject", "sql_injection")).toEqual({ id: "A05", name: "Injection" });
    expect(owaspOf("pt.reflect", "open_redirect").id).toBe("A01");
    expect(owaspOf("code.sast", "php-unserialize.ab12").id).toBe("A08");
    expect(owaspOf("code.sast", "weak-hash.cd34").id).toBe("A04");
    expect(owaspOf("code.sast", "php-sql-superglobal.ef56").id).toBe("A05");
    expect(owaspOf("pt.surface", "debug_log_exposed").id).toBe("A10");
    expect(owaspOf("pt.surface", "phpinfo_exposed").id).toBe("A02");
    expect(owaspOf("unknown.check", "x").id).toBe("A02");
  });
});
