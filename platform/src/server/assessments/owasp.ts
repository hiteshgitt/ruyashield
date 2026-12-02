// OWASP Top 10:2025 category for each finding type. A mapping for reporting, not a claim that every risk in a
// category was tested: reports list which categories automated checks cover and which need manual review.
export const OWASP_2025 = {
  A01: "Broken Access Control", A02: "Security Misconfiguration", A03: "Software Supply Chain Failures",
  A04: "Cryptographic Failures", A05: "Injection", A06: "Insecure Design", A07: "Authentication Failures",
  A08: "Software or Data Integrity Failures", A09: "Security Logging and Alerting Failures", A10: "Mishandling of Exceptional Conditions",
} as const;
export type OwaspId = keyof typeof OWASP_2025;

const BY_CHECK: Record<string, OwaspId> = {
  "http.security_headers": "A02", "http.cors": "A02", "http.exposure": "A02", "dns.email_posture": "A02", "dns.caa": "A02",
  "dns.takeover": "A02", "net.exposed_services": "A02", "code.iac": "A02", "discovery.ct": "A02",
  "tls.cert_expiry": "A04", "tls.config": "A04",
  "deps.osv": "A03", "container.image": "A03", "webmonitor.packages": "A03", "web.technology": "A03",
  "webmonitor.files": "A08", "http.compromise": "A08", "web.blocklist": "A08",
  "code.secrets": "A07",
};
const BY_ISSUE: Record<string, OwaspId> = {
  "http.security_headers:http_no_redirect": "A04",
  "pt.surface:debug_log_exposed": "A10", "pt.surface:wp_install_open": "A01", "pt.surface:wp_user_enum_rest": "A07",
  "pt.surface:wp_user_enum_author": "A07", "pt.surface:wp_xmlrpc_enabled": "A07", "pt.surface:login_over_http": "A04",
  "pt.reflect:reflected_xss": "A05", "pt.reflect:open_redirect": "A01",
  "pt.inject:sql_injection": "A05", "pt.inject:path_traversal": "A01",
};
const SAST: [RegExp, OwaspId][] = [
  [/unserialize|pickle|yaml-load|object-input-stream|unsafe-load/, "A08"],
  [/tls-verify|trust-all|weak-hash|weak-cipher/, "A04"],
  [/jwt-none/, "A07"],
  [/debug/, "A02"],
  [/sql|command|include|echo|eval|new-function|inner-html|dangerously|document-write|exec|subprocess|os-system/, "A05"],
];

export function owaspOf(checkKey: string, issueKey: string): { id: OwaspId; name: string } {
  let id: OwaspId = BY_ISSUE[`${checkKey}:${issueKey}`] ?? BY_CHECK[checkKey] ?? "A02";
  if (checkKey === "code.sast") id = SAST.find(([re]) => re.test(issueKey))?.[1] ?? "A05";
  else if (checkKey === "pt.surface" && !BY_ISSUE[`${checkKey}:${issueKey}`]) id = "A02";
  return { id, name: OWASP_2025[id] };
}
