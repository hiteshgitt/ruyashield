import { Suspense } from "react";
import Link from "next/link";
import { listIncidents } from "@/server/incidents/incidents";
import { isAppError } from "@/server/errors";
import { isProOrg } from "@/server/policy/policy";
import { StatusBadge } from "../_components/StatusBadge";
import { TableWrap } from "../_components/TableWrap";
import { Empty, Loading, PageHeader, ProGate } from "../_components/Page";
import { messageFor } from "../_lib/messages";
import { fmt, pageOrg } from "../_lib/page";

export default function IncidentsPage() {
  return (
    <>
      <PageHeader title="Incidents" lead="Related findings and attack spikes on one asset, grouped while they keep arriving within 48 hours. An incident resolves itself when its findings are closed and the attacks stop." />
      <Suspense fallback={<Loading />}><Incidents /></Suspense>
    </>
  );
}

async function Incidents() {
  const c = await pageOrg("/incidents");
  if (!isProOrg(c.org)) {
    return <ProGate title="Incidents" rows={5} features={["Findings and attacks grouped per asset", "Timeline", "Status and audit trail", "Auto-resolve"]}>See related security events as one incident instead of many separate alerts.</ProGate>;
  }
  let items;
  try { items = await listIncidents(c); } catch (e) { if (isAppError(e) && e.status < 500) return <div className="notice bad">{messageFor(e.code, e.message)}</div>; throw e; }
  if (!items.length) return <Empty>No incidents. An incident opens when a high or critical finding appears, three or more findings arrive together, or an attack spike is recorded.</Empty>;
  const open = items.filter((i) => i.status !== "resolved").length;
  return (
    <>
      <p className="muted small">{open} open · {items.length - open} resolved</p>
      <TableWrap className="card">
        <table><thead><tr><th>Severity</th><th>Incident</th><th>Asset</th><th>Status</th><th>Findings</th><th>Attack events</th><th>Last activity</th></tr></thead><tbody>
          {items.map((i) => (
            <tr key={i.id}>
              <td><StatusBadge status={i.severity} /></td>
              <td><Link href={`/incidents/${i.id}`}>{i.title}</Link></td>
              <td className="small">{i.host}</td>
              <td><StatusBadge status={i.status} /></td>
              <td>{i.findings}</td>
              <td>{i.attackEvents || "—"}</td>
              <td className="small">{fmt(i.lastActivityAt)}</td>
            </tr>
          ))}
        </tbody></table>
      </TableWrap>
    </>
  );
}
