import { Suspense } from "react";
import Link from "next/link";
import { getIncident } from "@/server/incidents/incidents";
import { isAppError } from "@/server/errors";
import { StatusBadge } from "../../_components/StatusBadge";
import { ActionForm } from "../../_components/ActionForm";
import { Loading, PageHeader } from "../../_components/Page";
import { setIncidentStatusAction } from "../../actions";
import { messageFor } from "../../_lib/messages";
import { fmt, pageOrg } from "../../_lib/page";

type Params = { params: Promise<{ id: string }> };

export default function IncidentPage({ params }: Params) {
  return <Suspense fallback={<Loading />}><Incident params={params} /></Suspense>;
}

async function Incident({ params }: Params) {
  const { id } = await params;
  const c = await pageOrg(`/incidents/${id}`);
  let data;
  try { data = await getIncident(c, id); } catch (e) { if (isAppError(e) && e.status < 500) return <div className="notice bad">{messageFor(e.code, e.message)}</div>; throw e; }
  const { incident: i, findings, timeline, summary, playbook } = data;
  return (
    <>
      <PageHeader title={i.title} lead={`${i.host} · opened ${fmt(i.openedAt)}`} />
      <div className="row">
        <StatusBadge status={i.severity} /> <StatusBadge status={i.status} />
        {i.attackEvents > 0 && <span className="badge">{i.attackEvents} attack events</span>}
      </div>

      <section className="card stack">
        <h3 className="card-label">Summary</h3>
        <ul className="stack small">{summary.map((s) => <li key={s}>{s}</li>)}</ul>
        <p className="muted small">Built from the incident data. For an AI explanation of a finding, open it and choose Explain.</p>
      </section>

      <section className="card stack" aria-labelledby="todo-h">
        <h3 className="card-label" id="todo-h">What to do</h3>
        <ol className="stack">
          {playbook.map((p) => (
            <li key={p.id} className="stack">
              <strong>{p.title}</strong>{p.urgent && <> <span className="badge bad">do this first</span></>}
              <ul className="stack small">{p.steps.map((s) => <li key={s}>{s}</li>)}</ul>
            </li>
          ))}
        </ol>
        <p className="muted small">Standard response steps chosen from what this incident contains. Each finding&apos;s page has its exact fix.</p>
      </section>

      <section className="card stack">
        <h3 className="card-label">Status</h3>
        <ActionForm action={setIncidentStatusAction} submit="Update" className="row inline-form grow">
          <input type="hidden" name="incidentId" value={i.id} />
          <select name="status" defaultValue={i.status} aria-label="Status">
            <option value="open">Open</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option>
          </select>
          <input name="note" placeholder="Note (optional)" defaultValue={i.note ?? ""} maxLength={2000} />
        </ActionForm>
      </section>

      <section className="card stack">
        <h3 className="card-label">Findings</h3>
        {findings.length ? (
          <ul className="stack">
            {findings.map((f) => (
              <li key={f.id} className="row">
                <StatusBadge status={f.severity} />
                <Link href={`/findings/${f.id}`}>{f.title}</Link>
                <span className="muted small">{f.cvss.score != null ? `CVSS ${f.cvss.score.toFixed(1)}${f.cvss.source === "rated" ? "*" : ""} · ` : ""}OWASP {f.owasp.id} · {f.status.replace(/_/g, " ")}</span>
              </li>
            ))}
          </ul>
        ) : <p className="muted small">This incident is an attack spike with no related findings.</p>}
      </section>

      <section className="card stack">
        <h3 className="card-label">Timeline</h3>
        <ol className="stack small">
          {timeline.map((t, n) => (
            <li key={`${t.kind}-${n}`}>
              <span className="muted">{fmt(t.at)}</span> · {t.href ? <Link href={t.href}>{t.text}</Link> : t.text}
              {t.severity && <> <StatusBadge status={t.severity} /></>}{t.kind === "finding" && t.open === false && <span className="muted"> (closed)</span>}
            </li>
          ))}
        </ol>
      </section>
    </>
  );
}
