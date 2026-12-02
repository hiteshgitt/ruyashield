-- Incidents: related open findings and attack spikes on one asset, grouped while they keep arriving within 48 hours.
-- Grouping is incremental and stable (a finding joins the asset's active incident or opens a new one); status is
-- open -> investigating -> resolved, and an incident resolves itself when its findings are closed and attacks stop.
CREATE TABLE incidents (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id           uuid NOT NULL,
  asset_id         uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  title            text NOT NULL CHECK (length(title) <= 240),
  severity         text NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
  status           text NOT NULL DEFAULT 'open' CHECK (status IN ('open','investigating','resolved')),
  opened_at        timestamptz NOT NULL,
  last_activity_at timestamptz NOT NULL,
  resolved_at      timestamptz,
  finding_ids      uuid[] NOT NULL DEFAULT '{}',
  attack_days      text[] NOT NULL DEFAULT '{}',
  attack_events    integer NOT NULL DEFAULT 0,
  attack_types     text[] NOT NULL DEFAULT '{}',
  note             text CHECK (note IS NULL OR length(note) <= 2000),
  status_changed_by uuid,
  created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX incidents_org_status ON incidents (org_id, status, last_activity_at DESC);
CREATE INDEX incidents_asset ON incidents (org_id, asset_id, last_activity_at DESC);
ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON incidents USING (org_id = app_org_id()) WITH CHECK (org_id = app_org_id());
GRANT SELECT, INSERT, UPDATE ON incidents TO ruya_app;
