-- Rendered accessibility scans for WebMonitor run in the background worker (not the web process), as jobs that
-- WebMonitor submits and then polls. Not tenant data: public URLs and their results; purged after a day.
CREATE TABLE a11y_jobs (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  urls       jsonb NOT NULL,
  status     text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','done','failed')),
  results    jsonb,
  error      text CHECK (error IS NULL OR length(error) <= 300),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX a11y_jobs_queue ON a11y_jobs (status, created_at);
GRANT SELECT, INSERT, UPDATE, DELETE ON a11y_jobs TO ruya_app;
