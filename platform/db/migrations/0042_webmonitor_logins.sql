-- WordPress login signals from WebMonitor (plugin 1.8.0+), signed like file reports and stored by host. The incident
-- grouping uses them only for assets whose ownership the organization verified. Kept 30 days.
CREATE TABLE webmonitor_login_signals (
  host        text NOT NULL,
  id          text NOT NULL CHECK (length(id) <= 60),
  at          timestamptz NOT NULL,
  kind        text NOT NULL CHECK (kind IN ('bruteforce','suspicious_login','admin_change')),
  title       text NOT NULL CHECK (length(title) <= 240),
  ip          text CHECK (ip IS NULL OR length(ip) <= 45),
  received_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (host, id)
);
CREATE TABLE webmonitor_login_days (
  host   text NOT NULL,
  day    date NOT NULL,
  failed integer NOT NULL CHECK (failed >= 0),
  PRIMARY KEY (host, day)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON webmonitor_login_signals, webmonitor_login_days TO ruya_app;

-- Incidents remember which login signals and login-failure days they contain ("wm:<id>", "login:<YYYY-MM-DD>").
ALTER TABLE incidents ADD COLUMN signal_ids text[] NOT NULL DEFAULT '{}';
