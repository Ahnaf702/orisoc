-- Cases, assets, response actions, saved hunts and reports.
--
-- These records change often, refer to each other, and must not be lost or doubled when two people
-- work at once. That is what PostgreSQL is for. Events, alerts and everything that is counted stay
-- in ClickHouse.
--
-- Every table has a tenant, filled from app.tenant, which the application sets in each
-- transaction. Row-level security at the end of this file hides the rows of other tenants, also
-- from a query that forgets to filter.

CREATE FUNCTION current_tenant() RETURNS text LANGUAGE sql STABLE AS
$$ SELECT nullif(current_setting('app.tenant', true), '') $$;

CREATE TABLE roles (
    tenant      text NOT NULL DEFAULT current_tenant(),
    name        text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_-]{1,39}$'),
    description text NOT NULL DEFAULT '',
    permissions text[] NOT NULL,
    updated_by  text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, name)
);

-- Cases ---------------------------------------------------------------------------------------

CREATE TABLE cases (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant         text NOT NULL DEFAULT current_tenant(),
    number         integer NOT NULL,
    title          text NOT NULL,
    description    text NOT NULL DEFAULT '',
    severity       text NOT NULL CHECK (severity IN ('informational','low','medium','high','critical')),
    status         text NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open','investigating','contained','closed')),
    escalation     smallint NOT NULL DEFAULT 1 CHECK (escalation BETWEEN 1 AND 3),
    assignee       text NOT NULL DEFAULT '',
    risk_score     smallint NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
    mitre          text[] NOT NULL DEFAULT '{}',
    resolution     text NOT NULL DEFAULT ''
                   CHECK (resolution IN ('','true_positive','false_positive','benign','duplicate')),
    closing_note   text NOT NULL DEFAULT '',
    created_by     text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    closed_at      timestamptz,
    UNIQUE (tenant, number)
);
CREATE INDEX cases_open ON cases (tenant, status, updated_at DESC);

CREATE TABLE case_alerts (
    tenant   text NOT NULL DEFAULT current_tenant(),
    case_id  uuid NOT NULL REFERENCES cases ON DELETE CASCADE,
    alert_id uuid NOT NULL,
    added_by text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, alert_id)          -- an alert belongs to one case
);
CREATE INDEX case_alerts_case ON case_alerts (case_id);

-- Evidence keeps its own copy with a hash: the event itself is deleted when its retention ends.
CREATE TABLE case_evidence (
    id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant   text NOT NULL DEFAULT current_tenant(),
    case_id  uuid NOT NULL REFERENCES cases ON DELETE CASCADE,
    kind     text NOT NULL CHECK (kind IN ('event','indicator','link','text')),
    title    text NOT NULL,
    ref      text NOT NULL DEFAULT '',
    happened_at timestamptz,
    content  jsonb NOT NULL,
    sha256   text NOT NULL,
    added_by text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX case_evidence_case ON case_evidence (case_id, added_at);
CREATE UNIQUE INDEX case_evidence_once ON case_evidence (case_id, kind, ref) WHERE ref <> '';

CREATE TABLE case_activity (
    id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant  text NOT NULL DEFAULT current_tenant(),
    case_id uuid NOT NULL REFERENCES cases ON DELETE CASCADE,
    ts      timestamptz NOT NULL DEFAULT now(),
    kind    text NOT NULL,
    actor   text NOT NULL,
    text    text NOT NULL DEFAULT '',
    data    jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX case_activity_case ON case_activity (case_id, id);

-- Assets --------------------------------------------------------------------------------------

CREATE TABLE assets (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant        text NOT NULL DEFAULT current_tenant(),
    name          text NOT NULL,
    kind          text NOT NULL DEFAULT 'unknown'
                  CHECK (kind IN ('server','workstation','network','mobile','cloud','application',
                                  'database','ot_controller','ot_station','iot','unknown')),
    environment   text NOT NULL DEFAULT 'it' CHECK (environment IN ('it','ot')),
    ip_addresses  text[] NOT NULL DEFAULT '{}',
    mac_addresses text[] NOT NULL DEFAULT '{}',
    os            text NOT NULL DEFAULT '',
    hardware      text NOT NULL DEFAULT '',
    owner         text NOT NULL DEFAULT '',
    location      text NOT NULL DEFAULT '',
    criticality   smallint NOT NULL DEFAULT 2 CHECK (criticality BETWEEN 1 AND 4),
    tags          text[] NOT NULL DEFAULT '{}',
    source        text NOT NULL DEFAULT 'manual',
    external_id   text NOT NULL DEFAULT '',
    is_confirmed  boolean NOT NULL DEFAULT true,   -- false until a person looked at a discovery
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant, name)
);
CREATE INDEX assets_ip ON assets USING gin (ip_addresses);

CREATE TABLE asset_software (
    tenant   text NOT NULL DEFAULT current_tenant(),
    asset_id uuid NOT NULL REFERENCES assets ON DELETE CASCADE,
    name     text NOT NULL,
    version  text NOT NULL DEFAULT '',
    vendor   text NOT NULL DEFAULT '',
    seen_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (asset_id, name)
);

CREATE TABLE asset_vulnerabilities (
    tenant   text NOT NULL DEFAULT current_tenant(),
    asset_id uuid NOT NULL REFERENCES assets ON DELETE CASCADE,
    cve      text NOT NULL,
    title    text NOT NULL DEFAULT '',
    cvss     numeric(3,1) NOT NULL DEFAULT 0 CHECK (cvss BETWEEN 0 AND 10),
    exploited boolean NOT NULL DEFAULT false,      -- known to be used by attackers
    status   text NOT NULL DEFAULT 'open' CHECK (status IN ('open','accepted','fixed')),
    source   text NOT NULL DEFAULT 'import',
    found_at timestamptz NOT NULL DEFAULT now(),
    fixed_at timestamptz,
    PRIMARY KEY (asset_id, cve)
);
CREATE INDEX asset_vulnerabilities_open ON asset_vulnerabilities (tenant, status, cvss DESC);

CREATE TABLE asset_links (
    tenant     text NOT NULL DEFAULT current_tenant(),
    asset_id   uuid NOT NULL REFERENCES assets ON DELETE CASCADE,
    depends_on uuid NOT NULL REFERENCES assets ON DELETE CASCADE,
    note       text NOT NULL DEFAULT '',
    PRIMARY KEY (asset_id, depends_on),
    CHECK (asset_id <> depends_on)
);

-- A group is a filter, so a new asset joins by itself.
CREATE TABLE asset_groups (
    tenant     text NOT NULL DEFAULT current_tenant(),
    name       text NOT NULL,
    filter     jsonb NOT NULL,
    updated_by text NOT NULL,
    PRIMARY KEY (tenant, name)
);

CREATE TABLE asset_history (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant   text NOT NULL DEFAULT current_tenant(),
    asset_id uuid NOT NULL REFERENCES assets ON DELETE CASCADE,
    ts       timestamptz NOT NULL DEFAULT now(),
    actor    text NOT NULL,
    changes  jsonb NOT NULL
);
CREATE INDEX asset_history_asset ON asset_history (asset_id, id);

-- Response ------------------------------------------------------------------------------------

CREATE TABLE response_actions (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant       text NOT NULL DEFAULT current_tenant(),
    kind         text NOT NULL,
    target       text NOT NULL,
    parameters   jsonb NOT NULL DEFAULT '{}',
    reason       text NOT NULL,
    mode         text NOT NULL CHECK (mode IN ('simulation','live')),
    adapter      text NOT NULL,
    status       text NOT NULL DEFAULT 'waiting' CHECK (status IN
                 ('waiting','rejected','running','done','failed','rolled_back','expired')),
    case_id      uuid REFERENCES cases ON DELETE SET NULL,
    alert_id     uuid,
    requested_by text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT now(),
    decided_by   text NOT NULL DEFAULT '',
    decided_at   timestamptz,
    finished_at  timestamptz,
    result       text NOT NULL DEFAULT ''
);
CREATE INDEX response_actions_recent ON response_actions (tenant, requested_at DESC);

-- What happened to an action. Each row holds the hash of the row before it, so a change made
-- directly in the database is found by the check in the application.
CREATE TABLE response_audit (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant    text NOT NULL DEFAULT current_tenant(),
    action_id uuid NOT NULL,
    ts        timestamptz NOT NULL,
    step      text NOT NULL,
    actor     text NOT NULL,
    details   jsonb NOT NULL,
    previous  text NOT NULL,
    hash      text NOT NULL
);
CREATE INDEX response_audit_action ON response_audit (action_id, id);

-- What firewalls and proxies download as a block list.
CREATE TABLE blocklist (
    tenant     text NOT NULL DEFAULT current_tenant(),
    kind       text NOT NULL CHECK (kind IN ('ip','domain','url','hash')),
    value      text NOT NULL,
    action_id  uuid NOT NULL REFERENCES response_actions ON DELETE CASCADE,
    added_at   timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    PRIMARY KEY (tenant, kind, value)
);

-- Hunting and reports -------------------------------------------------------------------------

CREATE TABLE saved_searches (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant     text NOT NULL DEFAULT current_tenant(),
    name       text NOT NULL,
    query      text NOT NULL,
    note       text NOT NULL DEFAULT '',
    is_shared  boolean NOT NULL DEFAULT false,
    owner      text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant, owner, name)
);

CREATE TABLE search_history (
    id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant  text NOT NULL DEFAULT current_tenant(),
    owner   text NOT NULL,
    query   text NOT NULL,
    ran_at  timestamptz NOT NULL DEFAULT now(),
    matches bigint NOT NULL DEFAULT 0
);
CREATE INDEX search_history_owner ON search_history (tenant, owner, id DESC);

CREATE TABLE report_schedules (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant     text NOT NULL DEFAULT current_tenant(),
    name       text NOT NULL,
    kind       text NOT NULL,
    period     text NOT NULL CHECK (period IN ('daily','weekly','monthly')),
    hour       smallint NOT NULL DEFAULT 6 CHECK (hour BETWEEN 0 AND 23),
    is_enabled boolean NOT NULL DEFAULT true,
    next_run   timestamptz NOT NULL,
    updated_by text NOT NULL,
    UNIQUE (tenant, name)
);

CREATE TABLE reports (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant     text NOT NULL DEFAULT current_tenant(),
    kind       text NOT NULL,
    title      text NOT NULL,
    starts_at  timestamptz NOT NULL,
    ends_at    timestamptz NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    pdf        bytea NOT NULL,
    csv        text NOT NULL
);
CREATE INDEX reports_recent ON reports (tenant, created_at DESC);

-- Inputs that fetch logs, for example from Kafka or a database.
CREATE TABLE inputs (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant     text NOT NULL DEFAULT current_tenant(),
    name       text NOT NULL,
    kind       text NOT NULL,
    settings   jsonb NOT NULL,
    is_enabled boolean NOT NULL DEFAULT true,
    position   jsonb NOT NULL DEFAULT '{}',
    status     text NOT NULL DEFAULT 'waiting',
    error      text NOT NULL DEFAULT '',
    events     bigint NOT NULL DEFAULT 0,
    last_run   timestamptz,
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant, name)
);

-- Rules that only grow: nobody, and no bug, can rewrite history.
CREATE FUNCTION refuse_change() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END $$;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON response_audit
    FOR EACH ROW EXECUTE FUNCTION refuse_change();

DO $$
DECLARE name text;
BEGIN
    FOR name IN SELECT tablename FROM pg_tables WHERE schemaname = 'public'
                AND tablename <> 'schema_migrations' LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', name);
        EXECUTE format('CREATE POLICY own_tenant ON %I USING (tenant = current_tenant()) '
                       'WITH CHECK (tenant = current_tenant())', name);
    END LOOP;
END $$;
