-- Version 0.5: sign-in, notifications, rule reviews, service levels, compliance, knowledge and CVEs.
-- Only new tables and columns, so version 0.4 still works with this database after a rollback.

-- Sign-in -------------------------------------------------------------------------------------

-- One row per tenant: single sign-on, second factor and sessions. Without a row, nothing changes.
CREATE TABLE auth_policy (
    tenant     text PRIMARY KEY DEFAULT current_tenant(),
    settings   jsonb NOT NULL,
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Who somebody is at the identity provider. The email is only for reading: it can change hands.
CREATE TABLE user_identities (
    tenant     text NOT NULL DEFAULT current_tenant(),
    issuer     text NOT NULL,
    subject    text NOT NULL,
    user_id    uuid NOT NULL,
    email      text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    last_login timestamptz,
    PRIMARY KEY (tenant, issuer, subject)
);

-- The second factor of an account. The secret is encrypted with CREDENTIALS_KEY.
CREATE TABLE user_factors (
    tenant       text NOT NULL DEFAULT current_tenant(),
    user_id      uuid NOT NULL,
    sealed       bytea NOT NULL,
    last_step    bigint NOT NULL DEFAULT 0,             -- a code works once
    recovery     text[] NOT NULL DEFAULT '{}',          -- hashes; each works once
    confirmed_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, user_id)
);

CREATE TABLE login_states (
    state      text PRIMARY KEY,                        -- a hash
    tenant     text NOT NULL DEFAULT current_tenant(),
    nonce      text NOT NULL,
    verifier   text NOT NULL,
    user_id    uuid,                                    -- an account that wants to be linked
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    id         text PRIMARY KEY,
    tenant     text NOT NULL DEFAULT current_tenant(),
    user_id    uuid NOT NULL,
    method     text NOT NULL,                           -- password, sso
    factors    text[] NOT NULL DEFAULT '{}',
    ip         text NOT NULL DEFAULT '',
    agent      text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    proven_at  timestamptz NOT NULL DEFAULT now(),      -- the last time this person proved who they are
    last_seen  timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    ended_at   timestamptz
);
CREATE INDEX sessions_by_user ON sessions (tenant, user_id, created_at DESC);

-- For scripts and other systems, apart from the accounts of people.
CREATE TABLE api_tokens (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    name        text NOT NULL,
    hash        text NOT NULL,
    permissions text[] NOT NULL,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    last_used   timestamptz,
    revoked_at  timestamptz,
    UNIQUE (tenant, name)
);

-- Notifications -------------------------------------------------------------------------------

CREATE TABLE notification_channels (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant     text NOT NULL DEFAULT current_tenant(),
    name       text NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('email', 'webhook')),
    recipients text[] NOT NULL DEFAULT '{}',            -- email
    credential text NOT NULL DEFAULT '',                -- webhook: the address, a name in credentials
    is_enabled boolean NOT NULL DEFAULT true,
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant, name)
);

-- What goes where.
CREATE TABLE notification_routes (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant       text NOT NULL DEFAULT current_tenant(),
    topic        text NOT NULL,                         -- alert, report, source, case, platform
    min_severity text NOT NULL DEFAULT 'high',
    owner        text NOT NULL DEFAULT '',              -- only for work of this person
    after_minutes integer NOT NULL DEFAULT 0,           -- alerts: only when nobody took it by then
    channel_id   uuid NOT NULL REFERENCES notification_channels (id) ON DELETE CASCADE,
    updated_by   text NOT NULL,
    updated_at   timestamptz NOT NULL DEFAULT now()
);

-- Every message, from the moment it is due until it was accepted or given up.
CREATE TABLE notifications (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    created_at  timestamptz NOT NULL DEFAULT now(),
    topic       text NOT NULL,
    dedupe      text NOT NULL,                          -- the same message is never queued twice
    channel     text NOT NULL,                          -- the name, which stays when the channel goes
    channel_id  uuid,
    severity    text NOT NULL DEFAULT 'informational',
    subject     text NOT NULL,
    body        jsonb NOT NULL,
    status      text NOT NULL DEFAULT 'queued'
                CHECK (status IN ('queued', 'sending', 'accepted', 'failed', 'unknown',
                                  'silenced')),
    attempts    integer NOT NULL DEFAULT 0,
    next_try    timestamptz NOT NULL DEFAULT now(),
    accepted_at timestamptz,
    problem     text NOT NULL DEFAULT '',
    UNIQUE (tenant, dedupe, channel)
);
CREATE INDEX notifications_due ON notifications (next_try) WHERE status IN ('queued', 'sending');
CREATE INDEX notifications_recent ON notifications (tenant, created_at DESC);

-- A maintenance period: matching messages are not sent.
CREATE TABLE notification_silences (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant     text NOT NULL DEFAULT current_tenant(),
    topic      text NOT NULL DEFAULT '',                -- empty: every topic
    matching   text NOT NULL DEFAULT '',                -- text in the subject, empty: everything
    reason     text NOT NULL,
    starts_at  timestamptz NOT NULL,
    ends_at    timestamptz NOT NULL,
    created_by text NOT NULL,
    CHECK (ends_at > starts_at)
);

-- Quality of log sources ----------------------------------------------------------------------

-- How often each field was filled, per source and day. Drift and live coverage compare with it.
CREATE TABLE source_quality (
    tenant      text NOT NULL DEFAULT current_tenant(),
    source_name text NOT NULL,
    source_type text NOT NULL,
    day         date NOT NULL,
    part        text NOT NULL DEFAULT 'day',             -- or hour: the last one, for coverage
    events      bigint NOT NULL,
    unparsed    bigint NOT NULL,
    filled      jsonb NOT NULL,                         -- field: number of events that have it
    PRIMARY KEY (tenant, source_name, source_type, day, part)
);

CREATE TABLE source_problems (
    tenant      text NOT NULL DEFAULT current_tenant(),
    source_name text NOT NULL,
    source_type text NOT NULL,
    kind        text NOT NULL,                          -- field, unparsed, volume
    subject     text NOT NULL DEFAULT '',               -- the field
    details     jsonb NOT NULL,
    since       timestamptz NOT NULL DEFAULT now(),
    resolved_at timestamptz,
    PRIMARY KEY (tenant, source_name, source_type, kind, subject, since)
);
CREATE UNIQUE INDEX source_problems_open
    ON source_problems (tenant, source_name, source_type, kind, subject) WHERE resolved_at IS NULL;

-- The test event that goes through every stage.
CREATE TABLE canary_runs (
    id        uuid PRIMARY KEY,
    tenant    text NOT NULL DEFAULT current_tenant(),
    sent_at   timestamptz NOT NULL,
    stored_at timestamptz,
    found_at  timestamptz,                              -- by a rule
    told_at   timestamptz,                              -- accepted by the receiver of messages
    problem   text NOT NULL DEFAULT ''
);
CREATE INDEX canary_runs_recent ON canary_runs (tenant, sent_at DESC);

-- Reviews of detection rules ------------------------------------------------------------------

-- One more result: there was not enough to decide. It is no label for anything.
ALTER TABLE cases DROP CONSTRAINT cases_resolution_check;
ALTER TABLE cases ADD CONSTRAINT cases_resolution_check CHECK (resolution IN
    ('', 'true_positive', 'false_positive', 'benign', 'duplicate', 'inconclusive'));

CREATE TABLE rule_proposals (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    rule_id     uuid,                                   -- none for a new rule
    kind        text NOT NULL CHECK (kind IN ('change', 'import', 'tuning')),
    title       text NOT NULL,
    reason      text NOT NULL,
    proposed    jsonb NOT NULL,                         -- the whole rule
    base        jsonb,                                  -- the rule as it was
    evidence    jsonb NOT NULL DEFAULT '{}',
    comparison  jsonb,
    status      text NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'trial', 'approved', 'rejected', 'rolled_back')),
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    decided_by  text NOT NULL DEFAULT '',
    decided_at  timestamptz,
    decision    text NOT NULL DEFAULT '',
    trial_until timestamptz,
    trial_from  timestamptz,                            -- evaluated so far
    trial_hits  jsonb NOT NULL DEFAULT '[]'
);
CREATE INDEX rule_proposals_recent ON rule_proposals (tenant, created_at DESC);

-- Service levels ------------------------------------------------------------------------------

CREATE TABLE service_levels (
    tenant     text PRIMARY KEY DEFAULT current_tenant(),
    settings   jsonb NOT NULL,                          -- minutes per severity, and working hours
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE cases
    ADD COLUMN acknowledged_at timestamptz,
    ADD COLUMN triaged_at      timestamptz,
    ADD COLUMN contained_at    timestamptz,
    ADD COLUMN recovered_at    timestamptz,
    ADD COLUMN hold            boolean NOT NULL DEFAULT false,  -- evidence hold: not deleted
    ADD COLUMN overdue_told    text[] NOT NULL DEFAULT '{}';    -- targets that somebody was told about

-- Time that does not count, such as waiting for somebody outside.
CREATE TABLE case_pauses (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant     text NOT NULL DEFAULT current_tenant(),
    case_id    uuid NOT NULL REFERENCES cases ON DELETE CASCADE,
    reason     text NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    started_by text NOT NULL,
    ended_at   timestamptz,
    ended_by   text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX case_pauses_open ON case_pauses (case_id) WHERE ended_at IS NULL;

-- Compliance ----------------------------------------------------------------------------------

CREATE TABLE controls (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    framework   text NOT NULL,
    edition     text NOT NULL,
    control     text NOT NULL,                          -- the number in the framework
    title       text NOT NULL,                          -- in the words of the organization
    owner       text NOT NULL DEFAULT '',
    in_scope    boolean NOT NULL DEFAULT true,
    evidence    jsonb NOT NULL DEFAULT '{}',            -- sources, rules, searches, reports
    exceptions  text NOT NULL DEFAULT '',
    reviewed_at timestamptz,
    reviewed_by text NOT NULL DEFAULT '',
    review_days integer NOT NULL DEFAULT 90,
    updated_by  text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant, framework, edition, control)
);

-- Knowledge for the assistant and for analysts ------------------------------------------------

CREATE TABLE documents (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    title       text NOT NULL,
    kind        text NOT NULL CHECK (kind IN ('runbook', 'procedure', 'policy', 'lesson')),
    body        text NOT NULL,
    owner       text NOT NULL,
    needs       text NOT NULL DEFAULT 'cases:read',     -- the right that a reader has to have
    revision    integer NOT NULL DEFAULT 1,
    status      text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'approved', 'withdrawn')),
    approved_by text NOT NULL DEFAULT '',
    valid_until date,
    updated_by  text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    search      tsvector GENERATED ALWAYS AS (
        setweight(to_tsvector('english', title), 'A') || to_tsvector('english', body)) STORED,
    UNIQUE (tenant, title)
);
CREATE INDEX documents_search ON documents USING gin (search);

-- Vulnerabilities -----------------------------------------------------------------------------

-- The same for every tenant: public records, without anything about the organization.
CREATE TABLE cve_records (
    id           text PRIMARY KEY,
    summary      text NOT NULL,
    severity     text NOT NULL,
    score        real NOT NULL DEFAULT 0,
    status       text NOT NULL,                         -- active, withdrawn
    exploited    boolean NOT NULL DEFAULT false,
    published_at timestamptz,
    modified_at  timestamptz,
    source       text NOT NULL,
    affected     jsonb NOT NULL                         -- vendor, product and version ranges
);
CREATE TABLE cve_products (
    product text NOT NULL,
    cve_id  text NOT NULL REFERENCES cve_records (id) ON DELETE CASCADE,
    PRIMARY KEY (product, cve_id)
);
CREATE TABLE cve_feeds (
    name        text PRIMARY KEY,
    refreshed_at timestamptz,
    position    text NOT NULL DEFAULT '',
    records     bigint NOT NULL DEFAULT 0,
    problem     text NOT NULL DEFAULT ''
);

ALTER TABLE asset_vulnerabilities
    ADD COLUMN origin     text NOT NULL DEFAULT 'scanner',      -- scanner, or inferred from a version
    ADD COLUMN confidence smallint NOT NULL DEFAULT 100,
    ADD COLUMN evidence   text NOT NULL DEFAULT '';

DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['auth_policy', 'user_identities', 'user_factors', 'login_states',
                                'sessions', 'api_tokens', 'notification_channels',
                                'notification_routes', 'notifications', 'notification_silences',
                                'source_quality', 'source_problems', 'canary_runs',
                                'rule_proposals', 'service_levels', 'case_pauses', 'controls',
                                'documents'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', name);
        EXECUTE format('CREATE POLICY own_tenant ON %I USING (tenant = current_tenant()) '
                       'WITH CHECK (tenant = current_tenant())', name);
    END LOOP;
END $$;
