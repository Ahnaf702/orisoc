-- Version 0.6: banking, governed access, playbooks, evidence holds, hunting, sharing and SOC 2
-- readiness. Only new tables and columns, so version 0.5 still works after a rollback.

-- Settings that people maintain -----------------------------------------------------------------

-- Playbooks, notebooks, dashboards, duty rosters, scopes, recipients, third parties and more. Each
-- kind has its own schema in the application. Every change keeps the version before it.
CREATE TABLE config_records (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant     text NOT NULL DEFAULT current_tenant(),
    kind       text NOT NULL,
    name       text NOT NULL,
    status     text NOT NULL DEFAULT 'active',
    version    integer NOT NULL DEFAULT 1,
    data       jsonb NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX config_records_name ON config_records (tenant, kind, lower(name))
    WHERE status <> 'deleted';
CREATE TABLE config_history (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant     text NOT NULL DEFAULT current_tenant(),
    record_id  uuid NOT NULL,
    kind       text NOT NULL,
    name       text NOT NULL,
    version    integer NOT NULL,
    status     text NOT NULL,
    data       jsonb NOT NULL,
    change     text NOT NULL,                             -- created, updated, status, restored, deleted
    actor      text NOT NULL,
    ts         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX config_history_record ON config_history (record_id, version DESC);
CREATE INDEX config_history_recent ON config_history (tenant, ts DESC);

-- Access ------------------------------------------------------------------------------------------

-- More rights for a limited time.
CREATE TABLE elevations (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    user_id     uuid NOT NULL,
    email       text NOT NULL,
    permissions text[] NOT NULL,
    reason      text NOT NULL,
    ticket      text NOT NULL,
    minutes     integer NOT NULL CHECK (minutes BETWEEN 5 AND 1440),
    status      text NOT NULL DEFAULT 'waiting'
                CHECK (status IN ('waiting', 'active', 'rejected', 'ended', 'expired')),
    requested_at timestamptz NOT NULL DEFAULT now(),
    decided_by  text NOT NULL DEFAULT '',
    decided_at  timestamptz,
    ends_at     timestamptz,
    ended_by    text NOT NULL DEFAULT '',
    reviewed_by text NOT NULL DEFAULT '',                 -- somebody looked at what was done
    reviewed_at timestamptz,
    review_note text NOT NULL DEFAULT ''
);
CREATE INDEX elevations_active ON elevations (tenant, user_id) WHERE status = 'active';

-- Several accounts of one person. Nobody approves for themselves with a second account.
CREATE TABLE account_links (
    tenant   text NOT NULL DEFAULT current_tenant(),
    user_id  uuid NOT NULL,
    person   text NOT NULL,                               -- a staff number or another stable id
    added_by text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, user_id)
);

-- A regular look at who has which rights.
CREATE TABLE access_reviews (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant     text NOT NULL DEFAULT current_tenant(),
    title      text NOT NULL,
    due_at     timestamptz NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    closed_by  text NOT NULL DEFAULT '',
    closed_at  timestamptz
);
CREATE TABLE access_review_items (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant     text NOT NULL DEFAULT current_tenant(),
    review_id  uuid NOT NULL REFERENCES access_reviews ON DELETE CASCADE,
    kind       text NOT NULL CHECK (kind IN ('account', 'token')),
    subject_id uuid NOT NULL,
    subject    text NOT NULL,
    role       text NOT NULL,
    facts      jsonb NOT NULL,                            -- as it was when the review began
    decision   text NOT NULL DEFAULT '' CHECK (decision IN ('', 'keep', 'remove')),
    note       text NOT NULL DEFAULT '',
    decided_by text NOT NULL DEFAULT '',
    decided_at timestamptz,
    done       boolean NOT NULL DEFAULT false
);
CREATE INDEX access_review_items_review ON access_review_items (review_id);

ALTER TABLE api_tokens
    ADD COLUMN owner       text NOT NULL DEFAULT '',      -- the person who answers for it
    ADD COLUMN purpose     text NOT NULL DEFAULT '',
    ADD COLUMN reviewed_at timestamptz;

-- Passkeys. The public key only: the private one never leaves the device.
CREATE TABLE passkeys (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    user_id     uuid NOT NULL,
    name        text NOT NULL,
    credential  text NOT NULL UNIQUE,
    public_key  text NOT NULL,
    sign_count  bigint NOT NULL DEFAULT 0,
    created_at  timestamptz NOT NULL DEFAULT now(),
    last_used   timestamptz
);
CREATE INDEX passkeys_user ON passkeys (tenant, user_id);

-- Large or sensitive exports need a second person.
CREATE TABLE export_requests (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant       text NOT NULL DEFAULT current_tenant(),
    what         text NOT NULL,                           -- logs
    query        text NOT NULL,
    from_ts      timestamptz NOT NULL,
    to_ts        timestamptz NOT NULL,
    records      bigint NOT NULL,
    reason       text NOT NULL,
    status       text NOT NULL DEFAULT 'waiting'
                 CHECK (status IN ('waiting', 'approved', 'rejected', 'used', 'expired')),
    requested_by text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT now(),
    decided_by   text NOT NULL DEFAULT '',
    decided_at   timestamptz,
    watermark    text NOT NULL DEFAULT ''
);

-- Cases that only some people may open. Empty: everybody with the right to read cases.
ALTER TABLE cases ADD COLUMN compartment text NOT NULL DEFAULT '';

-- Response ----------------------------------------------------------------------------------------

CREATE TABLE playbook_runs (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    playbook_id uuid NOT NULL,
    name        text NOT NULL,
    version     integer NOT NULL,
    definition  jsonb NOT NULL,                           -- as it was at the start
    dedupe      text NOT NULL,                            -- the same trigger never starts it twice
    context     jsonb NOT NULL,
    status      text NOT NULL DEFAULT 'running' CHECK (status IN
                ('running', 'waiting', 'done', 'failed', 'stopped', 'compensated')),
    step        text NOT NULL,
    wake_at     timestamptz,
    case_id     uuid REFERENCES cases ON DELETE SET NULL,
    alert_id    uuid,
    started_by  text NOT NULL,
    started_at  timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    result      text NOT NULL DEFAULT '',
    UNIQUE (tenant, dedupe)
);
CREATE INDEX playbook_runs_open ON playbook_runs (tenant, status) WHERE status IN ('running', 'waiting');
CREATE TABLE playbook_steps (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant     text NOT NULL DEFAULT current_tenant(),
    run_id     uuid NOT NULL REFERENCES playbook_runs ON DELETE CASCADE,
    step       text NOT NULL,
    attempt    integer NOT NULL DEFAULT 1,
    outcome    text NOT NULL,
    details    jsonb NOT NULL DEFAULT '{}',
    actor      text NOT NULL,
    action_id  uuid,
    ts         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX playbook_steps_run ON playbook_steps (run_id, id);

-- Read-only questions to computers, through an endpoint product.
CREATE TABLE endpoint_questions (
    id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant    text NOT NULL DEFAULT current_tenant(),
    connection text NOT NULL,
    template  text NOT NULL,
    parameters jsonb NOT NULL,
    statement text NOT NULL,
    status    text NOT NULL,
    row_count integer NOT NULL DEFAULT 0,
    is_cut    boolean NOT NULL DEFAULT false,
    answer    jsonb NOT NULL DEFAULT '[]',
    problem   text NOT NULL DEFAULT '',
    case_id   uuid REFERENCES cases ON DELETE SET NULL,
    asked_by  text NOT NULL,
    asked_at  timestamptz NOT NULL DEFAULT now(),
    duration_ms integer NOT NULL DEFAULT 0
);
CREATE INDEX endpoint_questions_recent ON endpoint_questions (tenant, asked_at DESC);

-- Cases -------------------------------------------------------------------------------------------

CREATE TABLE ticket_links (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    case_id     uuid NOT NULL REFERENCES cases ON DELETE CASCADE,
    desk        text NOT NULL,                            -- a connection
    external_id text NOT NULL DEFAULT '',                 -- empty while it is being made
    external_url text NOT NULL DEFAULT '',
    status      text NOT NULL DEFAULT 'new',              -- new, linked, conflict, failed
    sent_hash   text NOT NULL DEFAULT '',                 -- what we wrote last, so our echo is known
    seen_hash   text NOT NULL DEFAULT '',                 -- what we read last
    seen        jsonb NOT NULL DEFAULT '{}',
    conflict    jsonb,
    problem     text NOT NULL DEFAULT '',
    attempts    integer NOT NULL DEFAULT 0,
    next_try    timestamptz NOT NULL DEFAULT now(),
    last_note   bigint NOT NULL DEFAULT 0,                -- notes of the case that were sent
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    synced_at   timestamptz,
    UNIQUE (tenant, case_id, desk)
);
CREATE UNIQUE INDEX ticket_links_external ON ticket_links (tenant, desk, external_id)
    WHERE external_id <> '';

CREATE TABLE case_tasks (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant     text NOT NULL DEFAULT current_tenant(),
    case_id    uuid NOT NULL REFERENCES cases ON DELETE CASCADE,
    title      text NOT NULL,
    assignee   text NOT NULL DEFAULT '',
    due_at     timestamptz,
    status     text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'done', 'dropped')),
    note       text NOT NULL DEFAULT '',
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    closed_by  text NOT NULL DEFAULT '',
    closed_at  timestamptz
);
CREATE INDEX case_tasks_case ON case_tasks (case_id);

CREATE TABLE handovers (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    from_person text NOT NULL,
    to_person   text NOT NULL,
    summary     text NOT NULL,
    facts       jsonb NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    accepted_at timestamptz
);

-- Evidence ----------------------------------------------------------------------------------------

-- A hold keeps matching events beyond their retention, in a table of ClickHouse that deletes nothing.
CREATE TABLE legal_holds (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant       text NOT NULL DEFAULT current_tenant(),
    name         text NOT NULL,
    reason       text NOT NULL,
    reference    text NOT NULL,                           -- the matter, a letter or a ticket
    query        text NOT NULL,
    from_ts      timestamptz NOT NULL,
    to_ts        timestamptz NOT NULL,
    case_id      uuid REFERENCES cases ON DELETE RESTRICT,
    status       text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'release_asked', 'released')),
    events       bigint NOT NULL DEFAULT 0,
    copied_to    timestamptz,                             -- received until then
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    release_by   text NOT NULL DEFAULT '',
    release_why  text NOT NULL DEFAULT '',
    released_by  text NOT NULL DEFAULT '',
    released_at  timestamptz,
    problem      text NOT NULL DEFAULT '',
    UNIQUE (tenant, name)
);
-- Who did what with evidence. Each row holds the hash of the one before it.
CREATE TABLE custody_log (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant   text NOT NULL DEFAULT current_tenant(),
    subject  text NOT NULL,
    ts       timestamptz NOT NULL,
    step     text NOT NULL,
    actor    text NOT NULL,
    details  jsonb NOT NULL,
    previous text NOT NULL,
    hash     text NOT NULL
);
CREATE INDEX custody_log_subject ON custody_log (tenant, subject, id);
CREATE TABLE evidence_archives (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    subject     text NOT NULL,
    target      text NOT NULL,                            -- a connection
    object      text NOT NULL,
    sha256      text NOT NULL,
    bytes       bigint NOT NULL,
    keep_until  timestamptz,
    is_locked   boolean NOT NULL DEFAULT false,           -- as the storage confirmed it
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    verified_at timestamptz,
    verdict     text NOT NULL DEFAULT ''
);
-- One pair of keys per tenant. The private one is encrypted with CREDENTIALS_KEY.
CREATE TABLE signing_keys (
    id         text PRIMARY KEY,                          -- the first characters of its hash
    tenant     text NOT NULL DEFAULT current_tenant(),
    sealed     bytea NOT NULL,
    public_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    retired_at timestamptz
);

-- Payments ----------------------------------------------------------------------------------------

-- What a source says it has sent: a batch total or the last number of a sequence.
CREATE TABLE source_claims (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant        text NOT NULL DEFAULT current_tenant(),
    source_name   text NOT NULL,
    business_date date NOT NULL,
    batch         text NOT NULL DEFAULT '',
    records       bigint,
    amount_minor  numeric,
    currency      text NOT NULL DEFAULT '',
    first_number  bigint,
    last_number   bigint,
    received_from text NOT NULL,
    received_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant, source_name, business_date, batch)
);
CREATE TABLE reconciliations (
    tenant        text NOT NULL DEFAULT current_tenant(),
    source_name   text NOT NULL,
    business_date date NOT NULL,
    batch         text NOT NULL DEFAULT '',
    status        text NOT NULL,                          -- complete, open, mismatch, no_claim
    figures       jsonb NOT NULL,
    checked_at    timestamptz NOT NULL DEFAULT now(),
    explained_by  text NOT NULL DEFAULT '',
    explanation   text NOT NULL DEFAULT '',
    PRIMARY KEY (tenant, source_name, business_date, batch)
);

-- Where networks are, from a list that the organization provides.
CREATE TABLE geo_networks (
    tenant      text NOT NULL DEFAULT current_tenant(),
    network     cidr NOT NULL,
    country     text NOT NULL DEFAULT '',
    city        text NOT NULL DEFAULT '',
    latitude    double precision,
    longitude   double precision,
    accuracy_km integer NOT NULL DEFAULT 100,
    role        text NOT NULL DEFAULT '' CHECK (role IN ('', 'trusted', 'vpn')),
    PRIMARY KEY (tenant, network)
);

-- Intelligence, capacity and managed services --------------------------------------------------------

CREATE TABLE shared_indicators (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant       text NOT NULL DEFAULT current_tenant(),
    kind         text NOT NULL,
    value        text NOT NULL,
    description  text NOT NULL,
    origin       text NOT NULL,
    license      text NOT NULL,
    marking      text NOT NULL CHECK (marking IN ('clear', 'green', 'amber', 'amber_strict', 'red')),
    confidence   smallint NOT NULL,
    valid_until  timestamptz NOT NULL,
    recipients   text[] NOT NULL,                         -- names of recipients
    status       text NOT NULL DEFAULT 'waiting'
                 CHECK (status IN ('waiting', 'shared', 'rejected', 'revoked')),
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    decided_by   text NOT NULL DEFAULT '',
    modified_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE shared_reads (
    tenant    text NOT NULL DEFAULT current_tenant(),
    recipient text NOT NULL,
    ts        timestamptz NOT NULL DEFAULT now(),
    objects   integer NOT NULL
);

-- One row a day, for the forecast and for the account of a customer.
CREATE TABLE usage_daily (
    tenant        text NOT NULL DEFAULT current_tenant(),
    day           date NOT NULL,
    events        bigint NOT NULL,
    raw_bytes     bigint NOT NULL,
    stored_bytes  bigint NOT NULL,
    alerts        bigint NOT NULL,
    cases         bigint NOT NULL,
    searches      bigint NOT NULL,
    ai_requests   bigint NOT NULL,
    ai_tokens     bigint NOT NULL,
    ai_cost       numeric(14, 6) NOT NULL,
    users         integer NOT NULL,
    PRIMARY KEY (tenant, day)
);
-- A person of the provider who may look into a tenant, for a reason and a time.
CREATE TABLE oversight_grants (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant     text NOT NULL DEFAULT current_tenant(),    -- the tenant that is looked into
    supervisor text NOT NULL,
    reason     text NOT NULL,
    granted_by text NOT NULL,
    granted_at timestamptz NOT NULL DEFAULT now(),
    ends_at    timestamptz NOT NULL,
    ended_at   timestamptz
);

-- Language models -----------------------------------------------------------------------------------

-- In a table of its own: version 0.5 reads every column of ai_providers, and stops at one that it does
-- not know. So a way back stays possible.
CREATE TABLE ai_provider_rules (
    provider_id     uuid PRIMARY KEY REFERENCES ai_providers ON DELETE CASCADE,
    tenant          text NOT NULL DEFAULT current_tenant(),
    revision        text NOT NULL DEFAULT '',
    region          text NOT NULL DEFAULT '',
    data_class      text NOT NULL DEFAULT '',             -- the highest class it may see
    purposes        text[] NOT NULL DEFAULT '{}',         -- empty: every purpose
    context_tokens  integer NOT NULL DEFAULT 0,
    concurrency     integer NOT NULL DEFAULT 4,
    requests_per_minute integer NOT NULL DEFAULT 0,
    price_in        numeric(12, 6) NOT NULL DEFAULT 0,    -- for a million tokens
    price_out       numeric(12, 6) NOT NULL DEFAULT 0,
    budget_month    numeric(12, 2) NOT NULL DEFAULT 0,    -- 0: no limit
    terms           jsonb NOT NULL DEFAULT '{}',
    approved_by     text NOT NULL DEFAULT '',
    approved_at     timestamptz,
    approved_until  timestamptz,
    approved_for    text NOT NULL DEFAULT ''              -- the model and address that somebody approved
);
ALTER TABLE ai_log
    ADD COLUMN revision       text NOT NULL DEFAULT '',
    ADD COLUMN prompt_version text NOT NULL DEFAULT '',
    ADD COLUMN decision       text NOT NULL DEFAULT '',
    ADD COLUMN failure        text NOT NULL DEFAULT '',
    ADD COLUMN cost           numeric(14, 6) NOT NULL DEFAULT 0,
    ADD COLUMN usage_known    boolean NOT NULL DEFAULT true,
    ADD COLUMN evidence       text[] NOT NULL DEFAULT '{}';
CREATE INDEX ai_log_provider ON ai_log (tenant, provider, ts DESC);

-- What the assistant wrote for a person to accept. Nothing here changes anything by itself.
CREATE TABLE ai_drafts (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    workflow    text NOT NULL,
    subject     text NOT NULL,
    content     jsonb NOT NULL,
    provider    text NOT NULL,
    model       text NOT NULL,
    status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'accepted', 'edited', 'rejected')),
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    decided_by  text NOT NULL DEFAULT '',
    decided_at  timestamptz,
    correction  text NOT NULL DEFAULT '',                 -- what a person wrote instead
    reason      text NOT NULL DEFAULT ''
);
CREATE INDEX ai_drafts_recent ON ai_drafts (tenant, created_at DESC);

-- SOC 2 and audits ---------------------------------------------------------------------------------

ALTER TABLE controls
    ADD COLUMN details jsonb NOT NULL DEFAULT '{}';       -- objective, risk, frequency, tests and more
CREATE TABLE control_tests (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    control_id  uuid NOT NULL REFERENCES controls ON DELETE CASCADE,
    kind        text NOT NULL CHECK (kind IN ('design', 'operation')),
    from_ts     timestamptz NOT NULL,
    to_ts       timestamptz NOT NULL,
    population  bigint NOT NULL,
    population_query text NOT NULL DEFAULT '',
    sample      jsonb NOT NULL DEFAULT '[]',
    seed        text NOT NULL DEFAULT '',                 -- the same seed draws the same sample
    result      text NOT NULL DEFAULT 'open' CHECK (result IN ('open', 'passed', 'exception', 'not_testable')),
    note        text NOT NULL DEFAULT '',
    exceptions  integer NOT NULL DEFAULT 0,
    action      text NOT NULL DEFAULT '',
    action_due  date,
    retest_of   uuid REFERENCES control_tests ON DELETE SET NULL,
    tested_by   text NOT NULL,
    tested_at   timestamptz NOT NULL DEFAULT now(),
    reviewed_by text NOT NULL DEFAULT '',
    reviewed_at timestamptz
);
CREATE INDEX control_tests_control ON control_tests (control_id, tested_at DESC);

DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['config_records', 'config_history', 'elevations', 'account_links',
                                'access_reviews', 'access_review_items', 'passkeys', 'export_requests',
                                'playbook_runs', 'playbook_steps', 'endpoint_questions', 'ticket_links',
                                'case_tasks', 'handovers', 'legal_holds', 'custody_log',
                                'evidence_archives', 'signing_keys', 'source_claims',
                                'reconciliations', 'geo_networks', 'shared_indicators', 'shared_reads',
                                'usage_daily', 'oversight_grants', 'ai_drafts', 'control_tests',
                                'ai_provider_rules'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', name);
        EXECUTE format('CREATE POLICY own_tenant ON %I USING (tenant = current_tenant()) '
                       'WITH CHECK (tenant = current_tenant())', name);
    END LOOP;
END $$;

-- Cases in a compartment --------------------------------------------------------------------------

-- The application names the compartments that a person is not in. Nothing else of such a case shows
-- either: its alerts, notes, evidence, tasks and tickets follow the case. A program that names none
-- at all, such as version 0.5 after a way back, sees no case in any compartment.
CREATE FUNCTION is_visible(compartment text) RETURNS boolean LANGUAGE sql STABLE AS
$$ SELECT compartment = '' OR (current_setting('app.hidden_compartments', true) IS NOT NULL
       AND NOT compartment = ANY (string_to_array(current_setting('app.hidden_compartments', true), ','))) $$;
CREATE POLICY compartments ON cases AS RESTRICTIVE USING (is_visible(compartment));
DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['case_alerts', 'case_evidence', 'case_activity', 'case_pauses',
                                'case_tasks', 'ticket_links'] LOOP
        EXECUTE format('CREATE POLICY compartments ON %I AS RESTRICTIVE USING (EXISTS '
                       '(SELECT 1 FROM cases c WHERE c.id = case_id))', name);
    END LOOP;
END $$;
-- Numbers count all cases, also those that the person who opens one cannot see.
CREATE FUNCTION next_case_number() RETURNS integer LANGUAGE sql SECURITY DEFINER
    SET app.hidden_compartments TO '' SET search_path TO public, pg_temp AS
$$ SELECT coalesce(max(number), 0)::integer + 1 FROM cases WHERE tenant = current_tenant() $$;
-- Version 0.5 counts only the cases that it sees, so the database gives the number.
CREATE FUNCTION give_case_number() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN NEW.number := next_case_number(); RETURN NEW; END $$;
CREATE TRIGGER give_case_number BEFORE INSERT ON cases FOR EACH ROW EXECUTE FUNCTION give_case_number();

CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON custody_log
    FOR EACH ROW EXECUTE FUNCTION refuse_change();
