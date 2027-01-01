-- Version 0.7: obligations, controls, findings, audits, reports with revisions, signed checkpoints of the
-- audit log, jobs, MCP and personal settings. Only new tables and columns, so version 0.6 still works
-- after a rollback that prepare_rollback has prepared.

-- Controls ----------------------------------------------------------------------------------------

-- One measurement of one control in one scope. A row never changes: a later one replaces it in the views.
CREATE TABLE control_results (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    control     text NOT NULL,                            -- the number in compliance/controls.yml
    control_sha text NOT NULL,                            -- of its definition at that time
    scope       text NOT NULL DEFAULT '',                 -- empty: the whole tenant
    state       text NOT NULL CHECK (state IN ('passed', 'failed', 'partial', 'unknown')),
    summary     text NOT NULL,
    measured    jsonb NOT NULL,                           -- population, passed, failing items, values
    evidence    jsonb NOT NULL DEFAULT '[]',
    from_ts     timestamptz NOT NULL,
    to_ts       timestamptz NOT NULL,
    measured_at timestamptz NOT NULL DEFAULT now(),
    valid_until timestamptz NOT NULL,
    made_by     text NOT NULL,                            -- platform, or a person
    method      text NOT NULL CHECK (method IN ('automated', 'manual')),
    reviewed_by text NOT NULL DEFAULT '',                 -- a manual result counts after a review
    reviewed_at timestamptz,
    trigger     text NOT NULL DEFAULT 'schedule'
);
CREATE INDEX control_results_latest ON control_results (tenant, control, scope, measured_at DESC);

CREATE TABLE control_exceptions (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant       text NOT NULL DEFAULT current_tenant(),
    control      text NOT NULL,
    scope        text NOT NULL DEFAULT '',
    reason       text NOT NULL,
    risk         text NOT NULL,
    compensating text NOT NULL DEFAULT '',
    until        timestamptz NOT NULL,
    status       text NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'approved', 'rejected', 'ended')),
    asked_by     text NOT NULL,
    asked_at     timestamptz NOT NULL DEFAULT now(),
    decided_by   text NOT NULL DEFAULT '',
    decided_at   timestamptz,
    ended_at     timestamptz
);

CREATE TABLE findings (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    number      integer NOT NULL,
    origin      text NOT NULL CHECK (origin IN ('control', 'audit', 'person')),
    issue       text NOT NULL,                            -- the same issue is one finding while it is open
    control     text NOT NULL DEFAULT '',
    scope       text NOT NULL DEFAULT '',
    audit_id    uuid,
    title       text NOT NULL,
    severity    text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    expected    text NOT NULL,
    actual      text NOT NULL,
    cause       text NOT NULL DEFAULT '',
    impact      text NOT NULL DEFAULT '',
    response    text NOT NULL DEFAULT '',                 -- of the management
    action      text NOT NULL DEFAULT '',
    residual    text NOT NULL DEFAULT '',
    owner       text NOT NULL DEFAULT '',
    due_at      timestamptz,
    status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'working', 'retest', 'closed')),
    evidence    jsonb NOT NULL DEFAULT '[]',
    seen        integer NOT NULL DEFAULT 1,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    closed_by   text NOT NULL DEFAULT '',
    closed_at   timestamptz,
    reopened    integer NOT NULL DEFAULT 0,
    told_at     timestamptz,                              -- that it is late
    UNIQUE (tenant, number)
);
CREATE UNIQUE INDEX findings_one_open ON findings (tenant, issue, scope) WHERE status <> 'closed';
-- What was written stays: every change of a finding with the values before and after.
CREATE TABLE finding_events (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant     text NOT NULL DEFAULT current_tenant(),
    finding_id uuid NOT NULL REFERENCES findings ON DELETE RESTRICT,
    ts         timestamptz NOT NULL DEFAULT now(),
    step       text NOT NULL,
    actor      text NOT NULL,
    details    jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX finding_events_finding ON finding_events (finding_id, id);

-- Duties to tell an authority about an incident. OriSOC counts the time and never sends anything.
CREATE TABLE notification_duties (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant       text NOT NULL DEFAULT current_tenant(),
    case_id      uuid NOT NULL REFERENCES cases ON DELETE RESTRICT,
    obligation   uuid NOT NULL,                           -- config_records
    obligation_version integer NOT NULL,
    clause       text NOT NULL,
    stage        text NOT NULL CHECK (stage IN ('initial', 'intermediate', 'final')),
    recipient    text NOT NULL,
    clock_from   timestamptz NOT NULL,
    clock_why    text NOT NULL,                           -- which moment the time counts from
    deadline     timestamptz NOT NULL,
    status       text NOT NULL DEFAULT 'assessing'
                 CHECK (status IN ('assessing', 'not_needed', 'preparing', 'approved', 'sent', 'missed')),
    assessment   text NOT NULL DEFAULT '',
    assessed_by  text NOT NULL DEFAULT '',
    assessed_at  timestamptz,
    draft        text NOT NULL DEFAULT '',
    drafted_by   text NOT NULL DEFAULT '',
    approved_by  text NOT NULL DEFAULT '',
    approved_at  timestamptz,
    receipt      text NOT NULL DEFAULT '',                -- what the authority answered, entered by a person
    sent_by      text NOT NULL DEFAULT '',
    sent_at      timestamptz,
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    told_at      timestamptz,
    UNIQUE (tenant, case_id, obligation, clause, stage)
);
CREATE TABLE duty_events (
    id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant  text NOT NULL DEFAULT current_tenant(),
    duty_id uuid NOT NULL REFERENCES notification_duties ON DELETE RESTRICT,
    ts      timestamptz NOT NULL DEFAULT now(),
    step    text NOT NULL,
    actor   text NOT NULL,
    details jsonb NOT NULL DEFAULT '{}'
);

-- Restricted referrals, for fraud, money laundering, privacy or personnel: only people with a right of
-- its own read them, and nothing of them shows in counts for others.
CREATE TABLE referrals (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    kind        text NOT NULL CHECK (kind IN ('fraud', 'aml', 'privacy', 'personnel', 'legal')),
    title       text NOT NULL,
    facts       text NOT NULL,
    case_id     uuid REFERENCES cases ON DELETE RESTRICT,
    alert_ids   uuid[] NOT NULL DEFAULT '{}',
    assigned_to text NOT NULL DEFAULT '',
    status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'assessing', 'reported', 'no_action', 'closed')),
    decision    text NOT NULL DEFAULT '',
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    decided_by  text NOT NULL DEFAULT '',
    decided_at  timestamptz
);

-- Audits ------------------------------------------------------------------------------------------

CREATE TABLE audit_samples (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    audit_id    uuid NOT NULL,
    title       text NOT NULL,
    population  text NOT NULL,
    from_ts     timestamptz NOT NULL,
    to_ts       timestamptz NOT NULL,
    cutoff      timestamptz NOT NULL,
    rules       text NOT NULL,                            -- what is in the population and what is not
    counted     bigint NOT NULL,
    by_source   jsonb NOT NULL,
    missing     jsonb NOT NULL,                           -- intervals and sources without data
    population_sha text NOT NULL,
    frozen      bytea NOT NULL,                           -- every item of the population, packed, to draw again
    method      text NOT NULL CHECK (method IN ('full', 'random', 'systematic', 'stratified', 'risk', 'judgment')),
    size        integer NOT NULL,
    seed        text NOT NULL DEFAULT '',
    rationale   text NOT NULL,
    limits      text NOT NULL DEFAULT '',
    items       jsonb NOT NULL,                           -- with the result of each
    replaced    jsonb NOT NULL DEFAULT '[]',
    status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'done', 'reviewed')),
    conclusion  text NOT NULL DEFAULT '',
    made_by     text NOT NULL,
    made_at     timestamptz NOT NULL DEFAULT now(),
    reviewed_by text NOT NULL DEFAULT '',
    reviewed_at timestamptz
);
CREATE INDEX audit_samples_audit ON audit_samples (audit_id);
CREATE TABLE audit_requests (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    audit_id    uuid NOT NULL,
    title       text NOT NULL,
    details     text NOT NULL DEFAULT '',
    asked_of    text NOT NULL,
    due_at      timestamptz,
    status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'answered', 'accepted', 'returned')),
    answer      text NOT NULL DEFAULT '',
    evidence    jsonb NOT NULL DEFAULT '[]',
    asked_by    text NOT NULL,
    asked_at    timestamptz NOT NULL DEFAULT now(),
    answered_by text NOT NULL DEFAULT '',
    answered_at timestamptz,
    decided_by  text NOT NULL DEFAULT ''
);

-- Reports -----------------------------------------------------------------------------------------

-- One run of a template. Its snapshot never changes. A correction is a new row that names the old one.
CREATE TABLE report_runs (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant        text NOT NULL DEFAULT current_tenant(),
    template      text NOT NULL,
    template_version text NOT NULL,
    title         text NOT NULL,
    audience      text NOT NULL,
    class         text NOT NULL DEFAULT 'internal' CHECK (class IN ('internal', 'confidential', 'restricted')),
    parameters    jsonb NOT NULL,
    from_ts       timestamptz NOT NULL,
    to_ts         timestamptz NOT NULL,
    status        text NOT NULL DEFAULT 'queued' CHECK (status IN
                  ('queued', 'running', 'draft', 'reviewed', 'final', 'superseded', 'failed', 'cancelled')),
    snapshot      jsonb,
    snapshot_at   timestamptz,
    sha256        text NOT NULL DEFAULT '',
    needs         text[] NOT NULL DEFAULT '{}',           -- rights that a reader has to have
    sight         text NOT NULL DEFAULT '',               -- what the maker could see: another sight, another report
    revision      integer NOT NULL DEFAULT 1,
    corrects      uuid REFERENCES report_runs ON DELETE RESTRICT,
    why           text NOT NULL DEFAULT '',
    narrative     jsonb,
    language      text NOT NULL DEFAULT 'en',
    schedule_id   uuid,
    period_key    text NOT NULL DEFAULT '',
    made_by       text NOT NULL,
    made_at       timestamptz NOT NULL DEFAULT now(),
    reviewed_by   text NOT NULL DEFAULT '',
    reviewed_at   timestamptz,
    approved_by   text NOT NULL DEFAULT '',
    approved_at   timestamptz,
    duration_ms   integer NOT NULL DEFAULT 0,
    problem       text NOT NULL DEFAULT '',
    attempts      integer NOT NULL DEFAULT 0
);
CREATE INDEX report_runs_recent ON report_runs (tenant, made_at DESC);
-- The same schedule makes one report for each period, however often it is tried.
CREATE UNIQUE INDEX report_runs_once ON report_runs (tenant, schedule_id, period_key)
    WHERE schedule_id IS NOT NULL AND corrects IS NULL;
CREATE TABLE report_links (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant     text NOT NULL DEFAULT current_tenant(),
    run_id     uuid NOT NULL REFERENCES report_runs ON DELETE CASCADE,
    form       text NOT NULL,
    recipient  text NOT NULL,                             -- an account of this tenant
    is_release boolean NOT NULL DEFAULT false,            -- a person gave it to somebody without the rights
    why        text NOT NULL DEFAULT '',
    made_by    text NOT NULL,
    made_at    timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    max_uses   integer NOT NULL DEFAULT 5,
    uses       integer NOT NULL DEFAULT 0,
    revoked_at timestamptz,
    revoked_by text NOT NULL DEFAULT ''
);
CREATE TABLE report_access (
    id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant  text NOT NULL DEFAULT current_tenant(),
    run_id  uuid NOT NULL,
    ts      timestamptz NOT NULL DEFAULT now(),
    actor   text NOT NULL,
    what    text NOT NULL,                                -- view, download, link, denied
    form    text NOT NULL DEFAULT '',
    details jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX report_access_run ON report_access (run_id, id);

-- The audit log ------------------------------------------------------------------------------------

-- A signed sum over every record of a time, chained to the one before it.
CREATE TABLE audit_checkpoints (
    tenant     text NOT NULL DEFAULT current_tenant(),
    number     bigint NOT NULL,
    from_ts    timestamptz NOT NULL,
    to_ts      timestamptz NOT NULL,
    records    bigint NOT NULL,
    root       text NOT NULL,                             -- over the hashes of the records
    writers    jsonb NOT NULL,                            -- the last number of each process that wrote
    gaps       jsonb NOT NULL DEFAULT '[]',               -- numbers that never arrived
    previous   text NOT NULL,
    hash       text NOT NULL,
    key_id     text NOT NULL,
    signature  text NOT NULL,
    made_at    timestamptz NOT NULL DEFAULT now(),
    copied_at  timestamptz,                               -- an independent receiver confirmed it
    problem    text NOT NULL DEFAULT '',
    PRIMARY KEY (tenant, number)
);

-- Work that takes longer than a request ---------------------------------------------------------------

CREATE TABLE jobs (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL DEFAULT current_tenant(),
    kind        text NOT NULL,
    title       text NOT NULL,
    status      text NOT NULL DEFAULT 'queued'
                CHECK (status IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    progress    smallint NOT NULL DEFAULT 0,
    result      jsonb,
    problem     text NOT NULL DEFAULT '',
    stop_asked  boolean NOT NULL DEFAULT false,
    idempotency text,
    made_by     text NOT NULL,
    made_at     timestamptz NOT NULL DEFAULT now(),
    started_at  timestamptz,
    finished_at timestamptz,
    UNIQUE (tenant, made_by, idempotency)
);

-- Personal settings: the board after the sign-in, favorites and unfinished changes.
CREATE TABLE personal (
    tenant     text NOT NULL DEFAULT current_tenant(),
    owner      text NOT NULL,
    key        text NOT NULL,
    value      jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, owner, key)
);

-- Questions of OriSOC to servers that speak MCP, and of their clients to OriSOC.
CREATE TABLE mcp_calls (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant      text NOT NULL DEFAULT current_tenant(),
    ts          timestamptz NOT NULL DEFAULT now(),
    direction   text NOT NULL CHECK (direction IN ('out', 'in')),
    server      text NOT NULL,
    tool        text NOT NULL,
    arguments   jsonb NOT NULL,
    state       text NOT NULL,                            -- found, no_record, stale, denied, quota, unavailable, ...
    actor       text NOT NULL,
    duration_ms integer NOT NULL DEFAULT 0,
    sha256      text NOT NULL DEFAULT '',                 -- of the answer
    problem     text NOT NULL DEFAULT ''
);
CREATE INDEX mcp_calls_recent ON mcp_calls (tenant, ts DESC);

-- Playbooks --------------------------------------------------------------------------------------------

-- The branches of a run that are on their way at the same time.
CREATE TABLE playbook_branches (
    id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant   text NOT NULL DEFAULT current_tenant(),
    run_id   uuid NOT NULL REFERENCES playbook_runs ON DELETE CASCADE,
    fork     text NOT NULL,                               -- the step that began them
    visit    integer NOT NULL,                            -- the how manieth time it did
    name     text NOT NULL,
    child_id uuid NOT NULL REFERENCES playbook_runs ON DELETE CASCADE,
    UNIQUE (run_id, fork, visit, name)
);
ALTER TABLE playbook_runs ADD COLUMN parent_id uuid REFERENCES playbook_runs ON DELETE CASCADE;

-- The sixth version reads dashboards of the kind "board" strictly, so the new ones have a kind of their own.
-- Each old dashboard stays where it is for everybody, and its author gets a copy of it as a new board.
INSERT INTO config_records (tenant, kind, name, status, version, data, created_by, created_at, updated_by, updated_at)
SELECT r.tenant, 'console_board', r.name, r.status, 1, jsonb_build_object(
           'title', left(CASE WHEN length(r.name) < 2 THEN r.name || ' board' ELSE r.name END, 120),
           'about', left(coalesce(r.data->>'description', ''), 1000), 'hours', 24, 'query', '', 'owner', lower(r.created_by),
           'widgets', coalesce((
               SELECT jsonb_agg(jsonb_build_object(
                          'id', 'w' || p.n, 'title', p.v->>'title', 'x', (p.n - 1) % 3 * 4, 'y', (p.n - 1) / 3 * 4, 'w', 4, 'h', 4,
                          'type', CASE p.v->>'show' WHEN 'time' THEN 'series' WHEN 'top' THEN 'distribution' ELSE 'kpi' END,
                          'query', coalesce(p.v->>'query', ''), 'hours', coalesce((p.v->>'hours')::integer, 24),
                          'field', CASE WHEN p.v->>'show' = 'top' THEN coalesce(nullif(p.v->>'field', ''), 'user') ELSE '' END,
                          'warn_at', nullif((p.v->>'warn_at')::numeric, 0)) ORDER BY p.n)
               FROM jsonb_array_elements(r.data->'panels') WITH ORDINALITY AS p (v, n)), '[]'::jsonb)),
       r.created_by, r.created_at, r.updated_by, r.updated_at
FROM config_records r WHERE r.kind = 'board' AND r.status <> 'deleted';
INSERT INTO config_history (tenant, record_id, kind, name, version, status, data, change, actor)
SELECT tenant, id, kind, name, 1, status, data, 'created', created_by FROM config_records WHERE kind = 'console_board';

DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['control_results', 'control_exceptions', 'findings', 'finding_events',
                                'notification_duties', 'duty_events', 'referrals', 'audit_samples',
                                'audit_requests', 'report_runs', 'report_links', 'report_access',
                                'audit_checkpoints', 'jobs', 'personal', 'mcp_calls',
                                'playbook_branches'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', name);
        EXECUTE format('CREATE POLICY own_tenant ON %I USING (tenant = current_tenant()) '
                       'WITH CHECK (tenant = current_tenant())', name);
    END LOOP;
END $$;

-- What is evidence is only ever added. The application account cannot change or remove it.
CREATE FUNCTION only_add() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'rows of % cannot be changed or removed', TG_TABLE_NAME;
END $$;
CREATE TRIGGER only_add BEFORE UPDATE OR DELETE ON finding_events FOR EACH ROW EXECUTE FUNCTION only_add();
CREATE TRIGGER only_add BEFORE UPDATE OR DELETE ON duty_events FOR EACH ROW EXECUTE FUNCTION only_add();
CREATE TRIGGER only_add BEFORE UPDATE OR DELETE ON report_access FOR EACH ROW EXECUTE FUNCTION only_add();
CREATE FUNCTION keep_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.status IN ('reviewed', 'final', 'superseded') THEN
            RAISE EXCEPTION 'a report that somebody reviewed stays';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.sha256 <> '' AND (NEW.snapshot IS DISTINCT FROM OLD.snapshot OR NEW.sha256 <> OLD.sha256) THEN
        RAISE EXCEPTION 'the content of a report cannot be changed';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER keep_snapshot BEFORE UPDATE OR DELETE ON report_runs FOR EACH ROW EXECUTE FUNCTION keep_snapshot();
CREATE FUNCTION keep_checkpoint() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' OR (OLD.root, OLD.previous, OLD.hash, OLD.signature, OLD.records, OLD.from_ts, OLD.to_ts)
       IS DISTINCT FROM (NEW.root, NEW.previous, NEW.hash, NEW.signature, NEW.records, NEW.from_ts, NEW.to_ts) THEN
        RAISE EXCEPTION 'a checkpoint cannot be changed or removed';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER keep_checkpoint BEFORE UPDATE OR DELETE ON audit_checkpoints
    FOR EACH ROW EXECUTE FUNCTION keep_checkpoint();
