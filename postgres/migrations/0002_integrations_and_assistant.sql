-- Version 0.4: integration management, attack chains, and the AI assistant.

-- Integrations --------------------------------------------------------------------------------

-- Passwords and tokens that were typed in the console, encrypted with CREDENTIALS_KEY, which is
-- not in this database. No API returns them.
CREATE TABLE credentials (
    tenant      text NOT NULL DEFAULT current_tenant(),
    name        text NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$'),
    description text NOT NULL DEFAULT '',
    sealed      bytea NOT NULL,
    updated_by  text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, name)
);

ALTER TABLE inputs
    ADD COLUMN integration  text NOT NULL DEFAULT '',   -- id in the integration catalog
    ADD COLUMN error_kind   text NOT NULL DEFAULT '',
    ADD COLUMN failures     integer NOT NULL DEFAULT 0, -- in a row
    ADD COLUMN last_success timestamptz,
    ADD COLUMN last_data    timestamptz,
    ADD COLUMN duration_ms  integer NOT NULL DEFAULT 0;

-- What went wrong while collecting, so that nobody has to read the logs of containers.
CREATE TABLE integration_log (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant    text NOT NULL DEFAULT current_tenant(),
    ts        timestamptz NOT NULL DEFAULT now(),
    subject   text NOT NULL,                            -- name of the input or log source
    kind      text NOT NULL,                            -- auth, network, api, data, config, other
    message   text NOT NULL,
    repeated  integer NOT NULL DEFAULT 1
);
CREATE INDEX integration_log_by_time ON integration_log (tenant, ts DESC);

-- A connection test runs in the service "inputs", because only it can reach the secrets, the
-- certificates and the networks that the real input will use.
CREATE TABLE input_tests (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant       text NOT NULL DEFAULT current_tenant(),
    kind         text NOT NULL,
    settings     jsonb NOT NULL,
    status       text NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'running', 'ok', 'failed')),
    result       jsonb NOT NULL DEFAULT '{}',
    requested_by text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX input_tests_waiting ON input_tests (created_at) WHERE status = 'waiting';

-- Attack chains -------------------------------------------------------------------------------

-- Alerts that belong together, because they share a user, a host or an address within a time.
CREATE TABLE attack_chains (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant     text NOT NULL DEFAULT current_tenant(),
    title      text NOT NULL,
    status     text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
    score      integer NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    alert_ids  uuid[] NOT NULL,
    entities   jsonb NOT NULL,
    stages     jsonb NOT NULL,
    case_id    uuid REFERENCES cases (id) ON DELETE SET NULL,
    alert_id   uuid,                                    -- the alert that was raised for the chain
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX attack_chains_by_time ON attack_chains (tenant, last_seen DESC);

-- Assistant -----------------------------------------------------------------------------------

CREATE TABLE ai_providers (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant          text NOT NULL DEFAULT current_tenant(),
    name            text NOT NULL,
    kind            text NOT NULL CHECK (kind IN ('openai_compatible', 'anthropic')),
    base_url        text NOT NULL,
    model           text NOT NULL,
    credential      text NOT NULL DEFAULT '',           -- a name in credentials
    is_local        boolean NOT NULL DEFAULT false,     -- the data does not leave the organization
    priority        integer NOT NULL DEFAULT 10,        -- the lowest number is asked first
    max_tokens      integer NOT NULL DEFAULT 2000,
    temperature     real,                               -- empty: the default of the model
    timeout_seconds integer NOT NULL DEFAULT 60,
    retries         integer NOT NULL DEFAULT 1,
    json_mode       boolean NOT NULL DEFAULT true,
    is_enabled      boolean NOT NULL DEFAULT true,
    updated_by      text NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant, name)
);

-- One row per tenant: what may leave the platform. Without a row, the settings of the server count.
CREATE TABLE ai_policy (
    tenant      text PRIMARY KEY DEFAULT current_tenant(),
    settings    jsonb NOT NULL,
    updated_by  text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE conversations (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant     text NOT NULL DEFAULT current_tenant(),
    owner      text NOT NULL,
    title      text NOT NULL,
    subject    jsonb NOT NULL DEFAULT '{}',             -- the alert or case it started from
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX conversations_by_owner ON conversations (tenant, owner, updated_at DESC);

CREATE TABLE messages (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant          text NOT NULL DEFAULT current_tenant(),
    conversation_id uuid NOT NULL REFERENCES conversations (id) ON DELETE CASCADE,
    ts              timestamptz NOT NULL DEFAULT now(),
    role            text NOT NULL CHECK (role IN ('user', 'assistant')),
    content         jsonb NOT NULL
);
CREATE INDEX messages_by_conversation ON messages (conversation_id, id);

-- Every request to a language model and what came back, as it was sent: after redaction.
CREATE TABLE ai_log (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant      text NOT NULL DEFAULT current_tenant(),
    ts          timestamptz NOT NULL DEFAULT now(),
    actor       text NOT NULL,
    purpose     text NOT NULL,
    provider    text NOT NULL,
    model       text NOT NULL,
    is_local    boolean NOT NULL,
    shared      text NOT NULL,                          -- question, aggregates, alerts or events
    outcome     text NOT NULL,
    duration_ms integer NOT NULL,
    tokens_in   integer NOT NULL DEFAULT 0,
    tokens_out  integer NOT NULL DEFAULT 0,
    request     text NOT NULL,
    response    text NOT NULL
);
CREATE INDEX ai_log_by_time ON ai_log (tenant, ts DESC);
CREATE TRIGGER append_only BEFORE UPDATE ON ai_log FOR EACH ROW EXECUTE FUNCTION refuse_change();

DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['credentials', 'integration_log', 'input_tests', 'attack_chains',
                                'ai_providers', 'ai_policy', 'conversations', 'messages', 'ai_log'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', name);
        EXECUTE format('CREATE POLICY own_tenant ON %I USING (tenant = current_tenant()) '
                       'WITH CHECK (tenant = current_tenant())', name);
    END LOOP;
END $$;
