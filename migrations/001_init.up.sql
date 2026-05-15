-- 001_init: initial schema. Portable SQL (SQLite, MySQL 8+, PostgreSQL 13+).

CREATE TABLE policy_versions (
    policy_id      VARCHAR(64)  NOT NULL,
    version        INTEGER      NOT NULL,
    ir_json        TEXT         NOT NULL,
    ir_hash        CHAR(64)     NOT NULL,
    status         VARCHAR(16)  NOT NULL,
    created_at     VARCHAR(32)  NOT NULL,
    created_by     VARCHAR(128) NOT NULL,
    change_note    TEXT,
    PRIMARY KEY (policy_id, version),
    CHECK (status IN ('draft', 'active', 'archived')),
    CHECK (version >= 1)
);

CREATE INDEX idx_policy_versions_status ON policy_versions(status);
CREATE INDEX idx_policy_versions_created_at ON policy_versions(created_at);

CREATE TABLE violations (
    id                CHAR(26)     PRIMARY KEY,
    policy_id         VARCHAR(64)  NOT NULL,
    policy_version    INTEGER      NOT NULL,
    severity          VARCHAR(8)   NOT NULL,
    component_name    VARCHAR(255) NOT NULL,
    component_version VARCHAR(255) NOT NULL,
    component_purl    VARCHAR(512),
    project_id        VARCHAR(64),
    evidence_json     TEXT         NOT NULL,
    evaluated_at      VARCHAR(32)  NOT NULL,
    input_hash        CHAR(64),
    state             VARCHAR(16)  NOT NULL,
    original_severity VARCHAR(8),
    override_id       CHAR(26),
    override_action   VARCHAR(32),
    CHECK (severity IN ('FAIL', 'WARN', 'INFO')),
    CHECK (state IN ('open', 'suppressed', 'resolved')),
    CHECK (override_action IS NULL OR override_action IN ('change_severity', 'disable')),
    FOREIGN KEY (policy_id, policy_version)
        REFERENCES policy_versions(policy_id, version)
);

CREATE INDEX idx_violations_policy ON violations(policy_id, policy_version);
CREATE INDEX idx_violations_project ON violations(project_id);
CREATE INDEX idx_violations_evaluated_at ON violations(evaluated_at);
CREATE INDEX idx_violations_state ON violations(state);
CREATE INDEX idx_violations_component ON violations(component_name, component_version);

CREATE TABLE overrides (
    id                       CHAR(26)     PRIMARY KEY,
    policy_id                VARCHAR(64)  NOT NULL,
    project_id               VARCHAR(64)  NOT NULL,
    action                   VARCHAR(32)  NOT NULL,
    new_severity             VARCHAR(8),
    justification            TEXT         NOT NULL,
    created_by               VARCHAR(128) NOT NULL,
    created_at               VARCHAR(32)  NOT NULL,
    created_against_version  INTEGER      NOT NULL,
    approved_by              VARCHAR(128),
    approved_at              VARCHAR(32),
    state                    VARCHAR(16)  NOT NULL,
    expires_at               VARCHAR(32),
    revoked_by               VARCHAR(128),
    revoked_at               VARCHAR(32),
    revoke_reason            TEXT,
    CHECK (action IN ('change_severity', 'disable')),
    CHECK (state IN ('active', 'expired', 'revoked')),
    CHECK (new_severity IS NULL OR new_severity IN ('FAIL', 'WARN', 'INFO')),
    CHECK (action != 'change_severity' OR new_severity IS NOT NULL),
    CHECK (action != 'disable' OR new_severity IS NULL)
);

CREATE INDEX idx_overrides_policy_project ON overrides(policy_id, project_id);
CREATE INDEX idx_overrides_state ON overrides(state);
CREATE INDEX idx_overrides_expires_at ON overrides(expires_at);

CREATE TABLE audit_log (
    id          CHAR(26)     PRIMARY KEY,
    event_type  VARCHAR(64)  NOT NULL,
    entity_type VARCHAR(32)  NOT NULL,
    entity_id   VARCHAR(128) NOT NULL,
    detail_json TEXT,
    actor       VARCHAR(128) NOT NULL,
    occurred_at VARCHAR(32)  NOT NULL
);

CREATE INDEX idx_audit_entity ON audit_log(entity_type, entity_id);
CREATE INDEX idx_audit_occurred_at ON audit_log(occurred_at);
CREATE INDEX idx_audit_event_type ON audit_log(event_type);

CREATE TABLE system_state (
    key   VARCHAR(64) PRIMARY KEY,
    value INTEGER     NOT NULL
);

INSERT INTO system_state (key, value) VALUES ('policy_generation', 0);
