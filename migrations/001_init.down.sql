-- 001_init: teardown. Drop in reverse dependency order (violations -> policy_versions).

DROP TABLE system_state;
DROP TABLE audit_log;
DROP TABLE overrides;
DROP TABLE violations;
DROP TABLE policy_versions;
