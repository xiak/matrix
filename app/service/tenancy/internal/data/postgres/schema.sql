CREATE SCHEMA IF NOT EXISTS tenancy;
REVOKE ALL ON SCHEMA tenancy FROM PUBLIC;
CREATE TABLE IF NOT EXISTS tenancy.installation (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 instance text NOT NULL,
 audience text NOT NULL,
 closed_at timestamptz
);
ALTER TABLE tenancy.installation
 ADD COLUMN IF NOT EXISTS plan_revision text NOT NULL DEFAULT '',
 ADD COLUMN IF NOT EXISTS enterprise_limit bigint NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS retention_hours bigint NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS tenancy.enterprises (
 id text PRIMARY KEY,
 name text NOT NULL,
 state text NOT NULL CHECK (state IN ('active','suspended','retained','purged')),
 version bigint NOT NULL CHECK(version>0),
 retain_until timestamptz,
 CHECK ((state IN ('retained','purged')) = (retain_until IS NOT NULL)),
 CHECK ((state='purged') = (name=''))
);
CREATE TABLE IF NOT EXISTS tenancy.invitations (
 enterprise text NOT NULL REFERENCES tenancy.enterprises,
 subject text NOT NULL,
 digest bytea NOT NULL UNIQUE CHECK (octet_length(digest)=32),
 version bigint NOT NULL,
 expires timestamptz NOT NULL,
 consumed boolean NOT NULL DEFAULT false,
 PRIMARY KEY (enterprise,subject)
);
CREATE TABLE IF NOT EXISTS tenancy.members (
 enterprise text NOT NULL REFERENCES tenancy.enterprises,
 subject text NOT NULL,
 enabled boolean NOT NULL DEFAULT true,
 password_hash bytea NOT NULL,
 failures int NOT NULL DEFAULT 0,
 retry_after timestamptz,
 PRIMARY KEY (enterprise,subject)
);
CREATE TABLE IF NOT EXISTS tenancy.sessions (
 digest bytea PRIMARY KEY CHECK (octet_length(digest)=32),
 enterprise text NOT NULL,
 subject text NOT NULL,
 version bigint NOT NULL,
 audience text NOT NULL,
 expires timestamptz NOT NULL,
 FOREIGN KEY(enterprise,subject) REFERENCES tenancy.members ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS sessions_subject ON tenancy.sessions(enterprise,subject);
CREATE INDEX IF NOT EXISTS sessions_expiry ON tenancy.sessions(expires);
CREATE TABLE IF NOT EXISTS tenancy.receipts (
 enterprise text NOT NULL REFERENCES tenancy.enterprises,
 action text NOT NULL,
 subject_digest bytea NOT NULL,
 version bigint NOT NULL,
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(enterprise,action,subject_digest,version)
);
GRANT USAGE ON SCHEMA tenancy TO tenancy_runtime;
GRANT SELECT, UPDATE(closed_at) ON tenancy.installation TO tenancy_runtime;
GRANT SELECT,INSERT,UPDATE ON tenancy.enterprises TO tenancy_runtime;
GRANT SELECT,INSERT,UPDATE,DELETE ON tenancy.invitations,tenancy.members,tenancy.sessions TO tenancy_runtime;
GRANT INSERT ON tenancy.receipts TO tenancy_runtime;
CREATE TABLE IF NOT EXISTS tenancy.notification_receipts(
 binding text NOT NULL, reference text NOT NULL, message_id text NOT NULL,
 PRIMARY KEY(binding,reference)
);
GRANT SELECT,INSERT ON tenancy.notification_receipts TO tenancy_runtime;
