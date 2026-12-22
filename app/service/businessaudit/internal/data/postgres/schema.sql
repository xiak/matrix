-- One schema per enterprise. Only the offline provisioning identity can
-- change grants or the accepted limits.
CREATE TABLE IF NOT EXISTS workspace(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 space text NOT NULL UNIQUE, plan_revision text NOT NULL,
 daily_limit bigint NOT NULL CHECK(daily_limit>0),
 max_event_bytes integer NOT NULL CHECK(max_event_bytes BETWEEN 1 AND 4096),
 max_pending bigint NOT NULL CHECK(max_pending>0),
 admission_generation bigint NOT NULL DEFAULT 1 CHECK(admission_generation>0),
 runtime_login text NOT NULL, closed_at timestamptz
);
ALTER TABLE workspace ADD COLUMN IF NOT EXISTS admission_lock boolean NOT NULL DEFAULT true CHECK(admission_lock);
ALTER TABLE workspace ADD COLUMN IF NOT EXISTS projection_move jsonb;
ALTER TABLE workspace ADD COLUMN IF NOT EXISTS projection_reply jsonb;
CREATE TABLE IF NOT EXISTS evidence(
 space text NOT NULL REFERENCES workspace(space), source text NOT NULL,
 seq bigint NOT NULL CHECK(seq>0),
 event_id text NOT NULL, received_at timestamptz NOT NULL,
 payload jsonb NOT NULL, receipt jsonb NOT NULL,
 digest text NOT NULL,
 PRIMARY KEY(source,seq), UNIQUE(source,event_id),
 CHECK ((receipt->>'sequence')::bigint=seq AND receipt->>'source'=source
        AND receipt->>'workspace'=space AND receipt->>'eventId'=event_id
        AND receipt->>'digest'=digest AND payload->>'eventId'=event_id)
);
CREATE INDEX IF NOT EXISTS admission_second ON evidence(received_at);
CREATE TABLE IF NOT EXISTS notification_receipts(
 binding text NOT NULL, reference text NOT NULL, message_id text NOT NULL,
 PRIMARY KEY(binding,reference)
);
CREATE TABLE IF NOT EXISTS consumption(
 day date PRIMARY KEY, accepted bigint NOT NULL CHECK(accepted>0),
 event_bytes bigint NOT NULL CHECK(event_bytes>0)
);
CREATE TABLE IF NOT EXISTS deliveries(
 source text NOT NULL, seq bigint NOT NULL,
 PRIMARY KEY(source,seq), FOREIGN KEY(source,seq) REFERENCES evidence
);
-- Rebuilding a large replica uses one bounded cursor per source. Never
-- recreate the intake queue or meter the evidence a second time.
CREATE TABLE IF NOT EXISTS rebuilds(
 source text PRIMARY KEY, next_seq bigint NOT NULL CHECK(next_seq>0),
 through_seq bigint NOT NULL CHECK(through_seq>=next_seq),
 FOREIGN KEY(source,through_seq) REFERENCES evidence
);
CREATE TABLE IF NOT EXISTS exports(
 id text PRIMARY KEY, request jsonb NOT NULL, expires timestamptz NOT NULL,
 approver jsonb, approved_at timestamptz, consumed_at timestamptz, content_digest text,
 CHECK(request->>'id'=id),
 CHECK((approver IS NULL)=(approved_at IS NULL)),
 CHECK(approver IS NULL OR approver->>'subject'<>request->'requestedBy'->>'subject'),
 CHECK(approved_at IS NULL OR approved_at<expires),
 CHECK((consumed_at IS NULL)=(content_digest IS NULL)),
 CHECK(consumed_at IS NULL OR (approved_at IS NOT NULL AND consumed_at>=approved_at AND consumed_at<expires))
);
