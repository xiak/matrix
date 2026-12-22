CREATE SCHEMA IF NOT EXISTS commerce;
REVOKE ALL ON SCHEMA commerce FROM PUBLIC;

CREATE TABLE IF NOT EXISTS commerce.periods(
 period text PRIMARY KEY,
 basis jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS commerce.active(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 period text NOT NULL REFERENCES commerce.periods,
 fingerprint text NOT NULL
);
CREATE TABLE IF NOT EXISTS commerce.quotes(
 buyer text NOT NULL,
 id text NOT NULL,
 snapshot jsonb NOT NULL,
 expires timestamptz NOT NULL,
 PRIMARY KEY (buyer,id)
);
CREATE TABLE IF NOT EXISTS commerce.confirmations(
 buyer text NOT NULL,
 id text NOT NULL,
 actor text NOT NULL,
 confirmed timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (buyer,id),
 FOREIGN KEY (buyer,id) REFERENCES commerce.quotes
);
CREATE TABLE IF NOT EXISTS commerce.meter_facts(
 source text NOT NULL,
 id text NOT NULL,
 period text NOT NULL REFERENCES commerce.periods,
 meter text NOT NULL,
 fact jsonb NOT NULL,
 actor text NOT NULL,
 received timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(source,id)
);
CREATE INDEX IF NOT EXISTS meter_period ON commerce.meter_facts(period,meter);
-- One durable admission before dispatch. A timeout leaves an unmatched
-- admission for reconciliation instead of permitting another paid request.
CREATE TABLE IF NOT EXISTS commerce.token_estimates(
 binding text NOT NULL,
 call_id text NOT NULL,
 ordinal bigint NOT NULL CHECK (ordinal>0),
 estimate jsonb NOT NULL,
 actor text NOT NULL,
 PRIMARY KEY(binding,call_id),
 UNIQUE(binding,ordinal)
);
CREATE INDEX IF NOT EXISTS token_period ON commerce.token_estimates((estimate->>'period'));
CREATE TABLE IF NOT EXISTS commerce.token_receipts(
 binding text NOT NULL,
 call_id text NOT NULL,
 provider text NOT NULL,
 receipt_id text NOT NULL,
 receipt jsonb NOT NULL,
 settled timestamptz NOT NULL,
 PRIMARY KEY(binding,call_id),
 UNIQUE(provider,receipt_id),
 FOREIGN KEY(binding,call_id) REFERENCES commerce.token_estimates
);
GRANT USAGE ON SCHEMA commerce TO commerce_runtime;
GRANT SELECT,INSERT ON commerce.token_estimates,commerce.token_receipts TO commerce_runtime;
GRANT SELECT ON commerce.active,commerce.periods TO commerce_runtime;
GRANT SELECT,INSERT ON commerce.quotes,commerce.confirmations,commerce.meter_facts TO commerce_runtime;

CREATE TABLE IF NOT EXISTS commerce.solution_offers(
 buyer text NOT NULL, id text NOT NULL, snapshot jsonb NOT NULL, expires timestamptz NOT NULL,
 PRIMARY KEY(buyer,id)
);
CREATE TABLE IF NOT EXISTS commerce.solution_acceptances(
 buyer text NOT NULL, id text NOT NULL, actor text NOT NULL, confirmed timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(buyer,id), FOREIGN KEY(buyer,id) REFERENCES commerce.solution_offers
);
GRANT SELECT,INSERT ON commerce.solution_offers,commerce.solution_acceptances TO commerce_runtime;

-- Admission, release and metering evidence are immutable. The revision
-- checked by the buyer advances atomically with the two product receipts.
CREATE TABLE IF NOT EXISTS commerce.pool_history(
 pool text NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 snapshot jsonb NOT NULL,
 actor text NOT NULL,
 changed timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(pool,revision)
);
GRANT SELECT,INSERT ON commerce.pool_history TO commerce_runtime;

CREATE TABLE IF NOT EXISTS commerce.publication_history(
 revision bigint PRIMARY KEY CHECK(revision>0),
 snapshot jsonb NOT NULL CHECK((snapshot->>'revision')::bigint=revision),
 command jsonb NOT NULL, account text NOT NULL, actor text NOT NULL,
 changed timestamptz NOT NULL DEFAULT clock_timestamp()
);
GRANT SELECT,INSERT ON commerce.publication_history TO commerce_runtime;

CREATE TABLE IF NOT EXISTS commerce.delivery_quotes(
 account text NOT NULL, id text NOT NULL, actor text NOT NULL,
 snapshot jsonb NOT NULL, PRIMARY KEY(account,id)
);
CREATE TABLE IF NOT EXISTS commerce.delivery_bills(
 account text NOT NULL, id text NOT NULL, actor text NOT NULL,
 receipt jsonb NOT NULL, bill jsonb NOT NULL,
 starts timestamptz NOT NULL, ends timestamptz NOT NULL CHECK(ends>starts),
 resources text[] NOT NULL, meter text NOT NULL,
 first_count bigint NOT NULL, last_count bigint NOT NULL CHECK(last_count>first_count),
 PRIMARY KEY(account,id), FOREIGN KEY(account,id) REFERENCES commerce.delivery_quotes(account,id)
);
CREATE INDEX IF NOT EXISTS delivery_window ON commerce.delivery_bills(account,ends);
CREATE INDEX IF NOT EXISTS delivery_counts ON commerce.delivery_bills(account,meter,last_count);
GRANT SELECT,INSERT ON commerce.delivery_quotes, commerce.delivery_bills TO commerce_runtime;
