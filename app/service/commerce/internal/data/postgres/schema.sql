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
GRANT USAGE ON SCHEMA commerce TO commerce_runtime;
GRANT SELECT ON commerce.active,commerce.periods TO commerce_runtime;
GRANT SELECT,INSERT ON commerce.quotes,commerce.confirmations,commerce.meter_facts TO commerce_runtime;
