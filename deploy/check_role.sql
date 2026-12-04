-- Read-only database role for the check service (ticket E3).
-- Run as the PostgreSQL superuser, connected to the verified database, after
--   CREATE ROLE verified_check LOGIN PASSWORD '<a long random password>';
-- It can read the three tables a check needs (codes, short codes and the regulator's market holds), and nothing else: it cannot write
-- anywhere and cannot see accounts, the audit log, offline packs or batches.

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM verified_check;
GRANT USAGE ON SCHEMA public TO verified_check;
GRANT SELECT ON codes, short_codes, market_holds TO verified_check;
DO $$
BEGIN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO verified_check', current_database());
END
$$;
