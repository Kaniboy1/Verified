-- C1: the write queue. Writes that need not answer a person in the same instant go here,
-- and one worker applies them to the primary. Each job has an idempotency key, so a job
-- sent twice (a retry, or both sites) is applied once.
CREATE TABLE write_queue (
    id          bigserial PRIMARY KEY,
    kind        text NOT NULL,
    payload     jsonb NOT NULL,
    idem_key    text NOT NULL UNIQUE,
    status      text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','done','dead')),
    attempts    integer NOT NULL DEFAULT 0,
    run_after   timestamptz NOT NULL DEFAULT now(),
    enqueued_at timestamptz NOT NULL DEFAULT now(),
    claimed_at  timestamptz,
    done_at     timestamptz,
    last_error  text
);
CREATE INDEX write_queue_due ON write_queue (status, run_after);
