-- C1: scan events can arrive through the write queue, and a job may be offered twice if a
-- worker stops half-way. The key makes the second insert a no-op. Events written directly
-- carry no key and are unaffected.
ALTER TABLE till_events ADD COLUMN event_key text;
CREATE UNIQUE INDEX till_events_key ON till_events (event_key) WHERE event_key IS NOT NULL;
