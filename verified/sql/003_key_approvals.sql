-- Two-person approval for key changes (ticket E1). A request needs approvals
-- from two different accounts before it can be carried out.

CREATE TABLE key_requests (
    id           bigserial PRIMARY KEY,
    action       text NOT NULL
        CHECK (action IN ('add_signing_key','set_current_signing','retire_signing_key','destroy_signing_key')),
    key_id       char(1) NOT NULL,
    reason       text NOT NULL CHECK (length(reason) BETWEEN 5 AND 500),
    requested_by uuid NOT NULL REFERENCES accounts(id),
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','executed','cancelled')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    executed_at  timestamptz,
    executed_by  uuid REFERENCES accounts(id)
);

CREATE TABLE key_approvals (
    request_id   bigint NOT NULL REFERENCES key_requests(id),
    approver_id  uuid NOT NULL REFERENCES accounts(id),
    approved_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (request_id, approver_id)
);
