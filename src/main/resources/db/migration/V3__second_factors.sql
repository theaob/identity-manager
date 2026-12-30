create table authenticator_apps (
    user_id    uuid primary key references users (id) on delete cascade,
    -- Encrypted with IDM_SECRET_KEY, because the server has to read it again to check a code.
    secret     text        not null,
    -- The time step of the last accepted code, so that no code works twice.
    last_step  bigint      not null,
    created_at timestamptz not null default now()
);

-- For people who lose their second factor. Each code works once.
create table recovery_codes (
    user_id   uuid not null references users (id) on delete cascade,
    code_hash text not null,
    primary key (user_id, code_hash)
);

create table passkeys (
    id              uuid primary key,
    user_id         uuid        not null references users (id) on delete cascade,
    credential_id   bytea       not null unique,
    -- The credential with its public key, as the WebAuthn standard writes it.
    credential      bytea       not null,
    sign_count      bigint      not null,
    backup_eligible boolean     not null,
    backed_up       boolean     not null,
    name            text        not null,
    created_at      timestamptz not null default now(),
    last_used_at    timestamptz
);
create index passkeys_user on passkeys (user_id);
