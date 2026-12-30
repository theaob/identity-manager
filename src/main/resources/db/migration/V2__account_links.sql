-- One-time links that let someone choose a password: invitations, resets and recovery.
create table account_links (
    -- Only the hash is stored, so a copy of the database holds no usable links.
    token_hash text primary key,
    user_id    uuid        not null references users (id) on delete cascade,
    purpose    text        not null check (purpose in ('INVITATION', 'RESET', 'RECOVERY')),
    created_at timestamptz not null default now(),
    expires_at timestamptz not null
);
create index account_links_user on account_links (user_id);
