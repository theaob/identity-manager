create table users (
    id                   uuid primary key,
    username             text        not null,
    email                text        not null,
    display_name         text        not null,
    -- Which system owns the account. Only the app itself until the AD connector exists.
    owner                text        not null default 'APP' check (owner in ('APP')),
    external_id          text,
    password_hash        text,
    must_change_password boolean     not null default false,
    status               text        not null default 'ACTIVE' check (status in ('ACTIVE', 'DISABLED')),
    -- Raising this number ends every session the account has.
    auth_version         integer     not null default 1,
    last_sign_in_at      timestamptz,
    created_at           timestamptz not null default now(),
    updated_at           timestamptz not null default now()
);
create unique index users_username_key on users (lower(username));
create unique index users_email_key on users (lower(email));
create unique index users_external_key on users (owner, external_id) where external_id is not null;

create table user_roles (
    user_id uuid not null references users (id) on delete cascade,
    role    text not null check (role in ('OWNER', 'USER_ADMIN', 'APP_ADMIN', 'AUDITOR')),
    primary key (user_id, role)
);

create table groups (
    id          uuid primary key,
    name        text        not null,
    description text        not null default '',
    owner       text        not null default 'APP' check (owner in ('APP')),
    external_id text,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now()
);
create unique index groups_name_key on groups (lower(name));

create table group_users (
    group_id uuid not null references groups (id) on delete cascade,
    user_id  uuid not null references users (id) on delete cascade,
    primary key (group_id, user_id)
);
create index group_users_user on group_users (user_id);

create table group_children (
    parent_id uuid not null references groups (id) on delete cascade,
    child_id  uuid not null references groups (id) on delete cascade,
    primary key (parent_id, child_id),
    check (parent_id <> child_id)
);
create index group_children_child on group_children (child_id);

create table audit_events (
    id          bigint generated always as identity primary key,
    at          timestamptz not null default now(),
    action      text        not null,
    succeeded   boolean     not null,
    actor_id    uuid,
    actor_name  text,
    target_type text,
    target_id   uuid,
    target_name text,
    ip          text,
    details     jsonb       not null default '{}'
);
create index audit_events_target on audit_events (target_id, id desc);
create index audit_events_actor on audit_events (actor_id, id desc);

-- The audit log can only grow. This stops the app from changing history by mistake or through a bug.
create function audit_events_append_only() returns trigger language plpgsql as $$
begin
    raise exception 'audit_events is append-only';
end $$;
create trigger audit_events_no_change before update or delete on audit_events
    for each row execute function audit_events_append_only();
create trigger audit_events_no_truncate before truncate on audit_events
    for each statement execute function audit_events_append_only();

create table sign_in_throttle (
    key             text primary key,
    failures        integer     not null default 0,
    last_attempt_at timestamptz not null default now(),
    blocked_until   timestamptz
);

create table setup_state (
    only_row     boolean primary key default true check (only_row),
    code_hash    text,
    completed_at timestamptz
);
insert into setup_state default values;

-- Tables from Spring Session's schema-postgresql.sql.
create table spring_session (
    primary_id            char(36) not null primary key,
    session_id            char(36) not null,
    creation_time         bigint   not null,
    last_access_time      bigint   not null,
    max_inactive_interval int      not null,
    expiry_time           bigint   not null,
    principal_name        varchar(100)
);
create unique index spring_session_ix1 on spring_session (session_id);
create index spring_session_ix2 on spring_session (expiry_time);
create index spring_session_ix3 on spring_session (principal_name);

create table spring_session_attributes (
    session_primary_id char(36)     not null references spring_session (primary_id) on delete cascade,
    attribute_name     varchar(200) not null,
    attribute_bytes    bytea        not null,
    primary key (session_primary_id, attribute_name)
);
