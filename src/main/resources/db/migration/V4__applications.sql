-- Applications that people sign in to through this app.
create table applications (
    id                uuid primary key,
    name              text        not null,
    -- WEB runs on a server and keeps a secret. BROWSER runs on the person's device and cannot.
    -- SERVICE signs in as itself, without a person.
    kind              text        not null check (kind in ('WEB', 'BROWSER', 'SERVICE')),
    client_id         text        not null unique,
    -- Only the hash is stored, so the secret can be shown just once.
    secret_hash       text,
    secret_created_at timestamptz,
    home_url          text        not null default '',
    redirect_uris     text[]      not null default '{}',
    sign_out_uris     text[]      not null default '{}',
    for_everyone      boolean     not null default false,
    require_pkce      boolean     not null default true,
    created_at        timestamptz not null default now(),
    updated_at        timestamptz not null default now(),
    check ((kind = 'BROWSER') = (secret_hash is null))
);
create unique index applications_name_key on applications (lower(name));

-- These groups may open the application, and it sees which of them a person is in.
create table application_groups (
    application_id uuid not null references applications (id) on delete cascade,
    group_id       uuid not null references groups (id) on delete cascade,
    primary key (application_id, group_id)
);
create index application_groups_group on application_groups (group_id);

-- Keys that sign the tokens for applications.
create table signing_keys (
    id         text primary key,
    -- Encrypted with IDM_SECRET_KEY.
    key        text        not null,
    created_at timestamptz not null default now()
);

-- Table from Spring Security's oauth2-authorization-schema.sql, with the types it names for PostgreSQL.
-- Codes and tokens are stored as hashes. See SignInStore.
create table oauth2_authorization (
    id                            varchar(100) not null primary key,
    registered_client_id          varchar(100) not null,
    principal_name                varchar(200) not null,
    authorization_grant_type      varchar(100) not null,
    authorized_scopes             varchar(1000),
    attributes                    text,
    state                         varchar(500),
    authorization_code_value      text,
    authorization_code_issued_at  timestamptz,
    authorization_code_expires_at timestamptz,
    authorization_code_metadata   text,
    access_token_value            text,
    access_token_issued_at        timestamptz,
    access_token_expires_at       timestamptz,
    access_token_metadata         text,
    access_token_type             varchar(100),
    access_token_scopes           varchar(1000),
    oidc_id_token_value           text,
    oidc_id_token_issued_at       timestamptz,
    oidc_id_token_expires_at      timestamptz,
    oidc_id_token_metadata        text,
    refresh_token_value           text,
    refresh_token_issued_at       timestamptz,
    refresh_token_expires_at      timestamptz,
    refresh_token_metadata        text,
    user_code_value               text,
    user_code_issued_at           timestamptz,
    user_code_expires_at          timestamptz,
    user_code_metadata            text,
    device_code_value             text,
    device_code_issued_at         timestamptz,
    device_code_expires_at        timestamptz,
    device_code_metadata          text
);
create index oauth2_authorization_client on oauth2_authorization (registered_client_id);
-- One for each column that the library may search at once. If one is missing, the others are of no use.
create index oauth2_authorization_state on oauth2_authorization (state) where state is not null;
create index oauth2_authorization_code on oauth2_authorization (authorization_code_value) where authorization_code_value is not null;
create index oauth2_authorization_access on oauth2_authorization (access_token_value) where access_token_value is not null;
create index oauth2_authorization_id on oauth2_authorization (oidc_id_token_value) where oidc_id_token_value is not null;
create index oauth2_authorization_refresh on oauth2_authorization (refresh_token_value) where refresh_token_value is not null;
create index oauth2_authorization_user on oauth2_authorization (user_code_value) where user_code_value is not null;
create index oauth2_authorization_device on oauth2_authorization (device_code_value) where device_code_value is not null;
