-- Where this app tells an application that a sign-in has ended. Empty if the application does not want to know.
alter table applications add column sign_out_notice_uri text not null default '';

-- Who signed in to which application, and whether that still counts. Codes and tokens are in oauth2_authorization.
create table application_sign_ins (
    id             varchar(100) primary key references oauth2_authorization (id) on delete cascade,
    application_id uuid        not null references applications (id) on delete cascade,
    user_id        uuid        not null references users (id) on delete cascade,
    -- The number that the account had then. See users.
    auth_version   integer     not null,
    -- The sign-in here that it came from. Signing out here ends all that came from the same one.
    browser        text,
    created_at     timestamptz not null default now(),
    -- Final. Nothing brings an ended sign-in back.
    ended_at       timestamptz
);
create index application_sign_ins_user on application_sign_ins (user_id);
create index application_sign_ins_open on application_sign_ins (application_id) where ended_at is null;
create index application_sign_ins_browser on application_sign_ins (browser) where ended_at is null;

-- What applications still have to be told.
create table sign_out_notices (
    sign_in_id     varchar(100) primary key,
    application_id uuid        not null references applications (id) on delete cascade,
    user_id        uuid        not null,
    attempts       integer     not null default 0,
    due_at         timestamptz not null default now()
);
create index sign_out_notices_due on sign_out_notices (due_at);

-- Browser sign-ins that were ended, for a while. A sign-in to an application that began at the same moment ends too.
create table signed_out_browsers (
    browser text primary key,
    at      timestamptz not null default now()
);

-- Sessions and sign-ins from before do not know each other, so people sign in once more.
delete from oauth2_authorization;
delete from spring_session;
