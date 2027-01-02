# Identity manager

A standalone identity manager for an internal network. People sign in to their applications with one account. It has its own directory of users and groups, so it needs no Active Directory.

**This version covers phases 1 to 3:** installation, users, nested groups, administrator roles, an audit log, invitations, password reset, passkeys, authenticator apps, and signing in to other applications with OpenID Connect. Kerberos and importing users from Active Directory come in later phases.

## Install

You need Docker with Compose 2.24.4 or later. On Windows, run the commands below in WSL or Git Bash.

1. Make a folder for it and download the Compose file:

   ```bash
   mkdir identity-manager && cd identity-manager
   ```

   ```bash
   curl -fO https://raw.githubusercontent.com/theaob/identity-manager/main/compose.yaml
   ```

2. Create the settings file with a random database password and a random key for secrets in the database, and start.

   ```bash
   printf 'IDM_DB_PASSWORD=%s\nIDM_SECRET_KEY=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" > .env
   ```

   ```bash
   docker compose up -d
   ```

3. Read the setup code from the log. A new code is printed at each start until setup is finished.

   ```bash
   docker compose logs app
   ```

4. Open <http://localhost:8080> on the same machine, enter the code and create the first owner account. Then choose a second factor, which every administrator needs: a passkey or an authenticator app.

**Create a second owner soon**, so that one can help the other. Giving someone their first role cancels their open invitation, because another administrator may have made it, so create a new one afterwards. If no owner can sign in, see [Locked out](#locked-out).

The other settings are described in [.env.example](.env.example). To build the image yourself instead of downloading it, clone this repository and start with `docker compose -f compose.yaml -f compose.build.yaml up -d --build`.

## Update

Make a backup first (see below). **From version 0.1**, also add a key to the settings file and download the new Compose file:

```bash
echo "IDM_SECRET_KEY=$(openssl rand -hex 32)" >> .env
```

```bash
curl -fO https://raw.githubusercontent.com/theaob/identity-manager/main/compose.yaml
```

Administrators then add a second factor at their next sign-in. For every update:

```bash
docker compose pull
```

```bash
docker compose up -d
```

## Open it to the network

Until HTTPS is set up, the app only answers on the machine it runs on, because passwords must not cross the network unencrypted.

1. Get a certificate for the server's name from your internal certificate authority, and download the second Compose file:

   ```bash
   curl -fO https://raw.githubusercontent.com/theaob/identity-manager/main/compose.https.yaml
   ```

2. Save the certificate as `certs/tls.crt` (followed by any intermediate certificates) and its private key as `certs/tls.key` (PEM, without a passphrase).
3. Let the app's user (id 10001) read the key, and nobody else:

   ```bash
   sudo chown 10001 certs/tls.key && sudo chmod 400 certs/tls.key
   ```

4. Start with both files:

   ```bash
   docker compose -f compose.yaml -f compose.https.yaml up -d
   ```

The app now answers on port 443. Use both files in every later command too, and restart the app after renewing the certificate.

**Behind a reverse proxy instead?** Keep the default setup, let the proxy handle HTTPS, and set `IDM_FORWARD_HEADERS=native` in `.env`. Only do this if the proxy overwrites the `X-Forwarded-*` headers. Otherwise anyone can fake their address and get around the sign-in limits.

Either way, set `IDM_PUBLIC_URL` in `.env` to the address people use, such as `https://id.example.com`. Links in emails point there, and passkeys only work at that address. If the server's name changes later, people have to add new passkeys.

## Applications

Any application that supports **OpenID Connect** can let people sign in with their account here. An owner or an application administrator sets it up:

1. Set `IDM_PUBLIC_URL` first (see [above](#open-it-to-the-network)). Applications know this server by that address, so changing it later means changing the settings of every application.
2. Choose **Applications → New application**, and enter the sign-in address (also called redirect or callback URL) from the application's documentation.
3. Copy the client ID, the secret and the discovery address into the settings of the application. The secret is shown once.
4. Choose the groups that may open it, or open it to everyone. Members of groups inside these groups can open it too.

The application's server must be able to reach this one, and must trust its certificate. If the certificate comes from your own authority, most applications need that authority's certificate in their settings.

| Kind | For | How it signs in |
|---|---|---|
| Web application | Applications that run on a server | Secret, and PKCE unless you switch it off for an older application |
| Browser or mobile app | Applications without a server of their own | PKCE. They get no refresh token, so they send people back here, usually without a new password. |
| Service | Programs without a person | Secret, with the grant type `client_credentials` |

What an application learns depends on the scopes it asks for:

| Scope | Values |
|---|---|
| `openid` | `sub`: an ID that never changes. Applications should recognise people by it, because names and email addresses can change. |
| `profile` | `name`, `preferred_username` |
| `email` | `email`. An administrator entered it, and the person has not confirmed it. |
| `groups` | `groups`: the names of the person's groups, but only of those assigned to this application |

**Losing access.** When someone is disabled, resets their password or leaves the last group that opens an application, it can no longer refresh their sign-in or look them up here. Applications with a sign-out notice address are told within a few seconds. Others that follow the lifetime of their tokens notice within 15 minutes. An application that does neither may keep someone signed in until its own session ends. Getting the access back does not bring old sign-ins back.

**Signing out** of an application that supports it also ends the session here, and the other way round: signing out here, or ending a session under "Where you are signed in", ends the sign-ins to all applications that were opened from it. They notice it in the same way as a loss of access. A session here that times out ends nothing else.

**Sign-out notices.** An application can learn at once that a sign-in has ended, if it supports OpenID Connect Back-Channel Logout. Enter its back-channel logout URL as the address for sign-out notices. This server must be able to reach that address, and with https it must trust the certificate. In Docker it can be an internal one, such as `http://wiki:8080/backchannel-logout`. A notice that does not arrive is sent again for about 40 minutes. The log of this server then says what went wrong.

**Signing keys** are replaced every 90 days, and applications find the new one by themselves. If someone may have read a key, replace them all at once. People may have to sign in to their applications again:

```bash
docker compose exec db psql -U idm -c "delete from signing_keys"
```

To try it without a real application, run the sample in [e2e/sample-app.mjs](e2e/sample-app.mjs).

### Set up an application without the web interface

If you start an application together with this server, for example in one Compose file, both can get the same ID and secret from `.env`. Nobody has to copy them then. Add these to the environment of `app`:

```yaml
IDM_APPLICATIONS_WIKI_ID: wiki
IDM_APPLICATIONS_WIKI_SECRET: ${WIKI_SECRET}   # at least 32 characters, from: openssl rand -hex 32
IDM_APPLICATIONS_WIKI_NAME: Wiki
IDM_APPLICATIONS_WIKI_SIGN_IN_ADDRESSES: https://wiki.example.com/callback
IDM_APPLICATIONS_WIKI_EVERYONE: "true"
```

| Value | Meaning |
|---|---|
| `ID`, `NAME`, `SIGN_IN_ADDRESSES` | Required. Several addresses need commas between them. With an empty `ID`, the application is left out. |
| `SECRET` | Required, except for the kind `browser` |
| `KIND` | `web` (the default), `browser` or `service`. A service has no addresses. |
| `SIGN_OUT_ADDRESSES`, `SIGN_OUT_NOTICE_ADDRESS`, `HOME_ADDRESS` | Optional. The last one is the address to open. |
| `EVERYONE` | `true` opens it to everyone when it is created. After that, you choose in the web interface who may open it. |

`WIKI` only tells several applications apart. Any short name without underscores works. The server creates them when it starts, and brings them up to date at every later start. If the settings are wrong, it does not start, and the log says why. Without its settings, an application stays, and you can change or delete it in the web interface.


## Invitations and forgotten passwords

Nobody but the person ever knows their password. When you create a user, they get a link to choose one, or to set up a passkey instead. The link works once, for 7 days. Resetting a password works the same way: the old password stops working at once, and the link works for 24 hours.

- **With a mail server**, the app emails the links, and the sign-in page offers "Forgot password?". Set the `IDM_MAIL_*` values from [.env.example](.env.example) in `.env`.
- **Without one**, the app shows the link to the administrator, who passes it on in person or over a private channel.

## Second factors

People can add passkeys and an authenticator app on the My account page. **Everyone with an administrator role must have at least one**, and can do nothing else until then. For other users it is optional.

- **Passkeys** replace the password: the device checks the person's fingerprint, face or PIN. They need HTTPS and a server name (not an IP address), or `localhost`.
- **Authenticator apps** show a code to enter after the password.
- **Recovery codes** come with the first second factor. Each works once, after the password, instead of the passkey or the app. Someone without a password gets a password link first.

Someone who has lost all of these asks an administrator, who opens their page and chooses "Remove second factor". Only an owner can do this for another administrator. A password link does not remove the second factor.

## Locked out

If nobody can sign in as an owner, run this on the server with the username or email address of an owner:

```bash
docker compose exec app java -jar /app/identity-manager.jar recover the-username
```

It prints a link that works once, within an hour, to choose a new password. Using it also removes the owner's second factor, so they add a new one. The audit log records it.

## Browsers

The web interface is made with React and [Material UI](https://mui.com/material-ui/). It needs Chrome 117, Edge 121, Firefox 121, Safari 17 or later, and follows the light or dark setting of the device.

## Roles

| Role | Can do |
|---|---|
| Owner | Everything, including giving roles to others |
| User administrator | Manage users and groups, except accounts that hold a role |
| Application administrator | Manage applications and who can open them, and view users and groups |
| Auditor | View users, groups, applications and the audit log |

Users without a role can open their applications, and manage their own password, second factors and sessions. The last owner who is able to sign in cannot be removed or disabled. Users are disabled rather than deleted, so the audit log stays meaningful.

## Security defaults

- Passwords need at least 12 characters and are stored as Argon2id hashes. Of one-time links, recovery codes, and the secrets and tokens of applications, only a hash is stored too. Keys of authenticator apps and the keys that sign tokens are encrypted with `IDM_SECRET_KEY`, which is not in the database.
- Changes to second factors need a sign-in or a password check in the last 10 minutes, and end the person's other sessions.
- After 5 failed sign-ins for an account from one address, further tries wait 30 seconds, doubling up to 15 minutes. There are wider limits for each account and each address.
- Sessions end after 60 minutes without activity and after 12 hours in any case. Disabling a user, or resetting their password, ends their sessions at once.
- Tokens for applications last 15 minutes, and can be refreshed for up to 12 hours. Each use of a refresh token checks the account and its access again.
- The database refuses to change or delete audit entries. Someone with full control of the database could still remove that protection.

## Back up and restore

Keep a copy of `.env` in a safe place, apart from the database backups. Without its `IDM_SECRET_KEY`, everyone has to set up their authenticator app again, and sign in to their applications again. Everything else is in the database:

```bash
docker compose exec -T db pg_dump -U idm -Fc idm > idm.dump
```

To restore, stop the app, load the file, and start the app again:

```bash
docker compose stop app
```

```bash
docker compose exec -T db pg_restore -U idm -d idm --clean --if-exists < idm.dump
```

```bash
docker compose start app
```

## Develop

You need Java 21, Node 24 and Docker.

| Task | Command |
|---|---|
| Server tests (start their own PostgreSQL) | `./gradlew test` |
| Run the server; needs a PostgreSQL, `IDM_DB_*` and `IDM_SECRET_KEY` | `./gradlew bootRun` |
| Web interface with live reload | `cd web && npm ci && npm run dev` |
| One jar with the web interface inside | `./gradlew bootJar` |

The browser test runs the whole app from setup to audit log, so it needs a **new installation**. Pass it the code from the log:

```bash
cd e2e && npm ci && npx playwright install chromium && IDM_SETUP_CODE=the-code npm test
```

`src/main/kotlin/idm` has one folder per topic: `auth` (passwords, passkeys, second factors, one-time links, sessions, sign-in limits), `directory` (users and groups), `apps` (applications, OpenID Connect, signing keys), `audit`, `setup` and `common`. Database changes go in a new file in `src/main/resources/db/migration`; never edit one that has been released.

### Release a version

Set the version in `build.gradle.kts`, and push a tag with the same number, such as `v0.3.0`. GitHub runs all tests and then publishes `ghcr.io/theaob/identity-manager` for Intel and ARM computers, both under that version and as `latest`.
