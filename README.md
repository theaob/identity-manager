# Identity manager

A standalone identity manager for an internal network. It has its own directory of users and groups, so it needs no Active Directory.

**This version covers phase 1:** installation, first-run setup, users, nested groups, administrator roles, password sign-in and an audit log. Signing in to *other* applications (OpenID Connect), Kerberos and importing users from Active Directory come in later phases.

## Install

You need Docker with Compose 2.24.4 or later. On Windows, run the commands below in WSL or Git Bash.

1. Make a folder for it and download the Compose file:

   ```bash
   mkdir identity-manager && cd identity-manager
   ```

   ```bash
   curl -fO https://raw.githubusercontent.com/theaob/identity-manager/main/compose.yaml
   ```

2. Create the settings file with a random database password, and start.

   ```bash
   echo "IDM_DB_PASSWORD=$(openssl rand -hex 24)" > .env
   ```

   ```bash
   docker compose up -d
   ```

3. Read the setup code from the log. A new code is printed at each start until setup is finished.

   ```bash
   docker compose logs app
   ```

4. Open <http://localhost:8080> on the same machine, enter the code and create the first owner account.

**Create a second owner soon**, so that one can help the other. If no owner can sign in, see [Locked out](#locked-out).

The other settings are described in [.env.example](.env.example). To build the image yourself instead of downloading it, clone this repository and start with `docker compose -f compose.yaml -f compose.build.yaml up -d --build`.

## Update

Make a backup first (see below). Then:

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

Either way, set `IDM_PUBLIC_URL` in `.env` to the address people use, such as `https://id.example.com`. Links in emails point there.

## Invitations and forgotten passwords

Nobody but the person ever knows their password. When you create a user, they get a link to choose one. The link works once, for 7 days. Resetting a password works the same way: the old password stops working at once, and the link works for 24 hours.

- **With a mail server**, the app emails the links, and the sign-in page offers "Forgot password?". Set the `IDM_MAIL_*` values from [.env.example](.env.example) in `.env`.
- **Without one**, the app shows the link to the administrator, who passes it on in person or over a private channel.

## Locked out

If nobody can sign in as an owner, run this on the server with the username or email address of an owner:

```bash
docker compose exec app java -jar /app/identity-manager.jar recover the-username
```

It prints a link that works once, within an hour, to choose a new password. The audit log records it.

## Browsers

The web interface is made with React and [Material UI](https://mui.com/material-ui/). It needs Chrome 117, Edge 121, Firefox 121, Safari 17 or later, and follows the light or dark setting of the device.

## Roles

| Role | Can do |
|---|---|
| Owner | Everything, including giving roles to others |
| User administrator | Manage users and groups, except accounts that hold a role |
| Application administrator | View users and groups (application settings come in phase 3) |
| Auditor | View users, groups and the audit log |

Users without a role can sign in and change their own password. The last owner who is able to sign in cannot be removed or disabled. Users are disabled rather than deleted, so the audit log stays meaningful.

## Security defaults

- Passwords need at least 12 characters and are stored as Argon2id hashes. Of one-time links, only a hash is stored too.
- After 5 failed sign-ins for an account from one address, further tries wait 30 seconds, doubling up to 15 minutes. There are wider limits for each account and each address.
- Sessions end after 60 minutes without activity and after 12 hours in any case. Disabling a user, or resetting their password, ends their sessions at once.
- The database refuses to change or delete audit entries. Someone with full control of the database could still remove that protection.

## Back up and restore

Everything is in the database:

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
| Run the server; needs a PostgreSQL and `IDM_DB_*` | `./gradlew bootRun` |
| Web interface with live reload | `cd web && npm ci && npm run dev` |
| One jar with the web interface inside | `./gradlew bootJar` |

The browser test runs the whole app from setup to audit log, so it needs a **new installation**. Pass it the code from the log:

```bash
cd e2e && npm ci && npx playwright install chromium && IDM_SETUP_CODE=the-code npm test
```

`src/main/kotlin/idm` has one folder per topic: `auth` (passwords, sessions, sign-in limits), `directory` (users and groups), `audit`, `setup` and `common`. Database changes go in a new file in `src/main/resources/db/migration`; never edit one that has been released.

### Release a version

Set the version in `build.gradle.kts`, and push a tag with the same number, such as `v0.2.0`. GitHub runs all tests and then publishes `ghcr.io/theaob/identity-manager` for Intel and ARM computers, both under that version and as `latest`.
