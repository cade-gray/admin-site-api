# admin-site-api

A Go-based REST API for my Admin Site, built with Gin and GORM, containerized for easy deployment.
This project is designed for learning, prototyping, and as a foundation for a production API on my VPS 2.0.

## Features

- Token-based authentication (login/logout) backed by Postgres
- Single sign-on for every app under `cadegray.dev` via a shared session cookie
- PostgreSQL integration via GORM ORM
- Dockerized for local and remote deployment
- Environment-based configuration (dev/prod)
- Ready for deployment to GitHub Container Registry and DigitalOcean VPS

## Endpoints

| Method | Path        | Auth required | Description                                                      |
| ------ | ----------- | ------------- | ---------------------------------------------------------------- |
| POST   | `/login`    | No            | Authenticate with `username`/`password`; sets the session cookie and returns a bearer token |
| GET    | `/me`       | Yes           | Returns `{"id": 1, "username": "...", "is_admin": true}` for the current session, or 401 |
| POST   | `/login/google` | No        | Sign in with a Google ID token; with `"create": true`, makes a regular account if none is linked. Same session and response as `/login` |
| GET    | `/me/google` | Yes          | `{"linked": true, "email": "...", "can_unlink": true}` or `{"linked": false}` |
| POST   | `/me/google` | Yes          | Link the Google account in `{credential}` to the signed-in user |
| DELETE | `/me/google` | Yes          | Unlink the user's Google account (refused for Google-only accounts) |
| POST   | `/codes`    | Yes           | Issues a one-time sign-in code for an app on another domain (called by login-site) |
| POST   | `/token`    | No            | Trades a code plus its PKCE verifier for a bearer token          |
| POST   | `/logout`   | Yes           | Invalidates the token on the request and clears the session cookie |
| GET    | `/projects` | No            | List all projects                                                |
| POST   | `/joke`     | Yes (admin)   | Pull a random two-part joke from [JokeAPI](https://jokeapi.dev) (pun and misc, safe mode) |
| GET    | `/users`    | Yes (admin)   | Every account: `[{"id", "username", "is_admin", "has_password", "google_email"}]`, admins first |
| POST   | `/users`    | Yes (admin)   | Create a password account from `{username, password, is_admin}` (password 12–72 bytes); 409 if the username is taken |
| PATCH  | `/users/:id` | Yes (admin)  | Grant or remove admin rights with `{"is_admin": true}`; an admin can't remove their own |

## Authentication

Authenticated routes accept either of two schemes. A request carrying both uses
the header, so an explicit credential always beats whatever the browser attached.

**1. Bearer header** — the original scheme, for scripts, Postman and other
non-browser clients:

```
Authorization: Bearer <token from /login>
X-User: <username>
```

**2. Session cookie** — how the browser apps sign in. `POST /login` sets two
cookies on `COOKIE_DOMAIN`, so one login at
[login.cadegray.dev](https://github.com/cade-gray/login-site) signs the visitor
in to every app under that domain:

| Cookie | Readable by scripts | Purpose |
| --- | --- | --- |
| `cg_session` | No (`HttpOnly`) | The session token. Page scripts never see it. |
| `cg_csrf` | Yes | The browser half of the double-submit CSRF pair. |

Both are `Secure` and `SameSite=Lax`. Because the cookie travels automatically,
a cookie-authenticated request that changes state (`POST`, `PUT`, `PATCH`,
`DELETE`) must also echo the `cg_csrf` value in an `X-CSRF-Token` header. A
cross-site page can make the browser send the cookie but cannot read it, so it
cannot produce the header. Bearer requests need no CSRF token, since setting an
`Authorization` header cross-origin requires passing the preflight first.

Tokens do not expire; they live until `/logout` deletes them.

**3. One-time code, for apps on their own domain.** The cookie only reaches
apps under `.cadegray.dev`, so an app like PlateFind (`platefind.app`) signs in
with a short-lived code instead — the OAuth authorization code flow with PKCE,
minus the parts these apps don't need:

```
1. platefind.app makes a random code_verifier and sends the visitor to
   login.cadegray.dev/?redirect_uri=https://platefind.app/&state=...
     &code_challenge=BASE64URL(SHA256(code_verifier))&code_challenge_method=S256
2. The visitor signs in (or already is). login-site calls POST /codes with the
   cookie, gets a code valid for 2 minutes, and sends the visitor back to
   https://platefind.app/?code=...&state=...
3. platefind.app calls POST /token {code, code_verifier, redirect_uri} and gets
   {token, id, username}. It sends Authorization: Bearer <token> from then on.
```

A code is single-use, bound to its `redirect_uri` and challenge, and only its
SHA-256 is stored. A code that leaks on the way back is useless without the
verifier, which never leaves the app. `redirect_uri` must be on an origin in
`CODE_REDIRECT_ORIGINS`, compared exactly.

**4. Sign in with Google.** login-site shows Google's sign-in button (Google
Identity Services), which hands the page a Google ID token. The page posts it
to `POST /login/google {"credential": "..."}`. The API checks it itself
(`lib/google.go`: RS256 signature against Google's published keys, issuer,
`aud` equal to `GOOGLE_CLIENT_ID`, expiry) and looks up the Google account's
stable id (`sub`) in auth_db's `user_identities`.

- **Linked**: it starts exactly the session `/login` would, for that user, so
  the cookie, `/me`, `/codes` and `/token` all behave the same. Apps keyed on
  the user id, such as PlateFind's sync, see the same account whichever way
  you signed in.
- **Not linked**: `403 {"code": "google_not_linked", "email": "..."}`. login-site
  then offers two ways on:
  - **Create an account**: it posts the same credential again with
    `"create": true`. Anyone with a Google account can do this. The new
    account has no password (it signs in only with Google), is linked to
    that Google account, and is **not an admin**. Its username is the
    verified Google email, or `google-<hash>` when the email is taken or too
    long.
  - **Link to an existing account**: the visitor signs in with their
    username and password once, and login-site calls `POST /me/google` with
    the credential.

**Admins.** `users.is_admin` (migration 003) says who can use the admin
tools. Every account that existed before Google sign-up is an admin; accounts
made through Google are not. `lib.RequireAdmin` guards `POST /joke`, and
jokedle-api checks the same column for its protected routes. Every account,
admin or not, can use `/me`, `/codes`, `/token` and `/me/google`, so PlateFind
sync works for all of them. To make someone an admin, use the Users page in
the admin panel (admin.cadegray.dev/users), which calls `/users`. The change
applies on the account's next request; no sign-out is needed. An admin can't
remove their own rights, so the panel can never be left without one.

A Google-only account can't be unlinked from Google (`DELETE /me/google`
answers 409), since that would leave it no way to sign in, and `/login`
refuses it whatever password is given.

Linking always needs both a signed-in session and a fresh Google credential,
and each Google account links to at most one user, and each user to at most
one Google account. Matching is on `sub`, never on email. `/login/google`
only accepts `application/json`, so a cross-site form cannot post to it
without passing CORS preflight.

Other services check a bearer token by calling `GET /me` with it (no `X-User`
needed): `id` is the stable key to store a user's data under.

### Who can call the API

`CORS_ORIGINS` is an explicit allowlist of browser origins. Credentialed CORS
forbids `Access-Control-Allow-Origin: *`, so there is no wildcard option — and
Caddy must not add `Access-Control-*` headers of its own, or they will conflict
with the ones the app sets. Server-to-server callers send no `Origin` header and
are unaffected by the allowlist.

### Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `CORS_ORIGINS` | empty | Comma-separated browser origins allowed to call the API, e.g. `https://admin.cadegray.dev,https://login.cadegray.dev`. Empty means no browser app can reach it. |
| `COOKIE_DOMAIN` | empty | Parent domain the session cookie is shared across, e.g. `.cadegray.dev`. Empty makes the cookie host-only, which is what local dev wants. |
| `CODE_REDIRECT_ORIGINS` | empty | Comma-separated origins a one-time code may be sent back to: `https://platefind.app,https://admin.cadegray.dev` in production (the admin panel uses the code flow to get a bearer token for jokedle-api). Each must also be in `CORS_ORIGINS`. |
| `GOOGLE_CLIENT_ID` | empty | OAuth client ID for Sign in with Google, the same value as login-site's `VITE_GOOGLE_CLIENT_ID`. Public, not a secret. Empty turns the Google routes off (503). |
| `COOKIE_SECURE` | `true` | Leave unset in production. Set to `false` only for local HTTP dev, since browsers drop a `Secure` cookie over plain HTTP. |

### Migrations

`auth_db` changes live in `db/migrations/`. Apply each one by hand before the
deploy that needs it, e.g. `psql -d auth_db -f db/migrations/001_auth_codes.sql`.
`002_user_identities.sql` adds the Google links, and `003_user_admin_flag.sql`
adds `users.is_admin` (run it before deploying code that reads it, including
jokedle-api's).
`db/dev-init/` already includes them for a fresh local database.

## Getting Started

### Prerequisites

- Go 1.21+
- Docker & Docker Compose
- PostgreSQL database

### Local Development

1. Clone the repo:

   ```sh
   git clone https://github.com/cade-gray/admin-site-api.git
   cd admin-site-api
   ```

2. Set up the database (see [Database Setup](#database-setup) below).

3. Edit `compose.yaml` to set your database credentials:

   ```yaml
   services:
     server:
       build:
         context: .
         target: final
       ports:
         - 4269:4269
       environment:
         - DB_HOST=host
         - DB_USER=user
         - DB_PASSWORD=password
         - DB_NAME=dbname
         - AUTH_DB_NAME=auth_db
         - DB_PORT=5432
         - DB_SSLMODE=disable
   ```

4. Build and run with Docker Compose:

   ```sh
   docker compose up --build
   ```

   Or run locally without Docker:

   ```sh
   export DB_HOST=localhost DB_USER=gorm DB_PASSWORD=your_secure_password \
          DB_NAME=admin_db AUTH_DB_NAME=auth_db DB_PORT=5432 DB_SSLMODE=disable
   go run .
   ```

5. Access the API at [http://localhost:4269](http://localhost:4269)

### Production Deployment

#### Manual Deployment

1. Build and push your image to GitHub Container Registry:

   ```sh
   docker build -t ghcr.io/cade-gray/admin-site-api:latest .
   docker push ghcr.io/cade-gray/admin-site-api:latest
   ```

2. On your VPS, create a `compose.yaml` pointing at the published image, with your production database credentials:

   ```yaml
   services:
     server:
       image: ghcr.io/cade-gray/admin-site-api:latest
       ports:
         - 4269:4269
       environment:
         - DB_HOST=prod-db-host
         - DB_USER=produser
         - DB_PASSWORD=prodpass
         - DB_NAME=proddb
         - AUTH_DB_NAME=auth_db
         - DB_PORT=5432
         - DB_SSLMODE=disable
       restart: always
   ```

3. Pull the image and run with Docker Compose:

   ```sh
   docker compose up -d
   ```

#### Automated Deployment (GitHub Actions)

The project includes a GitHub Actions workflow (`.github/workflows/deploy.yml`) that automatically:

1. **Builds and pushes** Docker images to GitHub Container Registry on every push to `main`
2. **Deploys to your VPS** automatically using SSH
3. **Supports multi-platform builds** (ARM64 for Mac, AMD64 for VPS)

**Setup Requirements:**

1. **GitHub Secrets** - Add these in your repository settings:
   - `VPS_HOST`: Your VPS IP address
   - `VPS_USER`: SSH username (e.g., `root`)
   - `VPS_SSH_KEY`: Your private SSH key
   - `GH_TOKEN`: Token with `packages:write` used to push/pull images from GHCR

2. **VPS Setup**:

   ```sh
   # Create deployment directory
   sudo mkdir -p /srv/admin-site-api

   # Copy your compose file
   scp compose.yaml your-user@your-vps:/srv/admin-site-api/
   ```

3. **SSH Key Generation**:

   ```sh
   ssh-keygen -t ed25519 -C "github-actions-deploy"
   ssh-copy-id -i ~/.ssh/id_ed25519.pub your-user@your-vps
   ```

> **Note:** the deploy workflow currently runs `docker compose -f compose.dev.yaml ...` on the VPS. Make sure a `compose.dev.yaml` exists in `/srv/admin-site-api` on the server (or update the workflow to reference `compose.yaml`) before relying on automated deploys.

**Workflow Triggers:**

- Push to `main` branch (including merging a pull request) → Build + Deploy
- Pull requests themselves don't run it

Your API will be available at your VPS IP on port 4269.

## Database Setup

`CREATE_SQLS.sql` contains the schema for this app's own data (plates, trips\*, projects). Create the database and apply it:

```sql
CREATE DATABASE ;
CREATE USER gorm WITH PASSWORD 'your_secure_password';
GRANT ALL PRIVILEGES ON DATABASE admin_db TO gorm;
```

```sh
psql -U postgres -d admin_db -f CREATE_SQLS.sql
```

### Seeding project data

`db/dev-init/002_seed_projects.sql` has `INSERT` statements for the `projects` table (converted from a one-off export). It's applied automatically in local Docker dev; to load it elsewhere (e.g. prod), run it directly with `psql`:

```sh
psql -h <db-host> -U gorm -d admin_db -f db/dev-init/002_seed_projects.sql
```

There's no uniqueness constraint on `name`, so check the table is empty first if you're not sure whether it's already been seeded.

### Auth database (auth_db)

Login/token data lives in a separate `auth_db` database, shared with [jokedle-api](https://github.com/cade-gray/jokedle-api). Its schema is defined in [`auth-db-setup.sql`](https://github.com/cade-gray/jokedle-api/blob/main/auth-db-setup.sql) in that repo — apply it there rather than in this repo. Point this app at it with the `AUTH_DB_NAME` environment variable (same `DB_HOST`/`DB_USER`/`DB_PASSWORD`/`DB_PORT`/`DB_SSLMODE` as the main database).

For local Docker dev, `db/dev-init/000_auth_db.sql` creates and grants `auth_db` automatically in the same dev Postgres container.

### Creating a login user

`POST /login` checks `auth_db`'s `users` table for a bcrypt-hashed password. Once one admin exists, make further accounts from the admin panel's Users page (`POST /users`). The first admin has to be seeded manually. From a Go shell (`go run`) or `gorm` console:

```go
hashed, _ := bcrypt.GenerateFromPassword([]byte("your-password"), bcrypt.DefaultCost)
authDb.Exec("INSERT INTO users (username, password) VALUES (?, ?)", "your-username", string(hashed))
```

## Project Structure

```text
main.go                # Entry point
lib/                    # Shared helpers (auth middleware, token generation)
routes/                 # API route handlers
Dockerfile              # Build instructions
compose.yaml             # Docker Compose config
CREATE_SQLS.sql          # Database schema
.github/workflows/       # CI/CD pipeline
```

## Future Plans

- Harden for production (security, logging, error handling)
- Add token expiry and refresh

---
