# Quickstart - mokosh-server (dev)

Get a fresh clone running on a Linux host in about 20 minutes (cold first build, mostly waiting on cargo).

`just dev` generates the gitignored `.env` from the committed `.env.example` on first run (it does not copy a hand-authored file), minting fresh random secrets. Those secrets are different in every clone, so this document never quotes a password: it tells you which key to read out of `.env`. The API is published on loopback at `http://localhost:8080` (change the port with `MOKOSH_HOST_PORT`).

## 1. Prerequisites

You need:

- Linux host with Docker Engine running and your user in the `docker` group.
- `just` (task runner).
- Nushell `0.112.2` (several `just` recipes are written in nu, and every snippet below is nu).
- Rust `1.100.1` (`cargo`, `rustc`), the exact patch `rust-toolchain.toml` pins so rustfmt and clippy match CI; rustup reads that file and fetches it for you. The server itself compiles inside the `server` container, but the host toolchain runs `just check`, `just infisical-bootstrap` and any `cargo` command you run directly.
- `sqlx-cli`, only for host-side `just migrate-run`. The server applies migrations itself on start (`RUN_MIGRATIONS=true`).
- `docker compose` v2 (the `compose` subcommand, not legacy `docker-compose`).

The shared `just` recipes (`pre-commit`, `pre-push`, `install-hooks`, `create-release`) come
from `psa-systems/common`, vendored as the `common` submodule, so a
fresh clone needs it fetched before `just` can parse the justfile at all:

```nu
git submodule update --init
```

A clone that skips this gets `error: Could not find source file for import` from
every `just` command, including `just --list`.

Check what is present:

```nu
which just nu cargo sqlx
docker compose version
groups | str contains 'docker'
```

The last line must print `true`. If anything is missing, install only that piece (steps 2 and 3 below cover the user-level installs that need no sudo).

## 2. User-level installs (no sudo)

```nu
# docker compose v2 plugin (nu's `mkdir` creates parent directories already)
mkdir ~/.docker/cli-plugins
^curl --silent --show-error --location --fail --output ~/.docker/cli-plugins/docker-compose https://github.com/docker/compose/releases/download/v2.40.0/docker-compose-linux-x86_64
chmod +x ~/.docker/cli-plugins/docker-compose
docker compose version

# Rust toolchain (minimal profile, lands in ~/.cargo)
^curl --proto '=https' --tlsv1.2 --silent --show-error --fail https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal --no-modify-path
# rustup's env script is bash; put its bin dir on PATH for this nu session
# instead, and add the same line to your nu config to make it permanent.
$env.PATH = ($env.PATH | prepend $"($env.HOME)/.cargo/bin")
cargo --version

# sqlx-cli (Postgres + rustls only)
cargo install sqlx-cli --version '^0.8' --no-default-features --features postgres,rustls
sqlx --version
```

If you need `just` or Nushell themselves and you do have sudo, install via your distro package manager (openSUSE: `sudo zypper install just nushell`). Otherwise grab prebuilt binaries from each project's releases page and drop them in `~/.local/bin/`.

## 3. Generate `.env`

You do not hand-author any env file. `just dev` runs the `ensure-env` recipe first, which generates `.env` from the committed `.env.example` when `.env` is missing: it copies the template, then mints fresh random values for every self-owned secret (`MOKOSH_PG_PASSWORD`, `MOKOSH_MIGRATOR_PASSWORD`, `MOKOSH_APP_PASSWORD`, `JWT_SECRET`, `ENCRYPTION_KEY`, `INFISICAL_PG_PASSWORD`, `INFISICAL_ENCRYPTION_KEY` at the correct 16-byte length, `INFISICAL_AUTH_SECRET`) and rebuilds the `postgres://` URL lines from those same generated passwords. `just dev` then stamps `USER` on each run (step 4). An existing `.env` is left untouched, so this runs once per clone; edit `.env` directly for anything you want to change after that.

Because the values are generated per clone, nothing outside `.env` can tell you what they are. Read them from the file when you need one:

```nu
# The whole host-side connection string for the app database.
open .env | lines | parse '{k}={v}' | where k == DATABASE_URL | get v.0

# Or just the superuser password the `postgres` service was initialised with.
open .env | lines | parse '{k}={v}' | where k == MOKOSH_PG_PASSWORD | get v.0
```

Third-party credentials stay as placeholders in `.env.example` and are carried into `.env` unchanged, because they cannot be generated:

- `INFISICAL_CLIENT_ID` / `INFISICAL_CLIENT_SECRET` / `INFISICAL_PROJECT_ID` are empty until the one-time Infisical bootstrap (step 7) fills them in `.env`.
- `ADMIN_EMAIL` / `ADMIN_PASSWORD` are empty, so no admin account is created until you set them (step 6).

You do not need to touch anything before booting: `just dev` in step 4 generates a working `.env` on its own.

## 4. Boot the stack

```nu
just dev --detach
```

What `just dev` does:

1. Generates `.env` from `.env.example` (via the `ensure-env` recipe) if `.env` is missing, minting fresh self-owned secrets.
2. Writes `USER` to `.env`: it names your containers, volumes and network. Every host publish in `compose.dev.yml` is `127.0.0.1:`, and a new one belongs there too: a port on a LAN address exposes a dev service to the rest of the network.
3. Runs `docker compose --file compose.dev.yml up --detach`, starting `server`, `postgres` and `mailpit`. Infisical is behind a compose profile and does NOT start here (step 7). Cold first build compiles every Rust crate inside the `server` container (5 to 15 min). Subsequent boots reuse the `dev-mokosh-server-target-${USER}` volume and are about 30 seconds.

Watch the server compile and boot:

```nu
docker compose --file compose.dev.yml logs --follow server
# Ctrl-C to detach. The boot line is: "Server listening on http://0.0.0.0:8080".
```

`8080` is the in-container port (`MOKOSH_PORT`). It is published on the host at `127.0.0.1:8080`; set `MOKOSH_HOST_PORT` in `.env` to move it.

## 5. Verify

Check readiness over HTTP rather than reading the log. `/api/v1/health` is the liveness probe (it only proves the process is up); `/api/v1/ready` also pings Postgres, so it is the one that proves the stack works end to end.

```nu
let api = "http://localhost:8080"

http get $"($api)/api/v1/health"
# expect: OK

http get $"($api)/api/v1/ready"
# expect: {status: ready, checks: {db: ok, infisical: skipped}}
# `infisical: skipped` is correct on a plain `just dev` - see step 7.

http get $"($api)/api/v1/version"
# expect: a record with name, version, git_describe, git_hash, build_date
```

If `/api/v1/ready` answers `503` with `checks.db` carrying an error string, the server booted but cannot reach Postgres; see Troubleshooting. If the request is refused, confirm the container is running (`docker compose --file compose.dev.yml ps`).

## 6. Create a dev admin (optional)

`.env` ships `ADMIN_EMAIL` / `ADMIN_PASSWORD` empty, so a fresh stack has no platform admin account and nothing to log in as. Set both and restart; the server creates one `platform_admins` row on the next boot, and only while that table is still empty.

```nu
"ADMIN_EMAIL=you@example.com\nADMIN_PASSWORD=at-least-12-characters\n" | save --append .env
just down
just dev --detach
```

Then log in against your own values:

```nu
let api = "http://localhost:8080"
http post --content-type application/json $"($api)/platform/login" {
  email: "you@example.com",
  password: "at-least-12-characters"
}
# expect: access_token, expires_at, admin
```

DEV ONLY. Once any platform admin exists these two variables are ignored, so it is safe to leave them in `.env`.

## 7. Bootstrap Infisical (optional, one-time)

Infisical is opt-in: it sits behind the `infisical` compose profile and `just dev` does not start it. Without it the server runs normally and the readiness probe reports `infisical: skipped`, because `INFISICAL_ADDRESS` is empty.

```nu
just dev-infisical --detach
```

That also writes `MOKOSH_SERVER_INFISICAL_ADDRESS=http://infisical:8080` into `.env`, which compose hands to the `server` container as `INFISICAL_ADDRESS`. Wait for the container to report healthy, then bootstrap it once:

```nu
"INFISICAL_ADMIN_EMAIL=admin@example.com
INFISICAL_ADMIN_PASSWORD=at-least-12-characters
" | save .env.infisical

just infisical-bootstrap
```

`.env.infisical` is gitignored, and the recipe loads it before invoking the binary so the password never lands in shell history. Bootstrap creates the admin user, project and machine identity, and writes `INFISICAL_PROJECT_ID`, `INFISICAL_CLIENT_ID`, `INFISICAL_CLIENT_SECRET` into `.env`:

```nu
open .env | lines | where ($it | str starts-with 'INFISICAL_')
```

Restart so the server picks up the new credentials:

```nu
just down
just dev --detach
```

`/api/v1/ready` now reports `infisical: ok` instead of `skipped`.

## 8. Where things live

| Service    | Reached at                                    | Notes                                                                                                                                                                                                                                                               |
| ---------- | --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Mokosh API | `http://localhost:8080`                       | Loopback only; the host port is `MOKOSH_HOST_PORT`.                                                                                                                                                                                                                 |
| Mailpit    | `http://localhost:8025`                       | Catches all outbound dev email. Loopback only; the host port is `MOKOSH_MAILPIT_WEB_HOST_PORT`.                                                                                                                                                                     |
| Postgres   | `127.0.0.1:5433` (`postgres:5432` in-network) | Database `mokosh`, user `postgres`. The password is generated per clone: read `MOKOSH_PG_PASSWORD` (or the whole `DATABASE_URL`) from `.env`. Loopback only; the host port is `MOKOSH_PG_HOST_PORT`, which the three host-side URLs interpolate rather than repeat. |
| Infisical  | `http://localhost:28002`                      | Only when started with `just dev-infisical`. Admin credentials are the ones you put in `.env.infisical`. Loopback only; the host port is `MOKOSH_INFISICAL_HOST_PORT`.                                                                                              |

Every service publishes on `127.0.0.1` alone, so host-side tooling reaches it and the LAN cannot.

## 9. Routine commands

```nu
just dev --detach            # boot or rebuild
just down                    # stop, keep volumes
just dev-clean               # stop + drop this repo's volumes + target/ + .env (leaves .env.infisical; next `just dev` regenerates .env)
just dev-clean-all           # everything dev-clean does, plus this repo's images and its buildx cache

just check                   # every check.yml step except its cargo test steps (run before pushing)
just pre-commit              # fmt-only check plus check-tree-ownership, runs on every commit
just pre-push                 # the unit tests `just check` leaves out, plus fmt/clippy/compile; runs on every push (doc tests are CI-only)
just test                    # the unit tests (the Postgres suite is the line below)
just test-integration        # the Postgres-backed tests/suites/*.rs suite
just fmt                     # cargo fmt --all
just migrate-run             # sqlx migrate run against $DATABASE_URL (host)
just migrate-create <name>   # new migration file

docker compose --file compose.dev.yml logs --follow server
docker compose --file compose.dev.yml ps
```

Run a single test: `cargo test -p <crate> <test_path>`, e.g. `cargo test -p mokosh-server utils::totp::tests::rfc6238_vector`.

## 10. Troubleshooting

**`USER missing - run via just dev`**
You ran `docker compose` directly instead of through `just dev`. The justfile writes `USER` into `.env` on each run. Use `just dev` (or export `USER` manually before the compose call).

**`just dev` fails because port 8080 is already allocated**
Another process or developer holds it. Set `MOKOSH_HOST_PORT` in `.env` to a free port.

**`/api/v1/ready` returns 503 with a `checks.db` error**
The server is up but cannot reach Postgres. Usually the `postgres` container is still initialising (`docker compose --file compose.dev.yml ps` shows its health), or `.env` was hand-edited so the generated passwords no longer match the ones the database was initialised with. The passwords are only applied at first `initdb`: if they have diverged, `just dev-clean` and boot again.

**`infisical Error: dependency failed to start`**
Boot migration crashed on `Invalid key length`. `INFISICAL_ENCRYPTION_KEY` must be 32 hex chars (16 bytes); `ensure-env` generates it at that length, so this only happens if `.env` was hand-edited. Wipe the generated state so the next boot mints a correct key and Infisical initialises against it. `just dev-clean` also drops the build-cache volume, so the next `just dev` recompiles from cold:

```nu
just dev-clean
just dev --detach
just dev-infisical --detach
```

**Port collisions on shared hosts**
The API needs no host port, so it cannot collide. Every other published port is loopback-only and reads its HOST side from `.env`, so change the key rather than the compose file: `MOKOSH_PG_HOST_PORT` (`5433`), `MOKOSH_MAILPIT_SMTP_HOST_PORT` (`1025`), `MOKOSH_MAILPIT_WEB_HOST_PORT` (`8025`), `MOKOSH_INFISICAL_HOST_PORT` (`28002`), `MOKOSH_MINIO_API_HOST_PORT` (`29000`) and `MOKOSH_MINIO_CONSOLE_HOST_PORT` (`29001`). The container-side ports never move, so nothing in-network changes with them. Each key is also the ONE place its port is written: the three host-side Postgres URLs interpolate `MOKOSH_PG_HOST_PORT` and the two Infisical URLs interpolate `MOKOSH_INFISICAL_HOST_PORT`, so moving a port moves everything that dials it. That matters most for Postgres, because a URL left on the old port does not fail on a shared host: it reaches another checkout's database, and `just migrate-run` would migrate their data.

The containers, volumes and network are already per developer, and so is the compose project (`dev-mokosh-${USER}`), so two checkouts under different users are separate stacks: `just down` in one leaves the other running.

**Server compile takes forever**
First build hits every crate in the workspace cold. Watch `docker compose --file compose.dev.yml logs --follow server`. Subsequent boots reuse the `dev-mokosh-server-target-${USER}` volume and are about 30 seconds.

**Reset everything**

```nu
just dev-clean        # stop + drop this repo's volumes + target/ + .env
# Then re-run from step 4. If you had bootstrapped Infisical, redo step 7 too:
# the project rows in its Postgres are gone with the volume.
```

---

Internal engineering notes (what is real vs stub, the deep behaviour of `just dev`, the compose-project rename) live in [`internal.md`](internal.md). Not required to run the server; read it before changing the dev stack or adding a feature module.
