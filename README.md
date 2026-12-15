<p align="center">
  <img src="static/img/logo.svg" alt="rusto-voip-mon logo" width="240"
       style="filter: drop-shadow(2px 1px 0 rgba(74, 158, 255, 0.45)) drop-shadow(0 0 4px rgba(74, 158, 255, 0.55)) drop-shadow(-2px -2px 12px rgba(74, 158, 255, 0.25)); transition: filter 0.15s ease-out;"
       onmouseover="this.style.filter='drop-shadow(2px 1px 0 rgba(74, 158, 255, 0.55)) drop-shadow(0 0 6px rgba(74, 158, 255, 0.70)) drop-shadow(-3px -3px 16px rgba(74, 158, 255, 0.35))';"
       onmouseout="this.style.filter='drop-shadow(2px 1px 0 rgba(74, 158, 255, 0.45)) drop-shadow(0 0 4px rgba(74, 158, 255, 0.55)) drop-shadow(-2px -2px 12px rgba(74, 158, 255, 0.25))';">
</p>

# rusto-voip-mon

An open-source web GUI for [VoIPmonitor](https://www.voipmonitor.org/), written in Rust.

- Read-only access to VoIPmonitor's MySQL/MariaDB database (CDRs, SIP messages)
- Position-based extraction of pcaps from VoIPmonitor's minute-bucketed `tar.zst` archives
- Single binary, single container, no PHP / ionCube / Apache

## Features

- **Auth**
  - Reuses VoIPmonitor's `users` table (legacy MD5 + modern bcrypt hashes)
  - Optional **Active Directory / LDAP** login — the local table stays the
    source of truth for permissions, AD answers the credential check.
    Group-gated, auto-provisioning, TLS by default (StartTLS or `ldaps://`)
  - Bearer tokens (`POST /auth/tokens`) for `curl` / CI / scripts — 90-day
    default TTL, list + revoke from the UI
- **CDR list** (`GET /`)
  - Filters: time range, caller / called (substring **or** exact multi-value
    IN-list), source / destination IP, **media IP** (either RTP leg), SIP
    response code, MOS range, **quality thresholds** (packet loss %, average
    jitter ms, one-way delay ms — either leg), sensor ID, duration
  - **Termination reason** column — why the call ended. VoIPmonitor keeps
    it as an FK into its `cdr_reason` lookup table
    (`cdr.reason_q850_text_id` / `cdr.reason_sip_text_id`) plus the numeric
    Q.850 / SIP causes. The schema is probed at boot, so the column and the
    filters work on installs that have the reason columns and degrade
    gracefully (empty column, ignored filter) on installs that don't.
    The cell shows the cause **and** its text side by side
    (`16 · Normal clearing`); the hover title carries both flavours
    (Q.850 and SIP-protocol).
  - **Multi-value reason search** on `GET /` — `?reason=busy&reason=no%20answer`
    (or one comma-joined key) matches the reason text case-insensitively
    against both the Q.850 and the SIP-protocol reason; `?reason_cause=16,17`
    matches the numeric Q.850 cause. The filter travels with the CSV
    export and the "all matching" batch download.
  - Multi-page selection ("tick CDRs on pages 1–3, then download all in
    one zip"), per-operator TZ override, CSV export, distinct-value dropdowns
  - Every probe is shown by its **name** next to its id (the CDR list
    column, the sensor filter chips, the dashboard) — a bare number is
    never the only thing on screen
- **Dashboard** (`GET /dashboard`) — charts over the same filtered CDR set
  as the list: calls per hour (stacked **one band per sensor**, so a probe
  that goes quiet leaves a hole in its band — the legend carries each
  sensor's call count, and the sensors on show are picked from a **tick
  list** on the page: untick one and it is muted), a **SIP-codes heatmap**
  (sensors against 10-, 30- or 60-minute buckets — the colour is the
  code, the shade the number of calls), calls per sensor (the sniffing
  devices), the distribution of the final SIP response code, and the MOS +
  packet-loss distributions. A **time window selector** (1h / 6h / 24h /
  today) sits over the charts, and the hours can be split by sensor or by
  result (`?stack=sensor|result`). Everything is plain links and a GET
  form — no JavaScript. The busiest
  numbers (callers / callees) sit behind a collapsed section. The page
  takes the **same query parameters as the list** and builds the **same
  WHERE clause**, so a chart can never cover a different set of calls than
  the list beside it. The charts are inline SVG rendered on the server —
  no JavaScript, no second request — and each one carries its own
  stylesheet, so a stale `static/css/style.css` cannot grey them out
  - **Readable by construction** — the axis labels thin themselves out
    to the width of the longest label (a full timestamp never overlaps its
    neighbour), a day turn-over is marked with the date instead of another
    repeated hour, the value axis counts are shortened ("200k"), and the
    heatmap is a **table with sticky headers** — the time row and the
    sensor names stay put while a day of 10-minute buckets scrolls
    sideways
  - **One timezone everywhere** — the dashboard says which zone its
    timestamps are in (`times in UTC+03:00`) and carries the same TZ
    picker as the CDR list; the trigger firings are shown in that zone
    too. The MySQL session timezone (`time_zone='+00:00'`, set by the
    driver) does not matter — the app shifts the stored `calldate`
    values in Rust, and the SQL deliberately avoids timezone-dependent
    functions
- **Quality — SIP code composition** (`GET /quality`) — the page that answers
  *who is failing*, next to the dashboard's *how is the traffic*. The calls
  are grouped by **member** — a signalling IP or a **sensor**, as two
  separate dimensions (a probe has no "side", an address does) — and the
  composition of the final SIP response codes is shown three ways:
  - **What changed** — the members that moved against the baseline, ranked
    by severity: the answer rate fell, the traffic collapsed, the traffic
    stopped, or new traffic is failing. The **state badge** (ok / degraded
    / failing / stopped) and the **change** are separate columns, so a
    member that has been broken for a week does not read as "steady"
  - **Composition over time** — a matrix of members against time buckets
    (15 / 30 / 60 minutes); every cell is a stacked bar of the code mix
    with the call count under it. The bar shows the *mix*, the number the
    *volume*
  - **Composition** — the same mix as a bar, the answer rate, the change
    against the baseline and the **biggest failing pair**
  - A **drill-down** (`?member=…`) shows the exact codes and the
    termination reasons behind one member, and links to its calls in the
    list
  - The composition is built from the **code *and* its reason** — 486
    "Busy Here" and 486 "User busy" are different findings, so they are
    different rows, different segments and different tooltips. The reasons
    are also grouped on their own, so a "Busy Here" that comes from every
    code stands out
  - The **answer rate** (2xx over every call) is the headline metric; a
    call with no recorded SIP response counts as not answered. Nothing is
    judged below a **volume floor** (20 calls), so one failed call never
    reads as an outage
  - The **baseline** is the previous window of the same length by default
    (`?baseline=prev`), with *yesterday* and *none* as options. The window
    starts at **15 minutes** (`?window=15|30|60|180|360|1440`)
  - **Live refresh** (`?refresh=15|30|60|0`) — the page reloads itself,
    with a pause button and the scroll position kept. Every control is a
    plain link, so the page also works with JavaScript switched off
- **Triggers** — rules of the shape "if this filter matches more than N
  calls in the last W minutes, fire". A rule is written in the **same
  query-string language as the CDR list** (`sip_code=4,5&loss_min=2`), so
  the trigger reuses the whole filter engine instead of carrying a second
  hand-written flavour of "which CDRs are in scope". The rules live in a
  JSON file (`TRIGGERS_FILE`) that is re-read on every cycle — edit it, no
  restart. A firing is logged and listed on the dashboard; nothing leaves
  the box
- **CDR detail** (`GET /cdr/:id`) — basic fields, `cdr_next` extension,
  call-leg table, **per-leg RTP statistics** (MOS LQO, codec + ptime,
  packet loss + %, avg/max jitter, one-way delay, RTCP cumulative
  loss + max jitter), SIP message timeline (colour-coded method +
  response code, direction arrow, raw SIP body behind a per-row
  toggle). Tries the `sip_msg` table first; falls back to parsing
  the SIP messages out of the merged pcap archive (with
  `etherparse`) when the table is empty or schema-mismatched.
- **Call audio** — `GET /cdr/:id/audio.wav?leg=a|b` reconstructs the
  recording from the on-disk pcap and serves it as WAV. G.711 µ-law
  and A-law are decoded in-process (8 kHz mono 16-bit PCM); the samples
  are placed at their pcap arrival times and the gaps are filled with
  silence, so the recording runs in real time and stays in step with
  the media timeline. Each leg is rendered against the **call's** first
  RTP packet, so both legs share one time origin — playing them
  together reproduces the call instead of two unrelated recordings.
  The detail page renders a player per G.711 leg —
  legs on other codecs get no player rather than a dead button.
- **Media timeline** on the CDR detail page — the jitter / MOS chart
  with a **spectrogram band** above it: one row per leg (A on top, B
  below), all drawn on the same time axis so the streams can be
  compared second by second (computed in the browser from each leg's
  own WAV, logarithmic frequency axis). A bracket under each row marks
  where that leg actually carried RTP, and a summary line spells the
  spans out ("A RTP 0:09.3 -> 0:14.5 (5.2 s)"). Plus a **play / stop
  button** that plays every G.711 leg of the call at once, in sync,
  and a marker on the timeline showing the playback position of the
  running stream.
- **PCAP download**
  - `GET /pcap/:cdr_id` — single merged SIP + RTP pcap, streamed
    byte-for-byte from the minute's `tar.zst` (no full-archive load),
    VoIPmonitor's per-call LZO format decoded inline
  - `POST /pcap/batch` + `GET /pcap/batch?filter=...` — up to 100 pcaps
    zipped in one request; the zip carries a `cdrs.csv` sidecar with
    per-CDR metadata + a timezone note so the archive is self-
    documenting. GET form is the no-JS / `curl` / bookmark path; POST
    form is what the JS frontend uses.
- **Full HTTP API** documented in [`docs/API.md`](docs/API.md) — one curl
  example per endpoint, status-code table, "zero to API call" quickstart
- **Operator guide** — [`docs/operator-guide.html`](docs/operator-guide.html)
  is a picture-by-picture walkthrough for the people who use the tool day to
  day: sign in, pick the day, filter by source IP, export the CSV, download
  the pcaps for Wireshark. One self-contained HTML file with the screenshots
  inside — open it in any browser, or print it to PDF. The same pictures are
  in [`docs/images/`](docs/images/) if you want to drop them into a wiki.

## Quick start

### Build from source

```bash
cargo build --release
cp .env.example .env
# edit .env: set DATABASE_URL, APP_COOKIE_SECRET (openssl rand -hex 32)
./target/release/rusto-voip-mon
```

Open http://localhost:8080 and log in with your VoIPmonitor credentials.

### Cross-compile for Linux from Windows

You don't need WSL or a Linux VM. [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild)
drives the Zig C toolchain to cross-compile, so a Windows dev box can produce the
same static-ish Linux binary the Dockerfile builds.

One-time setup (PowerShell):

```powershell
rustup target add x86_64-unknown-linux-gnu
cargo install cargo-zigbuild
winget install zig.zig            # or: scoop install zig
```

Restart your shell so `zig` lands on `PATH`, then:

```powershell
cargo zigbuild --release --target x86_64-unknown-linux-gnu
# -> target\x86_64-unknown-linux-gnu\release\rusto-voip-mon
```

Deploy the artifact and restart the service:

```powershell
scp target\x86_64-unknown-linux-gnu\release\rusto-voip-mon user@server:/usr/local/bin/rusto-voip-mon
ssh user@server sudo systemctl restart rusto-voip-mon
```

### Run as a systemd service

A ready-made unit file is in `deploy/rusto-voip-mon.service`, with the
full install and update procedure in [`deploy/README.md`](deploy/README.md).

```bash
sudo install -m 0644 deploy/rusto-voip-mon.service /etc/systemd/system/rusto-voip-mon.service
sudo systemctl daemon-reload
sudo systemctl enable --now rusto-voip-mon
```

It expects the binary and a `static/` directory in `/opt/rusto-voip-mon/`,
the config in `/etc/rusto-voip-mon.env`, and reads the pcap spool
read-only.

The binary embeds its own build stamp — `--version` prints the commit it was
built from, so a stale upload is obvious:

```
$ ./rusto-voip-mon --version
rusto-voip-mon 0.1.0 (commit <sha>, built <rfc3339>)
```

| Item | Notes |
|---|---|
| Target | `x86_64-unknown-linux-gnu` — the same target `Dockerfile` builds. For ARM servers use `aarch64-unknown-linux-gnu` instead. |
| `zig` on `PATH` | `cargo-zigbuild` shells out to it. If `zig version` fails in a fresh shell, the install didn't pick up your profile. |
| Runtime deps | The Linux host still needs `libssl3`, `ca-certificates`, and `zstd` (see the `runtime` stage in `Dockerfile`). The binary itself is self-contained. |
| `templates/` | Baked into the binary by `askama` at compile time — no need to ship it. `askama`'s derive registers every `templates/*.html` as a build dependency, so editing one triggers a recompile on its own. No `cargo clean` needed. |
| `static/` | **Read from disk at runtime** via `ServeDir::new("static")`, resolved relative to the process CWD. Keep a `static/` directory next to wherever you run the binary from. |

### Schema differences

The app reads VoIPmonitor's own tables, and their shape depends on the
version that created them. Missing columns are handled at boot — the
app probes the live schema and only names the columns that are really
there (the termination-reason columns, the IP column shape, and the
`sensors` table's editable columns). When a query still fails with
`Unknown column`, the queries to inspect and restore the column are in
[`docs/schema-fixes.md`](docs/schema-fixes.md).

### Run with Docker

```bash
cp .env.example .env
# edit .env
docker compose up -d
```

The image needs a read-only volume mount of `/var/spool/voipmonitor` from the
VoIPmonitor host. `docker-compose.yml` shows the wiring.

## Environment variables

| Name | Required | Default | Description |
|---|---|---|---|
| `LISTEN` | no | `0.0.0.0:8080` | HTTP bind address |
| `DATABASE_URL` | **yes** | — | `mysql://user:pass@host:3306/voipmonitor` (read-only user recommended) |
| `PCAP_DIR` | no | `/var/spool/voipmonitor` | VoIPmonitor pcap spool root |
| `APP_COOKIE_SECRET` | **yes** | — | 32+ random bytes — `openssl rand -hex 32` |
| `AD_URL` | no | *(empty)* | Turns Active Directory login on. `ldaps://host:636` (preferred) or `ldap://host:389`. Empty → local `users` table only. |
| `AD_BASE_DN` | with `AD_URL` | — | Search root, e.g. `DC=example,DC=com` |
| `AD_BIND_DN` | with `AD_URL` | — | Service account used for the search bind (AD refuses anonymous searches) |
| `AD_BIND_PASSWORD` | with `AD_URL` | — | Service account password |
| `AD_USER_FILTER` | no | `(&(objectClass=user)(sAMAccountName={username}))` | Search filter. Must contain the literal `{username}`. |
| `AD_USERNAME_ATTR` | no | `sAMAccountName` | Attribute that holds the login name |
| `AD_GROUP_DN` | no | *(empty)* | When set, only members of this group may log in (nested groups count) |
| `AD_DOMAIN` | no | *(empty)* | AD DNS domain — lets `user@example.com` be accepted as a login name |
| `AD_START_TLS` | no | `yes` | Upgrade a plain `ldap://` connection with StartTLS |
| `AD_ALLOW_INSECURE` | no | `no` | Permit a plain `ldap://` connection with no TLS (cleartext credentials) |
| `AD_NO_TLS_VERIFY` | no | `no` | Skip certificate verification. Lab only — logs a warning at boot. |
| `AD_AUTO_PROVISION` | no | `yes` | Create a local `users` row for an AD account that has none. `no` → unknown AD accounts are refused. |
| `AD_PROVISION_IS_ADMIN` | no | `no` | `is_admin` given to a freshly provisioned account |
| `AD_PROVISION_CAN_CDR` | no | `yes` | `can_cdr` given to a freshly provisioned account |
| `AD_PROVISION_CAN_PCAP` | no | `yes` | `can_pcap` given to a freshly provisioned account |
| `AD_TIMEOUT_SECS` | no | `10` | Per-operation LDAP timeout |
| `CSV_EXPORT_LIMIT` | no | `10000` | Hard cap on rows per CSV download. Per-request override `?csv_limit=N`. |
| `APP_TZ_OFFSET_SECS` | no | `0` | Default operator-display TZ (seconds from UTC). Shifts the "today" window, label, and per-operator fallback. Whole-hour zones: `28800` for UTC+8, `-18000` for UTC-5. Half/quarter-hour zones also supported: `19800` for IST (UTC+5:30), `20700` for Nepal (UTC+5:45), `45900` for Chatham (UTC+12:45). Range `-43200..=50400`. Operators can override per-session from the topbar TZ selector. |
| `APP_DB_TZ_OFFSET_SECS` | no | `0` | TZ offset, in **seconds**, of the **stored** `calldate` values in the VoIPmonitor DB. Default 0 because the standard VoIPmonitor convention is to store `DATETIME` in UTC. Set non-zero only when your MySQL session is configured for server-local time (e.g. `19800` for IST +5:30 storage, `28800` for UTC+8 wall-clock, `-18000` for US Eastern). Range `-43200..=50400`. Conversion is applied at the SQL→view boundary so all displayed times are in the operator's chosen TZ; the inverse shift is applied at the filter-bind layer so naive `from`/`to` filter bounds stay in operator-TZ semantics end-to-end. |
| `APP_QUERY_TIMEOUT_SECS` | no | `30` | Per-query DB timeout; `0` disables. On hit the client gets a 504. |
| `TRIGGERS_FILE` | no | *(empty)* | Path to a JSON file with the trigger rules. Empty → the trigger engine stays off. The file is re-read on every cycle, so the rules can be edited without a restart. See [`deploy/triggers.example.json`](deploy/triggers.example.json). |
| `TRIGGER_INTERVAL_SECS` | no | `60` | How often the trigger rules are evaluated. Minimum 5 seconds. |
| `BASE_PATH` | no | *(empty)* | URL path prefix the app is served under, e.g. `/app` behind a reverse proxy that maps `https://host/app/` onto it. Every generated URL carries it — links, form actions, asset `href`s, `fetch()` targets, and redirect `Location:` headers — and the router only answers under it. Empty means "served at the root". |
| `RUST_LOG` | no | `info` | Standard tracing filter — `rusto_voip_mon=debug` for verbose |

## Behind a reverse proxy (path prefix)

The app can be served under a URL prefix so it can live behind Apache
/ nginx on a host that serves other things. Set `BASE_PATH` to the
prefix and every generated URL carries it — links, form actions, the
stylesheet link, the `fetch()` targets in the page JS, and the
`Location:` header of every redirect. The router only answers under
the prefix, so the bare `/login` on the proxy's host is not a second,
broken copy of the app.

### Apache 2

```apache
<VirtualHost *:443>
    ServerName voip.example.com

    SSLEngine on
    # ... certs ...

    # The app needs to know its prefix so it can build correct URLs.
    ProxyPreserveHost On

    # The prefix is mirrored on both sides: Apache replaces the
    # matched local path ("/app") with the path of the proxy URL
    # ("/app"), so the backend still sees /app/... .
    ProxyPass        /app http://127.0.0.1:8080/app
    ProxyPassReverse /app http://127.0.0.1:8080/app
</VirtualHost>
```

or, scoped to just this path:

```apache
<Location "/app">
    ProxyPass        http://127.0.0.1:8080/app
    ProxyPassReverse http://127.0.0.1:8080/app
</Location>
```

and in the app's environment:

```bash
BASE_PATH=/app
```

**The prefix must arrive unstripped.** `BASE_PATH=/app` mounts the
app's router at `/app/`, and it answers nothing outside that mount,
so the proxy has to forward `/app/cdr/123` as `/app/cdr/123`. If the
proxy strips `/app` on the way in, the app receives `/cdr/123`, finds
no route for it and answers 404: the proxy log shows a request, the
browser shows "Not Found", and it looks like nothing reached the app
at all.

**Static assets.** `style.css` and `app.js` are served by the app
itself from the `static/` directory next to the binary, under the
prefix (`/app/static/css/style.css`). Make sure `static/` is deployed
alongside the binary and that the service's working directory is
right — `ServeDir` resolves it relative to the process CWD.

**Trailing slash.** The app is mounted at `/app/` *with* the slash —
that is the canonical URL, and it is what the app's own links point
at. A request for the bare `/app` gets a 307 redirect to `/app/`, so
either spelling works.

**The session cookie** is scoped to the prefix (`Path=/app`), so two
apps on the same host don't fight over the cookie name.

**Why the prefix is mirrored.** Apache replaces the matched local
path with the path of the `ProxyPass` URL. With
`ProxyPass /app/ http://127.0.0.1:8080/` the trailing slashes strip
`/app` and the backend sees `/cdr/123`, which the app — mounted at
`/app/` — does not route. With `ProxyPass /app http://127.0.0.1:8080/app`
the prefix is replaced by itself, so the backend sees `/app/cdr/123`.

Keep the slashes consistent: the local path and the proxy URL's path
must either both end with `/` or both not. Mixing them gives the
backend `//cdr/123` (doubled slash) or a merged host and path
(`http://127.0.0.1:8080cdr/123`), and neither reaches the app.

**Don't use `ProxyPassReverse` alone.** It only rewrites `Location:`
headers that carry the backend's host:port. This app emits relative
`Location:` values (`/app/login`), which the proxy leaves alone — so
without `BASE_PATH` the redirect would send the browser to
`https://host/login` and not to `/app/login`.

### nginx

```nginx
location = /app {
    return 301 /app/;
}

location /app/ {
    # No URI on proxy_pass: the original request URI is passed through
    # unchanged, so the backend sees /app/... .
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

plus `BASE_PATH=/app` in the app's environment. With
`proxy_pass http://127.0.0.1:8080/;` — a URI — nginx strips the
`/app/` prefix and the backend sees `/cdr/123`, the same breakage as
Apache.

### Check it end to end

```bash
# straight at the app - must answer 200 "ok"
curl -i http://127.0.0.1:8080/app/healthz

# through the proxy - must answer the same
curl -i https://voip.example.com/app/healthz

# and a real page must come back with the prefix intact
curl -i https://voip.example.com/app/cdr/123
```

If the first one answers 404, the app was started without
`BASE_PATH=/app` (or with a different prefix). If the first answers
200 and the second does not, the proxy is not forwarding `/app/...`.

### Without a prefix

Leave `BASE_PATH` unset. The app serves at the root exactly as
before — the prefix is opt-in and the default behaviour is
unchanged.

## Pcap storage layout (assumed)

```
{PCAP_DIR}/YYYY-MM-DD/HH/MM/{TYPE}/{TYPE}_YYYY-MM-DD-HH-MM.tar.zst
```

where `{TYPE}` is `SIP`, `RTP`, `GRAPH`, etc. The `cdr_tar_part` table
maps each CDR to a byte offset inside its minute's `tar.zst`. `rusto-voip-mon`
streams extracts via `zstd` + `tar` decoders without ever loading a whole
archive into memory, so a 1 GB minute's archive doesn't pin a 1 GB RSS.

PCAPs inside each archive come in two flavors:

- Raw `pcap` blobs (network byte order, linktype header at offset 20)
- VoIPmonitor's per-call LZO-compressed chunks
  (`LZO` 3-byte magic, then repeated `[u32 size][u32 compress_size][…]`
  frames). `rusto-voip-mon` decodes both inline and merges the packets
  from SIP + RTP archives into a single time-ordered pcap per CDR.

## Auth

Reuses VoIPmonitor's `users` table. Verified hashes:

- Legacy unsalted MD5 (32 hex chars) — what `admin/admin` ships with
- PHP `password_hash()` output (`$2y$...`, `$2a$...`, `$2b$...`) — bcrypt

A startup warning is logged if a user is still using the legacy MD5 hash.
Rotate the password through the upstream VoIPmonitor GUI to migrate.

Honored permission flags:

| `users` column | Used by rusto-voip-mon |
|---|---|
| `is_admin` | Superuser — implies `can_cdr` and `can_pcap`. Admin rows get full access even if the per-feature columns are NULL. |
| `can_cdr` | CDR list / detail access. NULL or `0` → 403 on `/` and `/cdr/:id`. |
| `can_pcap` | PCAP download endpoints. NULL or `0` → 403 on `/pcap/:id` and `/pcap/batch`. |
| `blocked`, `password_expired` | Login rejected if either is set. |

### Active Directory login

Set `AD_URL` (plus `AD_BASE_DN`, `AD_BIND_DN`, `AD_BIND_PASSWORD`) and the
app also accepts directory credentials. The local `users` table stays the
source of truth for **who may use the app and with which permissions** — AD
only answers "is this password correct?".

The flow, per login attempt:

1. The local `users` table is checked first (existing behaviour, unchanged).
2. On failure, the app binds as the service account, searches for the user
   with `AD_USER_FILTER`, then binds **as the user** with the submitted
   password. The search only finds the DN; the user bind is the actual
   authentication.
3. The AD account is mapped onto a local `users` row:
   * **row exists** → its `is_admin` / `can_cdr` / `can_pcap` bits apply, and
     a `blocked` row blocks the AD login too;
   * **no row, `AD_AUTO_PROVISION=yes`** → a row is created with the
     provisioning permissions and a random, unusable local password (the AD
     password is never stored);
   * **no row, `AD_AUTO_PROVISION=no`** → refused with *"Your account is not
     authorised for this application"*.

Both the browser form (`POST /login`) and the API token endpoint
(`POST /auth/tokens`) go through the same code path.

**Operator notes**

* A **misconfigured** directory is a boot error, not a silent fallback — an
  operator who set `AD_URL` expects directory logins to work.
* Plain `ldap://` without StartTLS is refused at boot unless
  `AD_ALLOW_INSECURE=yes`. Use `ldaps://` where you can.
* The username is LDAP-escaped (RFC 4515) before it goes into the filter,
  an empty password is refused before any network call (an LDAP bind with an
  empty password is an *unauthenticated* bind and succeeds), and every
  failure returns the same *"Invalid username or password"* message — the
  login page cannot be used to enumerate AD accounts.
* `AD_GROUP_DN` uses `LDAP_MATCHING_RULE_IN_CHAIN`, so a user in a nested
  sub-group of the required group still passes.
* Directory-provisioned accounts need `INSERT` on the `users` table — see the
  grant notes in `docs/sensor-updates.md`.

## Project layout

```
src/
  main.rs           # bootstrap, router, middleware wiring
  config.rs         # env var loading
  state.rs          # AppState (config + db pool + token store)
  db.rs             # MySQL pool
  error.rs          # AppError + IntoResponse
  middleware.rs     # request logging, trace IDs
  auth/
    mod.rs
    password.rs     # dual MD5/bcrypt verification + verify_login()
    ldap.rs         # Active Directory client (bind, search, group check)
    session.rs      # signed-cookie session (base64-url JSON + HMAC)
    token.rs        # bearer-token store (in-memory, HMAC-signed ids)
  cdr/
    mod.rs          # CDR row + filters + WHERE-clause builder
  routes/
    mod.rs
    login.rs        # GET/POST /login, POST /logout, POST /tz
    auth.rs         # POST/GET/DELETE /auth/tokens
    cdr.rs          # GET /, GET /cdr/:id, GET /cdr/export.csv, POST /cdr/select
    pcap.rs         # GET /pcap/:cdr_id, POST /pcap/batch (streaming)
templates/
  base.html         # shell, topbar, TZ dropdown, token list
  login.html
  cdr_list.html     # checkbox + batch download + filter form
  macros.html       # shared form-field macros
static/
  css/style.css
  js/app.js         # selection persistence, batch POSTs, filter debouncing
  img/
    logo.svg        # canonical — glow filter baked in for dark themes
    logo-glow.png   # transparent PNG fallback for non-SVG contexts
docs/
  API.md            # full HTTP API reference
Dockerfile          # multi-stage build (rust:1.83 → debian:bookworm-slim)
docker-compose.yml  # example wiring against existing voipmonitor host
.env.example        # every env var with safe defaults
```

## Roadmap

- **Shipped**
  - Auth (MD5 + bcrypt), CDR list + filters + pagination, CDR detail, CSV export
  - Single + batch PCAP download (position-based extraction from `cdr_tar_part`,
    VoIPmonitor LZO format decoded inline, merged SIP+RTP pcap output)
  - Cross-page batch selection + filter-mode batch download
  - Bearer-token auth + `docs/API.md`
  - Multi-value caller / called search (`caller_in`, `called_in` SQL IN-list)
  - Brand-glow logo baked into the SVG for dark-theme legibility
  - Admin override (`is_admin` implies all per-feature permissions)
  - Per-operator timezone selector (seconds precision, half/quarter-hour zones),
    with a server-side default and an optional DB-storage offset
  - UDP source/destination port filters on the first INVITE
    (`cdr.sipcallerport` / `cdr.sipcalledport`, multi-value), plus the same
    ports shown as columns in the CDR list
  - MOS timeline + RTP stats chart on CDR detail (`GET /cdr/:id/rtp-chart.json`,
    per-leg jitter / MOS / loss / jitter / one-way delay from the on-disk RTP pcap),
    with a per-leg spectrogram band above it and a playback marker on it
  - sngrep-style call-flow diagram on CDR detail (phase boxes, proportional
    widths, worst-response-code colouring)
  - SIP message timeline sourced from the merged pcap archive when available,
    falling back to `sip_msg`; raw SIP body expands into a full-width row
  - Per-user RBAC UI (`/admin/users` — create, edit, reset password, delete,
    with self-lockout protection)
  - Sensor / collector admin UI (`/admin/sensors` — CRUD over
    `sensors` / `sensor_stats`)
  - `<noscript>` fallbacks for every JS-only control (Apply button always
    visible, batch download, TZ apply, reset-to-today)
  - Termination-reason column on the CDR list + detail (Q.850 / SIP reason
    text resolved through VoIPmonitor's `cdr_reason` lookup table, numeric
    Q.850 cause, both shown side by side) — schema probed at boot,
    degrades gracefully on installs without `cdr_reason_string_enable`
  - Multi-value termination-reason search on `GET /` (`?reason=…` text
    patterns, `?reason_cause=…` numeric Q.850 causes), carried by the CSV
    export and the batch downloads
  - Call-audio playback for more than G.711 — G.722, G.729 and Opus are
    decoded to PCM and served as WAV (`GET /cdr/:id/audio.wav`), with the
    dynamic payload types (96-127) bound to their codec through the SDP's
    `a=rtpmap:` line
  - **Dashboard** (`GET /dashboard`) — calls per hour, calls per sensor, the
    SIP response-code distribution and the MOS / packet-loss distributions,
    all drawn as inline SVG from the same WHERE clause as the list
  - **Trigger rules** — "this filter matched more than N calls in the last
    W minutes", written in the list's own query-string language, evaluated
    on a timer and logged (no mail, no webhook — the app talks to MySQL
    and the pcap spool, and nothing else)
  - **Quality thresholds on the CDR list** — minimum packet loss (%),
    average jitter (ms) and average one-way delay (ms), each matching
    *either* leg: the two directions are two different network paths, and
    "which calls lost packets" must not require both to be bad. The MOS
    threshold was repaired on the way — a fractional MOS (`4.2`) was
    dropped by the parser and the form came back showing a tenth of what
    was typed
  - **Media endpoints on the CDR list** — a `media` column shows the RTP
    endpoints that actually carried the audio (`a_saddr → b_saddr`), which
    on a proxied call are a completely different pair from the SIP
    addresses. The `?media_ip=` filter matches either leg, and travels with
    the CSV export and the batch pcap download
- **Next**
  - (nothing queued — pick the next item)
- **Later**
  - Alerts by mail / webhook — the trigger engine already fires and logs;
    only the delivery channel is missing
  - Scheduled reports

## License

Dual-licensed under MIT or Apache-2.0, at your option.
