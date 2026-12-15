# rusto-voip-mon HTTP API

This document is the canonical reference for every HTTP endpoint exposed
by rusto-voip-mon. Every example is a `curl` one-liner you can run as-is
against a live instance (replace `$HOST` with your server URL and
`$TOKEN` with a bearer token — see the auth section below).

The same endpoints also work from a browser — the login form sets a
signed cookie and the JS on the CDR list / detail pages uses `fetch()`
with the cookie implicit. The bearer-token variant below is the same
request but with `Authorization: Bearer …` instead.

## Conventions

- **Base URL**: assume `http://localhost:8080`; use HTTPS in production.
- **Content types**:
  - Request: `application/json` unless noted (form fields use
    `application/x-www-form-urlencoded`).
  - Response: depends on the endpoint; `application/json`,
    `text/csv`, `application/vnd.tcpdump.pcap`, or `application/zip`.
- **Errors**: JSON `{"error": "..."}` with an appropriate 4xx / 5xx
  status code. The auth endpoints return plain text.
- **Timestamps** in responses are naive (`YYYY-MM-DD HH:MM:SS`) in the
  server's configured timezone (override per-user via the topbar
  dropdown, see `POST /tz` below).
- **Auth**: every endpoint except `/login`, `/healthz`, `/static/*`
  requires a session. Either:
  - A signed `Cookie: <COOKIE_NAME>=<payload>.<hmac>` set by `/login`, OR
  - An `Authorization: Bearer <id>.<hmac>` token issued by
    `POST /auth/tokens` (long-lived, recommended for scripts / CI).

---

## Serving under a path prefix

Every endpoint below is written without a prefix. If the app runs
behind a reverse proxy under a path prefix, set `BASE_PATH` and the
prefix is prepended to every path — request and response alike:

```bash
BASE_PATH=/app
```

With that set, `GET /cdr/3407244` becomes `GET /app/cdr/3407244`, and
the `Location:` header of every redirect points inside the prefix
(`/app/login`, not `/login`). The API's own paths are unchanged
otherwise — the prefix is purely a mount point.

The reverse proxy has to forward the prefix **unstripped**: the app
is mounted at `/app/` and answers nothing outside that mount, so
`/app/cdr/3407244` must arrive as `/app/cdr/3407244`. A request that
arrives outside the mount gets a 404 that names the mount and the
proxy line to use. See "Behind a reverse proxy (path prefix)" in the
README for the Apache and nginx configs.

---

## Health

### `GET /healthz`

Liveness probe for orchestrators. Returns the literal string `ok` with
`200 OK` as long as the process is running. Does not touch the database.

```bash
curl -fsS $HOST/healthz
# → ok
```

---

## Authentication

### `GET /login`

Renders the login form. No auth required.

```bash
curl -fsS $HOST/login
# → HTML page
```

### `POST /login`

Browser login. Form-encoded `username` + `password` (and optional `next`
for the redirect target). On success, sets the session cookie and
redirects to `next` or `/`.

When the app is configured for Active Directory (`AD_URL`), the same form
also accepts directory credentials: the local `users` table is checked
first, and on failure the app falls back to the directory. The account
must still map onto a local `users` row (see the README section
*Active Directory login*).

```bash
curl -fsS -c cookies.txt -X POST $HOST/login \
     -d 'username=admin' -d 'password=admin' -d 'next=/'
# → 302 redirect, Set-Cookie: rusto_session=…
```

### `POST /logout`

Invalidates the current session. Always returns 302 → `/login` and
clears the cookie.

```bash
curl -fsS -b cookies.txt -X POST $HOST/logout
```

### `POST /tz`

Update the per-user timezone override (the topbar dropdown). Form
fields:

| Field | Type | Notes |
|---|---|---|
| `tz_offset_hours` | integer `-12..14` | `0` clears the override |
| `next` | relative URL | redirect target (defaults to `/`) |

```bash
curl -fsS -b cookies.txt -X POST $HOST/tz \
     -d 'tz_offset_hours=-3' -d 'next=/?from=2026-09-25&to=2026-09-25'
```

### `POST /auth/tokens`

Exchange `username` + `password` for a long-lived bearer token. Use
this for scripts / CI / `curl` workflows — single `Authorization: Bearer …`
header works on every protected endpoint from then on.

Request body:

```json
{
  "username": "admin",
  "password": "...",
  "label": "CI deploy",
  "ttl_seconds": 7776000
}
```

| Field | Required | Notes |
|---|---|---|
| `username` | yes | |
| `password` | yes | |
| `label` | no | human-readable, shown in `GET /auth/tokens` |
| `ttl_seconds` | no | default 90 days, clamped to `[60, 5 years]` |

Active Directory credentials work here too when `AD_URL` is configured —
the endpoint uses the same credential check as `POST /login`.

Response 200:

```json
{
  "token": "abc123…64hex…def456.hmac64hex",
  "expires_at": 1234567890
}
```

```bash
# Issue a 30-day CI token
curl -fsS -X POST $HOST/auth/tokens \
     -H 'Content-Type: application/json' \
     -d '{"username":"admin","password":"admin","label":"prod-deploy","ttl_seconds":2592000}'
# → {"token":"...","expires_at":1234567890}
```

Save the token somewhere (1Password, vault, `.netrc`-equivalent) — the
server only stores the metadata, not the token itself, and the token is
never returned again after this endpoint.

### `GET /auth/tokens`

List your own active tokens. Returns metadata only — never the token
value. Response 200: `[{id, label, created_at, expires_at}, …]`.

```bash
curl -fsS -H "Authorization: Bearer $TOKEN" $HOST/auth/tokens
```

### `DELETE /auth/tokens/:id`

Revoke one of your tokens by its id. Returns 204 on success, 404 if the
id is unknown or belongs to another user (no enumeration leak).

```bash
curl -fsS -X DELETE -H "Authorization: Bearer $TOKEN" \
     $HOST/auth/tokens/abc123…64hex…
```

---

## Dashboard

### `GET /dashboard`

Charts over the same CDR set as the list. The page accepts **the same
query parameters as `GET /`** — the filter is parsed by the same code and
turned into the same WHERE clause, so the charts always cover exactly the
calls the list would show.

| Chart | What it shows |
|---|---|
| Calls per hour | the call volume per hour, with the calls that ended on a SIP response of 4xx or worse split out |
| Calls per sensor | the calls per sniffing device (`cdr.id_sensor`), named from the `sensors` table |
| Final SIP response code | the distribution of `cdr.lastSIPresponseNum` |
| MOS distribution | the call MOS in fixed buckets (`4.5+`, `4.0-4.4`, `3.5-3.9`, `3.0-3.4`, `<3.0`, `n/a`) |
| Packet loss (worse leg) | the worse of the two legs, in buckets (`0%`, `<1%`, `1-5%`, `5-20%`, `20%+`) |

The busiest numbers (top callers / top callees) sit behind a collapsed
"Top numbers" section — they are interesting, but not on every shift.

Every probe is shown by its **name** next to its id — "probe-north (3)"
— in the CDR list's sensor column, in the "Sensor ID(s)" filter chips,
in the dashboard's sensor tick list and on the charts. The name comes from
the `sensors` table; a probe with no name falls back to "sensor 3", and a
call no probe recorded says "no sensor". A failure to read the `sensors`
table leaves the ids on screen — the page still works.

The calls-per-hour chart stacks **one band per sensor**: a probe that
goes quiet leaves a hole in its band, and a probe that starts failing
shows up as a band that grows. The legend carries each sensor's call
count. The sensors on show are picked on the page — a GET form with
a checkbox per sensor, so the tick list works without JavaScript — and
the other filters ride along as hidden inputs. Unticking a sensor mutes
it: its calls are left out of the charts.

A second chart is the **SIP-codes heatmap**: one row per sensor, one
column per time bucket, the colour of a cell is the class of the SIP
code most of that bucket's calls ended on (2xx green, 3xx amber, 4xx red,
5xx/6xx orange), the shade is the number of calls, and the tooltip has
the full breakdown. It is a **table**, not an SVG: the time header and
the sensor-name column stick while a day of 10-minute buckets scrolls
sideways, and the day each column belongs to is a header row of its own.

| Query param | Values | Notes |
|---|---|---|
| `stack` | `sensor` (default) &#124; `result` | `sensor` = one band per sensor; `result` = the calls that ended on a SIP response of 4xx or worse against the answered ones |
| `sensors` | sensor ids | the tick list: `sensors=1&sensors=4` or `sensors=1,4`. The parameter is absent while nothing has been picked (every sensor is shown) and an empty list mutes every sensor |
| `codes_bucket` | `30` (default) &#124; `10` &#124; `60` | the bucket the codes heatmap cuts the window into, in minutes |

The charts also carry a **time window selector** (1h / 6h / 24h / today),
which sets `from` and `to` and keeps the other filters.

```bash
# The calls per hour with two sensors on show, in 10-minute code buckets
curl -fsS -b cookies.txt "$HOST/dashboard?sensors=1,4&codes_bucket=10" | head -c 2000
```

The response is HTML: the charts are inline SVG, rendered on the server, so
the page needs no JavaScript and no second request. Each SVG carries its
own stylesheet and every colour has a literal fallback, so the charts
stay legible even when the served `static/css/style.css` is out of date.
The heatmap is plain HTML with its own stylesheet for the same reason.

Every timestamp on the dashboard is in the operator's **chosen timezone**:
the page says which one (`times in UTC+03:00`) and carries the same TZ
picker as the CDR list, so it can be changed without leaving the page.
The MySQL session timezone the driver sets (`time_zone='+00:00'`) does
not matter — the app shifts the stored `calldate` values in Rust and
the SQL avoids timezone-dependent functions. The trigger firings listed
at the bottom of the page are in the same zone.

```bash
# The dashboard for the calls that lost more than 2% of their packets
curl -fsS -b cookies.txt "$HOST/dashboard?loss_min=2" | head -c 2000
```

The same page lists the configured trigger rules and the firings so far.

## Quality

### `GET /quality`

The code-composition page: the calls grouped by **member** — a phone number
or a signalling IP — with the composition of the final SIP response codes
shown as a total, as a timeline and as a drill-down. It is the page that
answers *who is failing*; the dashboard answers *how is the traffic*.

The page accepts **the same filter parameters as `GET /`** (the CDR list
filters — `caller`, `src_ip`, `sip_code`, `loss_min`, …) and adds its own:

| Parameter | Values | Default | Meaning |
|---|---|---|---|
| `dim` | `ip` \| `sensor` | `ip` | the dimension the calls are grouped by: signalling IPs or sensors |
| `side` | `caller` \| `called` | `caller` | which side of the call the IP is taken from (the sensor dimension has no side) |
| `window` | `15` \| `30` \| `60` \| `180` \| `360` \| `1440` | `60` | the length of the window, in minutes (15 min is the floor) |
| `bucket` | `15` \| `30` \| `60` | `15` | the bucket size of the timeline, in minutes |
| `baseline` | `prev` \| `yesterday` \| `none` | `prev` | what the change is measured against |
| `refresh` | `15` \| `30` \| `60` \| `0` | `30` | the live-refresh interval in seconds; `0` switches it off |
| `member` | any member key | — | opens the drill-down of one member |

The window ends *now*: the page is about what is happening, not about a
fixed range. The baseline window is the previous window of the same length
(`prev`), the same window one day earlier (`yesterday`), or nothing at all
(`none`).

```bash
# The last 15 minutes, per signalling IP, against the previous 15 minutes
curl -fsS -b cookies.txt "$HOST/quality?window=15&dim=ip&side=caller" | head -c 2000

# The same window, but per sensor, against yesterday
curl -fsS -b cookies.txt "$HOST/quality?window=60&dim=sensor&baseline=yesterday" | head -c 2000

# The drill-down of one member
curl -fsS -b cookies.txt "$HOST/quality?window=60&member=10.30.2.9" | head -c 2000
```

The composition is built from the **SIP code *and* its termination
reason** — 486 "Busy Here" and 486 "User busy" are different findings, so
they are different rows, different bar segments and different tooltips. The
reasons are also aggregated on their own, so a "Busy Here" coming from every
code stands out.

The **answer rate** is the headline metric: 2xx over every call in the
window, with a call that has no recorded SIP response counted as not
answered. A member is only judged above a **volume floor** of 20 calls, so
one failed call never reads as an outage — but a member whose traffic
collapsed is reported even below the floor, because the collapse is the
signal.

The live refresh is a progressive enhancement: every control is a plain
link, so the page works with JavaScript switched off.

---

## CDR list / detail

### `GET /`

Paginated, filtered CDR list. Every query parameter is optional; the
defaults give "today's CDRs, page 1, 50 per page".

| Query param | Type | Notes |
|---|---|---|
| `from` | `YYYY-MM-DDTHH:MM` | local time (uses `APP_TZ_OFFSET_HOURS` or session TZ) |
| `to` | same | exclusive |
| `caller`, `called` | substring | case-insensitive `LIKE %…%` (fuzzy; cheap on small filters, expensive on large) |
| `caller_in` | exact (string) | repeated keys OR comma-separated — emits `caller IN (?, ?, ?)` (exact, index-friendly) |
| `called_in` | exact (u64) | repeated keys OR comma-separated — parsed as `u64`, stringified on bind — emits `called IN (?, ?, ?)` |
| `src_ip`, `dst_ip` | CSV | repeated keys OR comma-separated |
| `media_ip` | CSV | RTP media endpoints (`cdr.a_saddr` / `cdr.b_saddr`) — repeated keys OR comma-separated; matches **either** leg, so a value is "any call whose media touched this host" |
| `sip_code` | CSV | e.g. `486,487,503` |
| `mos_min`, `mos_max` | `0.0 .. 5.0` | 0.1 steps — `mos_min=4.2` means "MOS ≥ 4.2" |
| `loss_min` | percent | minimum RTP packet loss on **either** leg (`cdr.a_packet_loss_perc_mult1000` / `b_…`) |
| `jitter_min` | milliseconds | minimum average RTP jitter on **either** leg (`cdr.a_avgjitter_mult10` / `b_…`) |
| `delay_min` | milliseconds | minimum average one-way RTP delay on **either** leg (`cdr.a_delay_avg_mult100` / `b_…`) |
| `duration_min`, `duration_max` | seconds | |
| `id_sensor` | CSV | VoIPmonitor sensor IDs |
| `reason` | CSV / repeated | termination-reason text — case-insensitive substring, OR-ed across values; matched against both the Q.850 and the SIP-protocol reason text |
| `reason_cause` | CSV / repeated | numeric Q.850 cause codes — exact match (`16` = normal clearing, `17` = user busy, `18` = no answer, `21` = call rejected) |
| `page` | integer | default 1 |
| `page_size` | integer | default 50, max 500 |
| `tz_offset_hours` | `-12..14` | overrides session TZ for this URL only |

```bash
# Today's failed calls (4xx/5xx) with bad MOS
curl -fsS -b cookies.txt "$HOST/?from=2026-09-25T00:00&to=2026-09-25T23:59&sip_code=4,sip_code=5&mos_max=3.0" \
  | head -c 2000
```

Multi-value exact-match: when you know the specific caller/called
numbers, prefer `caller_in` / `called_in` over the substring `caller`
/ `called` fields. Repeated keys and a single comma-joined key both
work; the SQL is a single `IN (…)` clause instead of a chain of
`LIKE OR LIKE` — much cheaper on large tables.

```bash
# Find all calls from 3 specific callers to 2 specific callees
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "$HOST/?caller_in=alice&caller_in=bob&caller_in=carol&called_in=491234567&called_in=491234568"

# Same, comma-separated form
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "$HOST/?caller_in=alice,bob,carol&called_in=491234567,491234568"
```

#### Quality thresholds

Three minimum thresholds on the RTP quality of the call, each of them
matching **either** leg:

| Param | Unit | Column(s) | Semantics |
|---|---|---|---|
| `loss_min` | percent | `cdr.a_packet_loss_perc_mult1000`, `cdr.b_packet_loss_perc_mult1000` | the call matches when one of the two directions lost at least this share of its packets |
| `jitter_min` | milliseconds | `cdr.a_avgjitter_mult10`, `cdr.b_avgjitter_mult10` | average jitter of one of the two directions |
| `delay_min` | milliseconds | `cdr.a_delay_avg_mult100`, `cdr.b_delay_avg_mult100` | average one-way delay of one of the two directions |

The A leg and the B leg are two different network paths (the caller's
uplink and the callee's), so "which calls were bad" is one question, not
two — a threshold matches when either direction is over the line. The
thresholds are typed in the operator's units and converted into the
columns' own scales (loss × 1000, jitter × 10, delay × 100), so
`loss_min=2` is "at least 2% lost" and not "at least 0.2%".

```bash
# Calls where one direction lost more than 2% of its packets
curl -fsS -H "Authorization: Bearer $TOKEN" "$HOST/?loss_min=2"

# Calls with more than 30 ms average jitter, or a one-way delay over 200 ms
curl -fsS -H "Authorization: Bearer $TOKEN" "$HOST/?jitter_min=30&delay_min=200"
```

#### Termination reason

The CDR list shows a **reason** column — why the call ended. VoIPmonitor
stores it as an FK into its `cdr_reason` lookup table
(`cdr.reason_q850_text_id` / `cdr.reason_sip_text_id`), plus the
numeric causes (`cdr.reason_q850_cause`, `cdr.reason_sip_cause`).

The app probes the live schema at boot. If the operator's install has
the columns (VoIPmonitor writes them only when
`cdr_reason_string_enable = yes` is set in `voipmonitor.conf`), the
reason column and the reason filters work. If not, the column renders
empty and the reason filters are ignored (a warning lands in the log)
— the app never breaks with "Unknown column".

Two filters, both multi-value:

| Param | Semantics |
|---|---|
| `reason` | free text, case-insensitive substring, OR-ed across values; each value is matched against the Q.850 reason text **and** the SIP-protocol reason text. A purely numeric value (`reason=16`) also matches the numeric Q.850 cause. |
| `reason_cause` | numeric Q.850 cause codes, exact match |

Note on the lookup table: VoIPmonitor's `cdr_reason` often holds
`"16 (text missing)"` for the causes it has no localized text for, and
the same cause can point at several lookup rows. The app therefore
shows the **numeric cause** in the reason column when the stored text
is such a placeholder, and `?reason_cause=16` (exact match on
`cdr.reason_q850_cause`) is the reliable filter on those installs.

The column shows the numeric cause **and** its text side by side —
`16 · Normal clearing`. The number alone is the only usable
information on installs whose lookup table holds placeholders, and the
text alone hides the code an operator has to correlate with a
provider's report. The hover title carries both flavours
(`Q.850: 16 · Normal clearing | SIP: Call completed`), and the CDR
detail page repeats the other flavour in parentheses.

```bash
# Calls that ended "busy" — any reason whose text contains "busy"
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "$HOST/?reason=busy"

# Several reasons at once (repeated keys or comma-joined, both work)
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "$HOST/?reason=busy&reason=no%20answer"
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "$HOST/?reason=busy,no%20answer"

# By numeric cause instead of by text
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "$HOST/?reason_cause=16,17"
```

The reason filter travels with every other query parameter: the CSV
export, the "all matching" batch-PCAP download and the paginated links
all carry it.

The same query string also powers the CSV export, the new "all matching"
batch-PCAP download, and the pre-fetched adjacent pages in the
topbar's pagination.

### `GET /cdr/:id`

CDR detail. Renders an HTML page with the call's basic fields + a
placeholder for the SIP flow (deferred to v0.3).

```bash
curl -fsS -b cookies.txt $HOST/cdr/3407244
```

### `GET /cdr/:id/audio.wav`

Per-leg call audio as a WAV file, reconstructed from the on-disk pcap
archive. `?leg=a` (caller), `?leg=b` (callee) or `?leg=both` (one
stereo file, caller left / callee right).

```bash
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "$HOST/cdr/3407244/audio.wav?leg=a" -o call-a.wav
```

The audio is decoded from the RTP stream in the merged SIP+RTP pcap
that `GET /pcap/:cdr_id` already serves — not from
`sip_msg.rtp_payload_data`, which is only populated when the
VoIPmonitor install is configured to store RTP payloads in the
database. The pcap is always there.

| Payload type | Codec | Result |
|---|---|---|
| 0 | PCMU (µ-law) | `audio/wav`, 8 kHz mono 16-bit PCM |
| 8 | PCMA (A-law) | `audio/wav`, 8 kHz mono 16-bit PCM |
| 9 | G.722 | `audio/wav`, 16 kHz mono 16-bit PCM |
| 18 | G.729 | `audio/wav`, 8 kHz mono 16-bit PCM |
| 96-127 | whatever the SDP bound to it (usually Opus) | `audio/wav`, at that codec's own rate |
| anything else | GSM, G.723.1, … | `404` — no decoder for that codec |

The dynamic payload types (96-127) carry no codec of their own — the
binding is in the SDP's `a=rtpmap:` line. The endpoint reads it from
the SIP messages of the same pcap, and from the `sip_msg` table when
the pcap archive no longer holds the SIP part (the two archives have
separate retention).

A `404` also means: the CDR doesn't exist, the pcap archive is gone
or unreadable, the leg carries no decodable media, or the leg's RTP
source address is unknown.

The recording runs on the **media clock**: every packet is placed at
its RTP timestamp rather than at its pcap arrival second, so the
network's jitter doesn't leave a click at every packet boundary — the
silence you hear is the silence that was really in the call. It keeps
the playback in step with the media timeline: the second you hear is
the second the playback marker points at.

Each leg is rendered against the **call's** first RTP packet, not
against its own first packet. Both legs therefore share one time
origin: a leg that answers late starts with the silence that really
preceded it, and playing the two legs together reproduces the call
instead of two unrelated recordings. (The leading silence is capped at
600 s so a corrupt timestamp cannot produce a gigantic file.)

The two legs can be in different codecs and therefore at different
rates — and a stereo file has one rate for both channels — so the
lower-rate leg is resampled up to the higher one.

The CDR detail page renders one `<audio>` player per decodable leg
automatically; legs whose codec we cannot decode get no player at all.

### `GET /cdr/:id/rtp-chart.json`

Per-second RTP statistics of the call, computed from the on-disk RTP
pcap.

| Field | Meaning |
|---|---|
| `a_to_b` / `b_to_a` | per-bucket stats of the two directions. Every bucket carries `time_offset_secs` — seconds from the **first RTP packet of the whole call** |
| `a_leg_label` / `b_leg_label` | the two endpoints of the call |
| `a_start_secs` / `b_start_secs` | where each leg's media starts on that shared timeline |
| `a_end_secs` / `b_end_secs` | where each leg's media ends on that shared timeline. The span between the two is that leg's RTP duration — the two legs of a call routinely differ (one side answers late, one side hangs up first) |
| `duration_secs` | span of the media — first packet to last packet |

Both legs share one clock (the first RTP packet of the call), so the
two curves, the spectrogram and the playback marker all line up.

```bash
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "$HOST/cdr/3407244/rtp-chart.json"
```

#### Media timeline panel

The CDR detail page renders that chart as the **Media timeline** panel:

- above the jitter / MOS curves sits a **spectrogram band** with one
  row per leg (A on top, B below). Every row is drawn with the chart's
  own time scale, so the same second is at the same x in both rows and
  the two streams can be compared directly. The rows are computed in
  the browser from each leg's own WAV (logarithmic frequency axis,
  100 Hz .. 4 kHz), so they cost the server nothing. Only the legs
  with decodable audio get a row;
- a **bracket** under each row marks where that leg actually carried
  RTP, and a summary line spells the two spans out ("A RTP 0:09.3 ->
  0:14.5 (5.2 s) . B RTP 0:02.1 -> 0:15.1 (13.0 s)"). Without it there
  is no way to tell "this leg was silent here" from "this leg had no
  media at all here";
- a **play / stop button** that plays every decodable leg of the call at
  once, with a marker on the timeline showing the playback position of
  the running stream.

### `GET /cdr/export.csv`

Stream the matching CDRs as CSV. Same filter params as `/`. Output
columns: `id, calldate, callend, duration, caller, called, last_sip,
reason, reason_q850_cause, mos, id_sensor`. Capped by `CSV_EXPORT_LIMIT`
(10,000 by default; per-request `?csv_limit=N` overrides).

```bash
curl -fsS -b cookies.txt "$HOST/cdr/export.csv?from=2026-09-25T00:00&to=2026-09-25T23:59" \
  -o cdrs.csv
```

### `POST /cdr/select`

Persist the operator's batch-download selection across page navigation.
JS on the CDR list page POSTs the full current selection on every
checkbox toggle (debounced 400ms); the response carries a refreshed
session cookie.

Request body: `{"ids": [3407244, 3407245, ...]}`. Returns `204 No Content`.
Capped at 100 ids per session (oldest dropped, latest kept).

```bash
curl -fsS -b cookies.txt -c cookies.txt -X POST $HOST/cdr/select \
     -H 'Content-Type: application/json' \
     -d '{"ids":[3407244,3407245]}'
```

---

## PCAP download

Both endpoints stream via `tokio::sync::mpsc` + `Body::from_stream` —
the response starts as soon as the first bytes are ready, no buffering
the whole pcap in memory.

### `GET /pcap/:cdr_id`

Stream the merged SIP + RTP pcap for one CDR. Output is a single
`application/vnd.tcpdump.pcap` file (~10 KB–1 MB depending on call
length). Internally:

1. Look up `cdr_tar_part` for byte offsets into the minute's tar.zst
   archive.
2. Fall back to scanning by `cdr_next.fbasename` (the per-call pcap
   filename) when no byte offsets are indexed.
3. zstd-decompress the tar, extract the inner pcaps, strip per-call
   pcap global headers (every chunk after the first).
4. LZO-decompress VoIPmonitor's per-call RTP blobs (the
   `LZO`-prefixed chunks).
5. Merge into a single sorted-by-timestamp pcap.

```bash
curl -fsS -b cookies.txt $HOST/pcap/3407244 -o cdr-3407244.pcap
wireshark cdr-3407244.pcap
```

### `POST /pcap/batch` / `GET /pcap/batch`

Zip up to 100 pcaps into one archive. Two modes — exactly one of
`ids` or `filter` per request. Both POST (JSON body) and GET (query
string) accept the same input shapes; POST is what the JS frontend
uses, GET is what the no-JS `<noscript>` link and any `curl` /
scripts / bookmarks hit.

#### `ids` mode — per-row selection

POST request body:

```json
{ "ids": [3407244, 3407245, 3407246] }
```

GET query string (repeated `?ids=N` keys or comma-joined `?ids=1,2,3`
both accepted):

```
?ids=3407244,3407245,3407246
```

Response: `application/zip`. Contents:

- `cdrs.csv` — one row per CDR (id, calldate, callend, duration, caller,
  called, src_ip, dst_ip, last_sip, mos, id_sensor) with a two-line
  `# rusto-voip-mon` header explaining the timezone the timestamps are
  rendered in (the operator's resolved TZ — session override → server
  default). Lets a downstream analyst correlate each `cdr-<id>.pcap`
  back to who-called-whom without trawling the GUI.
- One `cdr-<id>.pcap` per CDR.

```bash
# POST (JS frontend)
curl -fsS -X POST $HOST/pcap/batch \
     -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"ids":[3407244,3407245,3407246]}' \
     -o pcaps.zip

# GET (no-JS / curl / scripts) — same result
curl -fsS -H "Authorization: Bearer $TOKEN" \
     "$HOST/pcap/batch?ids=3407244,3407245,3407246" \
     -o pcaps.zip

unzip -l pcaps.zip
# → cdr-3407244.pcap
# → cdr-3407245.pcap
# → cdr-3407246.pcap
```

Duplicates are collapsed; ids <= 0 are dropped; > 100 ids returns
`400 Bad Request`.

#### `filter` mode — "download all matching"

Powers the **Download zip of all matching pcaps** button next to
"Export CSV" on the list page. The server parses `filter` the same way
it parses the list-page query string and resolves it to all matching
CDRs (capped at 100).

POST request body:

```json
{ "filter": "from=2026-09-25T00:00&to=2026-09-25T23:59&mos_max=3.0&sip_code=4&sip_code=5" }
```

GET query string (the value of `filter` itself needs to be URL-encoded):

```
?filter=from%3D2026-09-24T00%3A00%26to%3D2026-09-25T00%3A00%26mos_max%3D3.0
```

`filter` is a raw `application/x-www-form-urlencoded` body (or query
value) without the leading `?`. The same field names accepted by
`GET /` work here.

```bash
# POST (JS frontend)
curl -fsS -X POST $HOST/pcap/batch \
     -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"filter":"from=2026-09-24T00:00&to=2026-09-25T00:00&mos_max=3.0"}' \
     -o bad-mos.zip

# GET (no-JS / curl / scripts) — same result.
# This is also exactly what the CDR list page's <noscript> fallback
# link points at, so an operator can bookmark it.
curl -fsS -H "Authorization: Bearer $TOKEN" \
     "$HOST/pcap/batch?filter=from%3D2026-09-24T00%3A00%26to%3D2026-09-25T00%3A00%26mos_max%3D3.0" \
     -o bad-mos.zip

unzip -l bad-mos.zip | head
```

#### Response codes

| Code | Meaning |
|---|---|
| `200 OK` | zip archive (even if some CDRs failed — failed entries are logged and skipped) |
| `400 Bad Request` | neither `ids` nor `filter`, both empty, > 100 ids, or filter matched 0 CDRs |
| `401 Unauthorized` | no valid session cookie or bearer token |
| `403 Forbidden` | user has `can_pcap = 0` (admins always pass — `is_admin = 1` implies `can_pcap`) |

---

## Status / limits

- Query timeout: every DB call is wrapped in `with_query_timeout`
  (`APP_QUERY_TIMEOUT_SECS`, default 30s). On timeout, the affected
  endpoint returns `504 Gateway Timeout`.
- CSV export: `CSV_EXPORT_LIMIT` (default 10,000 rows); per-request
  `?csv_limit=N` overrides.
- PCAP batch: 100 CDRs per request (single pcap download has no cap).
- API tokens: default 90-day lifetime, max 5 years.

## Quickstart: from zero to API call

```bash
# 1. Start the server (see README.md for env config)
cargo run --release

# 2. Get a bearer token (one-time per script)
TOKEN=$(curl -fsS -X POST http://localhost:8080/auth/tokens \
            -H 'Content-Type: application/json' \
            -d '{"username":"admin","password":"admin","label":"my-script"}' \
        | jq -r .token)

# 3. Use it on every protected endpoint
curl -fsS -H "Authorization: Bearer $TOKEN" \
     "http://localhost:8080/?from=2026-09-25T00:00&to=2026-09-25T23:59" \
  | head -c 2000

# 4. Bulk-download matching pcaps
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"filter":"from=2026-09-25T00:00&to=2026-09-25T23:59&sip_code=503"}' \
     http://localhost:8080/pcap/batch \
  -o busy-hour.zip
```
