# Sensor updates from the app — what is possible, what is safe

Research notes: can the app write to VoIPmonitor's sensor configuration,
and what actually happens when it does?

Short version: **yes, the app already does it** — the admin UI has full
CRUD over the `sensors` table. But a row in `sensors` is only half the
story: it is the *registry* the GUI shows, not the running configuration
of the probe. Three specific caveats decide how much of it is safe to
expose, and they are listed under "What the DB does not do" below.

---

## 1. What the app already has

`/admin/sensors` (admin-only) lists, creates, edits and deletes rows in
VoIPmonitor's `sensors` table:

| Column | Type | Meaning in the VoIPmonitor GUI |
|---|---|---|
| `id` | INT PK AUTO_INCREMENT | internal row handle — never renumber it |
| `id_sensor` | INT UNIQUE | the **sensor id** — must match `id_sensor` in the probe's `/etc/voipmonitor.conf` |
| `name` | VARCHAR | the sensor's display name |
| `host` | VARCHAR | manager IP, used to fetch pcap/audio from that sensor |
| `port` | INT | manager port (upstream default `5029`) |
| `disable` | TINYINT | the GUI's "Disabled" checkbox |
| `local_spool` | VARCHAR | local spool path |

Code: `src/sensors/mod.rs` (model + queries) and `src/routes/sensors.rs`
(HTTP). `sensors::backfill_from_cdr()` inserts skeleton rows for
`id_sensor` values that appear in `cdr` but have no `sensors` row, so a
fresh install has something to edit.

The editable columns map **one-to-one** onto the fields the upstream GUI
exposes under *Settings → Sensors*. So the app is a legitimate operator
interface for this table — the question is only which of its columns are
safe to write.

## 2. What the DB does not do

### 2a. `disable` does NOT stop capture

Upstream's own documentation is explicit:

> ⚠️ Warning: The GUI "Disabled" checkbox does NOT stop data collection.
> The sniffer continues running regardless of GUI status.

The app's form label used to read *"disabled (soft-hide from active
sensor lists)"* — honest about the app's own list, but it did not say
that the probe keeps recording. An operator who ticks the box expecting
the sensor to go quiet gets the opposite.

**Now fixed:** the checkbox, the list badge and a note under the list
all say that the flag only hides the sensor and does not stop the probe
capturing.

### 2b. A DB change needs a probe restart

The probe's runtime configuration lives in a *different* table
(`sensor_conf` / `sensor_config`), read at **startup** when
`mysqlloadconfig = yes` (the default). Upstream:

> The configuration from this file is loaded FIRST and then OVERWRITTEN by
> the settings in MySQL.

So the MySQL settings are authoritative — but a change made now only
takes effect the next time the probe starts. The app cannot restart a
remote probe by writing to the database. The Manager API's `reload`
command reloads *configuration from file*, not from the database, so it
does not help here either.

Practical consequence: a DB edit is a **staged** change — it becomes
effective at the operator's next restart of that sensor.

### 2c. `sensors.name` can be overwritten by the probe

In client/server mode the probe writes/updates `sensors.name` after it
logs in to the manager:

> after the client logs in to the server, the name is written / updated in
> the 'sensors' table (column 'name')

So an app-side rename of a sensor that is registered in client/server
mode can be reverted by the probe at its next login. `host`, `port`,
`disable` and `local_spool` are not touched that way.

### 2d. `sensor_stats` is live state, not configuration

`sensor_stats` is written continuously by the probe (call counters,
queue sizes, last-seen timestamps). Anything the app writes there is
overwritten within seconds. It should be read-only, full stop.

## 3. Live sensor status: the Manager API, not the database

If the goal is to *show* whether a sensor is alive, the database is the
wrong source. The right one is the **Manager API** on TCP 5029 — the
same interface the VoIPmonitor GUI itself uses.

* Endpoint: the sensor's manager port (5029 by default).
* Credentials: the **manager key**, stored in the `system` table as
  `type='manager_key'`.
* Useful commands:
  * `sniffer_stat` — JSON: version, uptime, call counters, `pbStatString`
    (SQL queue size, SQL fetch size), CPU load
  * `sniffer_threads` — per-thread state
  * `listcalls` / `listregisters` — live call and registration state
  * `getversion`, `reload`, `terminating`
* **No DB write access required** — it is a separate TCP protocol, and
  it reads live state rather than guessing it from table timestamps.

That is the clean way to add a "is this sensor up?" column or a
"last seen" indicator without touching `sensor_stats`.

## 4. Risks in the app's current code

Two real defects found while looking at this:

### 4a. Lost update in `sensors::update()` — **fixed**

```rust
"UPDATE sensors SET name = ?, host = ?, port = ?, disable = ?, local_spool = ?
 WHERE id_sensor = ?"
```

All five columns were written from the form. Editing only the *name*
rewrote `host`, `port`, `disable` and `local_spool` with whatever the
form last loaded — so a change made in the VoIPmonitor GUI between the
page load and the save was silently clobbered.

**Now:** the edit form carries the values it was rendered with as
hidden fields (`orig_*`), the server diffs the submission against them
(`sensors::changed_fields`), and the UPDATE is assembled from the
changed columns only. A field nobody touched is not written at all, so
a concurrent GUI change survives. A request without a baseline falls
back to diffing against the current row, and a save that changes
nothing sends no statement at all.

### 4b. `cdr.id_sensor` has no foreign key

`cdr.id_sensor` is a plain `SMALLINT UNSIGNED` column with no FK
constraint. Deleting a `sensors` row leaves historical CDRs pointing at a
sensor id that no longer exists (the app shows the raw id). `id_sensor`
is `UNIQUE` and must never be renumbered for the same reason.

Upstream also notes a non-deletable, auto-created `localhost` sensor on
GUI+DB-only central servers — the app's delete button will fail there
with a DB error rather than a clean message.

## 5. Database grants

The app is documented as using a **read-only** database user, which
conflicts with the sensor admin UI (and the user admin UI, and now AD
auto-provisioning) — those need writes.

Minimum grants for the app's own writes:

```sql
GRANT SELECT ON voipmonitor.* TO 'app'@'127.0.0.1';

-- sensor admin UI
GRANT INSERT, UPDATE, DELETE ON voipmonitor.sensors TO 'app'@'127.0.0.1';

-- user admin UI + AD auto-provisioning
GRANT INSERT, UPDATE, DELETE ON voipmonitor.users TO 'app'@'127.0.0.1';
```

`cdr` and `cdr_reason` can stay read-only. The current operator account
(`voipmonitor@127.0.0.1`) already has ALL PRIVILEGES on `voipmonitor.*`,
so nothing changes for the live installation.

## 6. Recommendations

| # | Change | Verdict |
|---|---|---|
| 1 | Reword the `disable` checkbox to say it does **not** stop capture | **Done** — the checkbox, the list badge and the list page now say so |
| 2 | Make `sensors::update()` write only changed fields | **Done** — see 4a |
| 3 | Add Manager-API-based live sensor status (port 5029, manager key) | **Open** — the only way to get real liveness; needs no DB writes |
| 4 | Add a "pending restart" hint after a sensor edit | **Open** — nice to have; makes the DB-vs-runtime split visible |
| 5 | Allow renaming `id_sensor` | **No** — it would orphan historical CDRs |
| 6 | Write to `sensor_stats` | **No** — overwritten within seconds |

Items 1 and 2 are done. Item 3 is a new feature (TCP client, manager-key
handling, per-sensor polling) and should be its own change.

## Sources

* <https://www.voipmonitor.org/doc/Settings> — the `sensors` table as the GUI sees it; the "Disabled does NOT stop data collection" warning
* <https://www.voipmonitor.org/doc/Sniffer_configuration> — `id_sensor` in `voipmonitor.conf`; the multi-sensor procedure (set the id → add the row → restart the sensors)
* <https://www.voipmonitor.org/doc/Manager_API> — port 5029, manager key, `sniffer_stat` / `sniffer_threads` / `reload`
* <https://www.voipmonitor.org/doc/Database_structure> — `sensors`, `sensor_conf`, `sensor_stats`
* <https://github.com/voipmonitor/sniffer/blob/master/config/voipmonitor.conf> — the probe's own defaults
