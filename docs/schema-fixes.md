# Schema fixes — restoring a missing column

The app reads VoIPmonitor's own tables, and their shape depends on which
version created them. When a column the app expects is missing, the
query that names it fails with:

```
Unknown column 'disable' in 'field list'   (MySQL error 1054)
```

## The `sensors` table

`/admin/sensors` reads and writes these columns:

| Column | Used for |
|---|---|
| `id_sensor` | the sensor id (always present — it is the key) |
| `name` | display name |
| `host` | manager IP, for fetching pcap/audio |
| `port` | manager port (upstream default 5029) |
| `disable` | the GUI's "Disabled" checkbox |
| `local_spool` | the local pcap spool path |

### A real example — an install without `disable` / `local_spool`

```
mysql> SHOW COLUMNS FROM voipmonitor.sensors;
+------------------+--------------+------+-----+---------+-------+
| Field            | Type         | Null | Key | Default | Extra |
+------------------+--------------+------+-----+---------+-------+
| id_sensor        | int unsigned | NO   | PRI | NULL    |       |
| name             | varchar(256) | YES  |     | NULL    |       |
| host             | varchar(255) | YES  |     | NULL    |       |
| port             | int          | YES  |     | NULL    |       |
| timezone_name    | varchar(64)  | YES  |     | NULL    |       |
| timezone_offset  | int          | YES  |     | NULL    |       |
| timezone_save_at | datetime     | YES  |     | NULL    |       |
+------------------+--------------+------+-----+---------+-------+
```

Two things worth noting about this shape:

* `id_sensor` is the **primary key** here (not an `id` column plus a
  unique `id_sensor`) — so the app's backfill from `cdr` uses
  `INSERT IGNORE` and duplicate ids are skipped, and creating a
  sensor with an existing id is reported as "id_sensor N already
  exists".
* `port` is a signed `int` — the app reads and writes it as such.

The three `timezone_*` columns are shown read-only in the form's
"Advanced" section.

### 1. Look at what is really there

```sql
SHOW COLUMNS FROM voipmonitor.sensors;
```

### 2. List the missing ones

This prints only the columns the app needs that are **not** in the
table, together with the definition to use for them:

```sql
SELECT c.col, c.def
  FROM (
        SELECT 'name'        AS col, 'VARCHAR(256) DEFAULT NULL'      AS def
  UNION ALL SELECT 'host',        'VARCHAR(255) DEFAULT NULL'
  UNION ALL SELECT 'port',        'INT DEFAULT NULL'
  UNION ALL SELECT 'disable',     'TINYINT(1) NOT NULL DEFAULT 0'
  UNION ALL SELECT 'local_spool', 'VARCHAR(255) DEFAULT NULL'
       ) c
  LEFT JOIN information_schema.COLUMNS i
         ON i.TABLE_SCHEMA = 'voipmonitor'
        AND i.TABLE_NAME   = 'sensors'
        AND i.COLUMN_NAME  = c.col
 WHERE i.COLUMN_NAME IS NULL;
```

### 3. Restore them

One statement per column — a combined `ALTER` fails as a whole if one
of the columns is already there:

```sql
ALTER TABLE voipmonitor.sensors ADD COLUMN `disable` TINYINT(1) NOT NULL DEFAULT 0;
ALTER TABLE voipmonitor.sensors ADD COLUMN `name` VARCHAR(256) DEFAULT NULL;
ALTER TABLE voipmonitor.sensors ADD COLUMN `host` VARCHAR(255) DEFAULT NULL;
ALTER TABLE voipmonitor.sensors ADD COLUMN `port` INT DEFAULT NULL;
ALTER TABLE voipmonitor.sensors ADD COLUMN `local_spool` VARCHAR(255) DEFAULT NULL;
```

Run only the ones the step-2 query reported as missing.

### Before you alter anything

* **The app no longer needs the ALTER.** Since the `662278b` build the
  app probes the live `sensors` table at boot and only ever names the
  columns that are really there. A table without `disable` gets a
  working admin page — the flag is simply not offered, and a field
  whose column is missing is rendered read-only (so nothing is typed
  into a field that cannot be saved). The boot log says which shape it
  found:

  ```
  sensor schema detected schema=SensorSchema { name_col: Some("name"), host_col: Some("host"), port_col: Some("port"), disable_col: None, local_spool_col: None }
  ```

* **A manual `ALTER` can fight the upstream GUI.** VoIPmonitor tracks
  its own schema changes in the `db_alters` table and applies them
  when the GUI is upgraded. If the GUI later tries to add the same
  column, it may fail with "Duplicate column name". Check what it
  already knows about:

  ```sql
  SELECT * FROM voipmonitor.db_alters ORDER BY id DESC LIMIT 20;
  ```

  Upgrading the GUI is the cleaner way to get the column — it brings
  the table to the shape the current release expects.

* **A differently-spelled column is fine.** Some VoIPmonitor builds
  call the flag `disabled` instead of `disable`. The app detects both
  spellings and uses whichever is present — no ALTER needed.

* The `disable` flag does **not** stop a probe from capturing; it only
  hides the sensor in the GUI (upstream says so explicitly). Restoring
  the column gives you the flag back, not a way to pause a sensor.
