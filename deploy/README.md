# Deploying rusto-voip-mon as a systemd service

The unit file is `deploy/rusto-voip-mon.service`. It expects:

| Path | What |
|---|---|
| `/opt/rusto-voip-mon/rusto-voip-mon` | the binary |
| `/opt/rusto-voip-mon/static/` | the static assets (CSS/JS/logo) |
| `/etc/rusto-voip-mon.env` | the configuration (`KEY=VALUE`, same syntax as `.env.example`) |
| `/var/spool/voipmonitor` | the pcap spool (read-only), path set by `PCAP_DIR` |

The app serves `/static` from the **current working directory**, so the
`WorkingDirectory=` in the unit matters — do not move the binary
somewhere else without also moving `static/`.

## First install

```bash
# 1. service user + directories
sudo useradd --system --home /opt/rusto-voip-mon --shell /usr/sbin/nologin rusto
sudo mkdir -p /opt/rusto-voip-mon/static /etc/rusto-voip-mon

# 2. binary (build it on your machine, see README "Cross-compile for
#    Linux from Windows")
sudo install -m 0755 rusto-voip-mon /opt/rusto-voip-mon/rusto-voip-mon

# 3. static assets
sudo cp -r static/. /opt/rusto-voip-mon/static/
sudo chown -R root:rusto /opt/rusto-voip-mon
sudo chmod -R g+rX /opt/rusto-voip-mon

# 4. configuration
sudo cp .env.example /etc/rusto-voip-mon.env
sudo chown root:rusto /etc/rusto-voip-mon.env
sudo chmod 0640 /etc/rusto-voip-mon.env
sudo vi /etc/rusto-voip-mon.env      # DATABASE_URL, APP_COOKIE_SECRET, PCAP_DIR, LISTEN

# 5. read access to the pcap spool (if it is not world-readable)
sudo usermod -aG voipmonitor rusto    # then uncomment SupplementaryGroups= in the unit

# 6. unit
sudo install -m 0644 deploy/rusto-voip-mon.service /etc/systemd/system/rusto-voip-mon.service
sudo systemctl daemon-reload
sudo systemctl enable --now rusto-voip-mon
```

Check it:

```bash
sudo systemctl status rusto-voip-mon
sudo journalctl -u rusto-voip-mon -f
curl -fsS http://127.0.0.1:8080/healthz     # → ok
```

The first log lines answer what is actually running and what the live
schema looks like:

```
rusto-voip-mon starting  version=rusto-voip-mon 0.1.0 (commit <sha>, built <ts>)
config loaded  listen=0.0.0.0:8080 base_path=
connected to MySQL
ip column shape detected shape=LegacyInt
reason schema detected text=true cause=true
sensor schema detected schema=SensorSchema { name_col: Some("name"), … }
```

## Updating to a new build

```bash
scp target/x86_64-unknown-linux-gnu/release/rusto-voip-mon user@server:/tmp/rusto-voip-mon
scp static/css/style.css user@server:/tmp/style.css
ssh user@server sudo install -m 0755 /tmp/rusto-voip-mon /opt/rusto-voip-mon/rusto-voip-mon
ssh user@server sudo install -m 0644 /tmp/style.css /opt/rusto-voip-mon/static/css/style.css
ssh user@server sudo systemctl restart rusto-voip-mon
ssh user@server /opt/rusto-voip-mon/rusto-voip-mon --version   # → the commit it was built from
```

Copy `static/` as well whenever the CSS/JS changed — the binary
embeds the HTML, the stylesheet is served from disk, so a new binary
with a stale `style.css` renders the new markup with the old rules.
Hard-refresh the browser (Ctrl-Shift-R) afterwards: the stylesheet is
cached.

The binary stamps its own commit into `--version`, so a stale upload is
obvious:

```
$ /opt/rusto-voip-mon/rusto-voip-mon --version
rusto-voip-mon 0.1.0 (commit 662278b, built 2026-12-08T06:12:33Z)
```

## Trigger rules (optional)

The trigger engine is off unless `TRIGGERS_FILE` points at a JSON file of
rules. Copy the example and edit it:

```bash
sudo cp /opt/rusto-voip-mon/triggers.example.json /opt/rusto-voip-mon/triggers.json
sudo systemctl edit rusto-voip-mon     # add: Environment=TRIGGERS_FILE=/opt/rusto-voip-mon/triggers.json
sudo systemctl restart rusto-voip-mon
```

A rule is written in the **same query-string language as the CDR list**:

```json
[
  {"name": "Failed calls", "query": "sip_code=4,5",
   "window_minutes": 15, "threshold": 20}
]
```

The file is re-read on every cycle (`TRIGGER_INTERVAL_SECS`, default 60),
so the rules can be edited without a restart. A firing is logged and listed
on `/dashboard` — nothing is sent anywhere.

## Trigger rules (optional)

The trigger engine is off unless `TRIGGERS_FILE` points at a JSON file of
rules. Copy the example and edit it:

```bash
sudo cp /opt/rusto-voip-mon/triggers.example.json /opt/rusto-voip-mon/triggers.json
sudo systemctl edit rusto-voip-mon     # add: Environment=TRIGGERS_FILE=/opt/rusto-voip-mon/triggers.json
sudo systemctl restart rusto-voip-mon
```

A rule is written in the **same query-string language as the CDR list**:

```json
[
  {"name": "Failed calls", "query": "sip_code=4,5",
   "window_minutes": 15, "threshold": 20}
]
```

The file is re-read on every cycle (`TRIGGER_INTERVAL_SECS`, default 60),
so the rules can be edited without a restart. A firing is logged and listed
on `/dashboard` — nothing is sent anywhere.

## Notes

* `Restart=on-failure` — a clean exit stops the unit; a crash brings it
  back after 5 seconds.
* The unit drops **all** capabilities (`CapabilityBoundingSet=`), so
  `LISTEN` must be a port above 1024 — the default `0.0.0.0:8080` is
  fine. Put a reverse proxy in front if you need port 80/443.
* The service runs with `ProtectSystem=strict`: it can write nowhere
  except `/tmp` (which is private). If you point `PCAP_DIR` somewhere
  the app needs to write to, that will not work — the app only ever
  *reads* pcaps, so this is the intended behaviour.
* `EnvironmentFile=` is mandatory: the unit refuses to start without
  `/etc/rusto-voip-mon.env`. The app also reads a `.env` from the
  working directory as a fallback, but the env file wins.
* If the app sits behind a reverse proxy with a path prefix, set
  `BASE_PATH=/app` in the env file.
