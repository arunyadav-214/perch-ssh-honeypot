# Perch v2 | Low-interaction SSH honeypot

Perch answers SSH connections on your own computer and shows what happened before login. A small Python event loop handles the decoy and a local dashboard. SQLite keeps the most recent 10,000 observations. Everything runs offline with Python 3.11 or later and a current browser.

## Start here

**For a quick demo**, open `Perch-Demo-v2.html` in Chrome or Edge. Select **Run demo**, then **Review alert**. The six connections use example addresses. The demo runs entirely in the browser and opens no network ports.

**For the live sensor**, extract the ZIP, open the `Perch-SSH-v2` folder and double-click `Start-Perch.cmd`. Keep the terminal open. The live sensor needs Python 3.11 or newer. The Windows launcher opens the offline demo if it cannot find compatible Python on your computer.

1. Choose **Run check** in Live. One click sends five labeled test greetings to the decoy on your own computer. An empty log on first launch is normal.
2. Choose **Review alert** to see the source, UTC timestamp, matching rule and evidence. If a burst alert already fired within a minute, the check may point to that earlier alert.
3. Add an optional note and select **Mark reviewed**. Find reviewed items with the status filter in **Alerts**. Reopen any alert to continue investigating.
4. Choose **Save report** for a printable summary. The **CSV** button exports filtered rows from the active tab. Both formats omit notes.
5. Press **Ctrl+C** in the terminal to stop both listeners. Closing the browser alone leaves them running.

The app opens the dashboard in your browser. Its preferred address is [http://127.0.0.1:8787/](http://127.0.0.1:8787/). If a default port is in use, Perch chooses an available local port and prints its actual address. The **How it works** dialog in Live also offers a single test greeting.

To launch from PowerShell in this folder, run `py -3 -m perch --open`. On Linux or macOS, use `python3 -m perch --open`. No administrator rights, packages, API keys or cloud account are required.

### Try the local OpenSSH client

With Perch running on its default port, open another PowerShell window. On Windows with OpenSSH installed, run this one local connection.

```powershell
ssh -T -F NUL -o BatchMode=yes -p 2222 127.0.0.1
```

Expect a disconnect containing **Local lab session complete** and a nonzero client exit code. Under **Connections**, look for **OpenSSH** and **SSH proposal**. Open that row to see the number of entries in the client's first key-exchange list. The count depends on the client. No username or password is required. If you see a password or host-key prompt, cancel and verify that you reached Perch.

## What the detector measures

Perch checks each source IP independently over a rolling 60-second window ending when a connection finishes. A contact exactly 60 seconds old drops out. Each rule has its own 60-second cooldown for that source, even if you mark an alert reviewed.

| Rule | Condition in the window | Why you might investigate |
| --- | --- | --- |
| Connection burst | At least five contacts of any type | A retrying client or a connection spike |
| Repeated malformed input | Three or more invalid greetings or initial packets | Incompatible client or unusual traffic |
| Mixed protocols | SSH, HTTP and TLS all appear | A monitor or client trying several protocols |

One event can match multiple rules. The queue creates one review for that event. The report counts each matching rule separately. In storage, values 1, 2 and 4 represent the rules in table order and combine as bit flags. The malformed-input and mixed-protocol rules only fire when a new event contributes to the corresponding condition.

### Follow the six-event demo

| Step | Observation | New alert |
| --- | --- | --- |
| 1 and 2 | HTTP prefix followed by a TLS prefix | None |
| 3 | SSH proposal | Mixed protocols |
| 4 | Invalid greeting | None |
| 5 | Invalid packet after an SSH greeting | Connection burst |
| 6 | Another invalid greeting | Repeated malformed input |

Choose **View source** inside an alert to inspect the matching IP in Connections. The recording uses `192.0.2.117`. A replay starts fresh for those six events. Demo reviews disappear on reload. Live reviews persist locally until the corresponding events expire.

### Example of the burst cooldown

| Completion time | Same-IP count | Result |
| --- | ---: | --- |
| 00, 05, 10 and 15 seconds | 1–4 | Four logged contacts |
| 20 seconds | 5 | Burst alert |
| 25 seconds | 6 | Logged during cooldown |
| 86 seconds | 1 | All earlier contacts have expired |

A burst can come from a retrying client or the test button. It does not establish malicious intent or a failed password attempt. Live traffic will normally show only `127.0.0.1`. The demo uses example IPs to illustrate per-source filtering.

## Architecture

```mermaid
flowchart TD
  A["Local client"] --> B["SSH decoy on port 2222"]
  B --> C{"Valid SSH greeting?"}
  C -->|Yes| D["Observe initial proposal and disconnect"]
  C -->|No| E["Classify prefix or timeout"]
  D --> F["Count contacts and save event"]
  E --> F
  F --> G["SQLite history"]
  G --> H["Local dashboard on port 8787"]
  H --> I["Filtered CSV"]
```

| Module | Responsibility |
| --- | --- |
| `perch/sensor.py` | Send a server identification line, recognize client families, check bounded packet structure and close the connection. |
| `perch/store.py` | Match three rules, apply independent cooldowns, save reviews and trim old rows. |
| `perch/web.py` | Serve a small set of local routes. The test endpoint accepts no target, payload or port from the browser. |
| `perch/static/` | Render charts, alert evidence, review forms, filters, reports and CSV in plain JavaScript. The live view refreshes every three seconds. |
| `perch/sample.py` | Generate repeatable, synthetic demo rows through the same three rules using an in-memory database. |
| `tests/` | Exercise the parser, alert boundaries, storage, real loopback sockets and web controls. |

### Reading the dashboard

- **Open alerts** counts unreviewed events. Orange chart markers indicate intervals with open alerts. The **Alerts** tab also includes reviewed events unless filtered.
- **Save report** creates a standalone HTML file covering the selected time range. It includes totals, the most active source, per-rule counts and up to ten recent alerts. Open the file and press **Ctrl+P** to print it. Reports ignore table filters.
- **CSV** includes all matching rows across all pages on the active tab. Use Connections for every event and Alerts for triggered events.
- **Review notes** are limited to 240 characters. A stale browser cannot overwrite a newer review. Copy your draft and reopen the alert if it changed in another tab.

- **SSH greetings** includes valid identification lines followed by a malformed packet. **Traffic breakdown** assigns each connection to just one category, so that case appears under **Malformed**.
- **SSH proposal** means an initial SSH_MSG_KEXINIT packet passed structural checks. Its entry count can include extension markers. No algorithm is negotiated or evaluated.
- **Time range** controls every panel. Search, traffic type and **Alerts only** narrow the table and CSV. Choose a legend entry to filter by that category.
- **Demo** is an independent snapshot. Each replay resets the six extra sample events. CSV exports identify their dataset as `local` or `synthetic`. All timestamps use UTC.

## Boundaries and storage

Both services bind to IPv4 loopback. Keep this project on a personal lab computer. The local HTTP dashboard has no user accounts or encryption, so other processes on that machine can access it. Do not forward its ports or expose it to the internet.

The listener stops before authentication. It provides no shell, file transfer, or forwarding. It ignores banner comments and keeps fixed client labels instead of raw messages. Clients can misidentify themselves. HTTP and TLS labels are prefix matches. Unusual valid SSH clients may send a different first packet and appear as malformed.

Live data is stored in `data/perch.sqlite3`. Each row contains an event ID, completion time, source IP, client label, observation type, optional KEX entry count, duration, rolling count, rule flags, review status, note and revision. Keep secrets out of notes. Live notes are readable through the local API. The dashboard shows up to 24 hours of retained events. Data files and CSV exports are ignored by Git. Keep local logs private. To start a new history, stop Perch and move the database to a private backup folder before restarting.

The decoy limits concurrent handlers to 64, waits up to three seconds per read phase and limits the first SSH packet to 35,000 bytes. Over-capacity connections are dropped. Counters flag drops or database errors. SQLite operations run on the event loop, so slow disks can delay processing. This design targets a small lab. Counts can understate activity if the retention cap is reached within a single window.

### Opening a v1 database

The ZIP starts with an empty history. If you need older events, stop both versions and copy a backup of your original `data/perch.sqlite3` into the v2 data directory before its first launch. Keep the original separate. The schema update adds review columns and preserves earlier burst flags. It does not generate retrospective alerts for the two new rules.

## Reproduce and test

Run from the folder that contains this README. Substitute `python3` or `py -3` for `python` if needed.

```sh
python -m unittest discover -v
python -m perch.sample
```

The first command runs 38 tests. The OpenSSH integration test is skipped if `ssh` is missing. Tests use temporary storage and dynamically assigned local ports. The second command rebuilds the offline demo in this folder from the source. The included GitHub Actions workflow is configured for Windows and Linux.

| Problem | What to do |
| --- | --- |
| Python is missing | Install [Python 3.11 or later](https://www.python.org/downloads/) and reopen the terminal. |
| You want specific ports | Run `python -m perch --port 2223 --web-port 8788 --open`. Use the new ports for that session. |
| The browser shows Forbidden | Use the exact `http://127.0.0.1:8787/` address printed by the app, with the selected port. |
| No new alert appears | Switch to Live, clear filters and check for an earlier alert for the same rule and IP within 60 seconds. |
| The preview only shows sample data | Launch the Python project to run a real local listener. The standalone HTML file is a simulation. |

## Design references

This independent Python implementation takes inspiration from the low-interaction concept in `sjinks/tiny-ssh-honeypot`. It uses Python's standard library and does not include that repository's code or libassh.

- [RFC 4253, SSH transport protocol](https://www.rfc-editor.org/rfc/rfc4253.html) — identification strings, packet structure, initial proposals and disconnects in sections 4.2, 6, 7.1 and 11.1.
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) — data minimization and handling untrusted event inputs.
- [Portfolio and interview notes](PORTFOLIO.md) — demo sequence, sample résumé wording and limitations.
