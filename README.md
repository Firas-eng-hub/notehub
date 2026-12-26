# NoteHub — a stored-XSS CTF lab

**▶ Watch the walkthrough:** <https://notehub-gules.vercel.app> · **Repo:** <https://github.com/Firas-eng-hub/notehub>

> An educational lab. The app is deliberately vulnerable — run it only on your own machine.

A personal notes app whose database is a plain JSON file (`db.json`). One user —
the **admin** — keeps a private note full of **production secrets** (DB URL, a live
Stripe key, a recovery code). You have the **student**
account. You may **not** read `db.json` directly. Find another way in.

```
student / student123        <- yours
admin   / (you don't have it)
```

## Run it

```bash
cd notehub
docker compose up --build
```

- App:        <http://localhost:5000>
- Collector:  <http://localhost:8000>  (the attacker's listener, bundled)

Each `docker compose up` starts from a fresh seeded `db.json`.

## Run it without Docker

Needs Python 3.8+ and one browser download for the admin bot.

```bash
cd notehub
python3 -m venv .venv && source .venv/bin/activate

# Install the LATEST flask + playwright here, not `requirements.txt`:
# requirements.txt pins playwright==1.49.0 only to match the Docker image, and
# that pin drags in greenlet 3.1.1, which has no wheel for newer Pythons (3.13/3.14)
# and fails to compile. The latest playwright uses a greenlet that ships 3.14 wheels.
pip install flask playwright
python -m playwright install chromium    # downloads the bot's browser (~150 MB)

export ADMIN_PASS=adm_9f3c1e7b_v3ryS3cret

# the app spawns the admin bot and the collector for you:
python listener.py &                 # the attacker's collector on :8000
python app.py                        # the app on :5000  (Ctrl-C to stop)
```

Then open <http://localhost:5000> (and the collector at <http://localhost:8000>).
To stop the backgrounded collector afterwards: `kill %1` (or `pkill -f listener.py`).

> If `playwright install chromium` fails with `TypeError: uO is not a function`,
> a Node `playwright` on your `PATH` (e.g. `playwright-cli`) is shadowing the Python
> one. Always use `python -m playwright install chromium` from the activated venv, which
> runs the pip-installed package directly. (`python -m playwright --version` should print
> a version — if it errors with "No module named playwright", `pip install flask playwright`
> didn't run in this venv, or failed because an older pin couldn't build on your Python.)

On a fresh `git`-less checkout `db.json` is already seeded; delete+recreate it from
`db.json` in version control (or just re-clone) to reset the lab between runs.

Solve it the same way as under Docker:

```bash
python3 solution/solve.py            # prints the admin's stolen secrets
```

## The shape of the app

| Endpoint            | Behaviour                                                        |
|---------------------|-----------------------------------------------------------------|
| `GET  /api/notes`   | Returns **only the caller's** notes (authz is correct).         |
| `POST /api/notes`   | Creates a note; `user_id` in the body is ignored (session wins).|
| `POST /api/report`  | Reports a note; an admin **bot** logs in and opens `/inbox`.    |
| `GET  /api/reports` | Admin-only (`403` otherwise); feeds the inbox.                  |
| `GET  /inbox`       | Admin-only page that renders reported notes.                    |

Session cookies are `HttpOnly`. The backend authorization is correct on
purpose — that is what makes the real bug the only way in.

## The bug

`templates/notes.html` and `templates/inbox.html` both render note content with
`innerHTML` instead of `textContent`. Stored XSS. The admin bot is the viewer who
has the privileges you lack.

The frontend is a real, styled app (see `static/style.css`), but the two sinks are
left intact on purpose — look for the `list.innerHTML += ...` loop in `notes.html`
and the `box.innerHTML += ...` loop in `inbox.html`. Each builds DOM from raw
note strings.

## The attack chain

~~~
  STUDENT (you)              NOTEHUB app               ADMIN BOT                 LISTENER
                              (:5000)                  (the victim)         (attacker, :8000)
      │                          │                         │                        │
  (1) │ store note = XSS payload │                         │                        │
      ├── POST /api/notes ──────▶│  saved to db.json       │                        │
      │                          │                         │                        │
  (2) │ get the admin to look    │                         │                        │
      ├── POST /api/report ─────▶│  spawns the bot ───────▶│  launch headless       │
      │                          │                         │  Chromium              │
      │                          │◀─ login (admin creds) ──┤  (creds you don't have)│
      │                          │◀─ GET /inbox ───────────┤                        │
  (3) │                          │── reported note ───────▶│  innerHTML renders it: │
      │                          │                         │  <img onerror> FIRES   │
      │                          │                         │  (as admin, in admin's │
      │                          │                         │   origin + session)    │
  (4) │                          │◀─ GET /api/notes ───────┤  admin's HttpOnly       │
      │                          │── admin's secrets ─────▶│  cookie auto-attached  │
  (5) │                          │                         │── POST secrets ───────▶│  [+] loot
      │                          │                         │                        │
  (6) │ read the loot at :8000  ◀──────────────────────────────────────────────────┤
      │                          │                         │                        │
~~~

Rendered version (GitHub / any Mermaid viewer):

```mermaid
sequenceDiagram
    actor S as Student (you)
    participant A as NoteHub app (:5000)
    participant B as Admin bot (victim)
    participant L as Listener (attacker :8000)

    S->>A: (1) POST /api/notes — store XSS payload
    Note over A: payload saved to db.json (persistence)
    S->>A: (2) POST /api/report
    A->>B: spawn headless Chromium
    B->>A: login with admin creds (you don't have them)
    B->>A: GET /inbox
    A-->>B: reported note (your payload)
    Note over B: (3) innerHTML runs it —<br/>onerror payload fires AS ADMIN
    B->>A: (4) GET /api/notes — admin's HttpOnly session
    A-->>B: admin's secrets
    B->>L: (5) POST secrets
    Note over L: [+] loot captured
    L-->>S: (6) you read the loot at :8000
```

| # | Step            | Why it matters                                                   |
|---|-----------------|------------------------------------------------------------------|
| 1 | Store payload   | **Persistence** — the note (and payload) outlives your session.  |
| 2 | Report          | **Delivery** — the bot (admin) becomes the viewer, not you.      |
| 3 | \`innerHTML\`     | **Execution** — your script runs in the admin's browser.         |
| 4 | \`GET /api/notes\`| **Privilege** — the admin's session returns the admin's secrets. |
| 5 | POST to :8000   | **Exfiltration** — blind, because you can't see the admin's tab. |
| 6 | Read loot       | The only evidence you ever get.                                  |

Notice what you **never** do: log in as admin, steal a cookie (\`HttpOnly\` blocks it),
or read \`db.json\`. The backend authorization is correct the whole time — that is
exactly what makes the render-layer bug the only way in.

## Solve it

See [`solution/SOLUTION.md`](solution/SOLUTION.md), or just run:

```bash
python3 solution/solve.py
```

## Files

```
app.py              Flask app (the two innerHTML sinks live in templates/)
bot.py              headless-Chromium admin that opens /inbox on each report
listener.py         the attacker's collector (:8000)
db.json             seeded database (users, notes, reports)
templates/          login.html, notes.html, inbox.html  (the XSS sinks)
static/style.css    the NoteHub "paper & ink" frontend theme
Dockerfile          Playwright Python base image (ships Chromium)
docker-compose.yml  app + collector on :5000 / :8000
solution/           payload, automated solver, write-up
```

> This lab is intentionally vulnerable. Run it only on your own machine.
> Don't expose it to a network you don't control.
