#!/usr/bin/env python3
"""Ashton's Origami - order app server.

Standard library only (Python 3.8+). Layout on the server:
  ROOT/run.py            launcher (restarts the app, rolls back a broken update)
  ROOT/current ->        symlink to the version in use, e.g. ROOT/versions/1.0.0
  ROOT/versions/<v>/     server.py, index.html, VERSION
  ROOT/data/             store.json, users.json, config.json, state.json (never touched by updates)
"""
import base64, csv, hashlib, hmac, io, json, os, py_compile, re, secrets, shutil, sys, tempfile
import socket, threading, time, urllib.error, urllib.parse, urllib.request, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http import cookies

APP_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("AO_ROOT", "/opt/ashtonsorigami")
DATA = os.path.join(ROOT, "data")
VERS = os.path.join(ROOT, "versions")
CURRENT = os.path.join(ROOT, "current")
PORT = int(os.environ.get("AO_PORT", "8091"))
HOST = os.environ.get("AO_HOST", "127.0.0.1")
VERSION = open(os.path.join(APP_DIR, "VERSION")).read().strip()
COLLS = ("orders", "products", "notes", "leads", "costs", "ideas")
DOCS = ("settings", "colours")
KEEP_VERSIONS = 10
SESSION_DAYS = 30
LOCK = threading.RLock()
os.makedirs(DATA, exist_ok=True)


# ---------------------------------------------------------------- storage
def jpath(name):
    return os.path.join(DATA, name)


def jload(name, default):
    try:
        with open(jpath(name), encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def jsave(name, obj):
    fd, tmp = tempfile.mkstemp(dir=DATA, prefix="." + name)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, jpath(name))


def default_store():
    return {
        "rev": 1, "resetRev": 1, "nextOrder": 1, "tomb": [],
        "records": {c: {} for c in COLLS},
        "docs": {
            "settings": {"rev": 1, "data": {"name": "Ashton's Origami", "claude": "", "returnAddress": "",
                                            "rates": [{"id": "canada", "name": "Within Canada", "price": 3}]}},
            "colours": {"rev": 1, "data": [{"id": "c%d" % i, "name": n, "hex": h} for i, (n, h) in enumerate([
                ("Red", "#d62f2a"), ("Orange", "#f28c28"), ("Yellow", "#f6d13a"), ("Green", "#3aa655"),
                ("Teal", "#2a9d8f"), ("Light blue", "#6cb4e8"), ("Navy", "#22366b"), ("Purple", "#8a63b8"),
                ("Pink", "#f49ac1"), ("White", "#ffffff"), ("Black", "#222222"), ("Gold", "#d4af37"),
                ("Silver", "#c0c0c0")])]},
        },
    }


STORE = jload("store.json", None) or default_store()
for _c in COLLS:
    STORE["records"].setdefault(_c, {})
USERS = jload("users.json", {})          # username -> {name, role, salt, hash}
SESSIONS = jload("sessions.json", {})    # token -> {user, exp}
CONFIG = jload("config.json", {})        # secrets: github, dropbox
STATE = jload("state.json", {})          # versions, update info, sync status
DIRTY = {"dropbox": False, "notes": False}
FAILS = {}


def save_store():
    jsave("store.json", STORE)
    DIRTY["dropbox"] = True


def bump():
    STORE["rev"] += 1
    return STORE["rev"]


# ---------------------------------------------------------------- passwords
def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt, hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 240000).hex()


def check_pw(user, pw):
    u = USERS.get(user)
    if not u:
        hash_pw(pw)  # same time cost either way
        return False
    return hmac.compare_digest(hash_pw(pw, u["salt"])[1], u["hash"])


def pw_problem(pw):
    if len(pw or "") < 8:
        return "Use at least 8 characters."
    return None


def clean_username(u):
    return re.sub(r"[^a-z0-9._-]", "", (u or "").strip().lower())[:40]


# ---------------------------------------------------------------- http helpers
_orig_getaddrinfo = socket.getaddrinfo


def _ipv4_getaddrinfo(host, port, family=0, *args, **kw):
    """The server has no IPv6 internet, so look up IPv4 addresses only (avoids 'Network is unreachable')."""
    if family in (0, socket.AF_UNSPEC):
        try:
            return _orig_getaddrinfo(host, port, socket.AF_INET, *args, **kw)
        except socket.gaierror:
            pass
    return _orig_getaddrinfo(host, port, family, *args, **kw)


socket.getaddrinfo = _ipv4_getaddrinfo


def http(method, url, headers=None, body=None, timeout=60, raw=False):
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
        headers = dict(headers or {}, **{"Content-Type": "application/json"})
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = r.read()
                return r.status, (data if raw else (json.loads(data) if data.strip() else None))
        except urllib.error.HTTPError as e:
            data = e.read()
            try:
                return e.code, json.loads(data)
            except Exception:
                return e.code, data.decode("utf-8", "replace")[:500]
        except (urllib.error.URLError, ConnectionError, TimeoutError, socket.timeout):
            # a short network blip: wait and try again before giving up
            if attempt == 2:
                raise
            time.sleep(3 * (attempt + 1))


def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "0"))


# ---------------------------------------------------------------- GitHub
def gh_ready():
    g = CONFIG.get("github", {})
    return g.get("repo") and g.get("token")


def gh(method, path, body=None, raw=False):
    g = CONFIG["github"]
    h = {"Authorization": "Bearer " + g["token"], "X-GitHub-Api-Version": "2022-11-28",
         "Accept": "application/vnd.github.raw" if raw else "application/vnd.github+json",
         "User-Agent": "ashtonsorigami"}
    url = "https://api.github.com/repos/" + g["repo"] + ("/" + path if path else "")
    return http(method, url, h, body, raw=raw)


def gh_put_file(path, content_bytes, message):
    st, cur = gh("GET", "contents/" + path)
    body = {"message": message, "content": base64.b64encode(content_bytes).decode()}
    if st == 200 and isinstance(cur, dict):
        body["sha"] = cur["sha"]
    st, res = gh("PUT", "contents/" + path, body)
    if st not in (200, 201):
        raise RuntimeError("GitHub said %s: %s" % (st, res.get("message") if isinstance(res, dict) else res))


def notes_markdown(notes):
    out = ["# Improvement notes for Ashton's Origami", "",
           "Open notes are listed first. When a version completes notes, list their ids in app/completed-notes.json.", ""]
    for n in sorted(notes, key=lambda n: (n.get("done", False), n.get("at", 0))):
        out.append("## [%s] %s (%s)" % ("Done" if n.get("done") else "Open", n.get("type"), n.get("id")))
        out.append(n.get("text", ""))
        out.append("_Screen %s · %s · %s · %s_" % (n.get("screen"), time.strftime("%Y-%m-%d %H:%M", time.localtime(n.get("at", 0) / 1000)),
                                                   n.get("device"), n.get("by", "")))
        out.append("")
    return "\n".join(out)


def push_notes():
    with LOCK:
        notes = list(STORE["records"]["notes"].values())
        DIRTY["notes"] = False
    try:
        gh_put_file("notes/notes.json", json.dumps(notes, indent=1, ensure_ascii=False).encode(), "Improvement notes")
        gh_put_file("notes/NOTES.md", notes_markdown(notes).encode(), "Improvement notes")
        STATE["notesSent"] = int(time.time() * 1000)
        STATE.pop("notesError", None)
    except Exception as e:
        DIRTY["notes"] = True
        STATE["notesError"] = str(e)[:300]
    jsave("state.json", STATE)


def seed_repo():
    """If the repo has no app yet, upload this version so updates have a starting point."""
    st, _ = gh("GET", "contents/app/VERSION")
    if st == 200:
        return False
    for f in sorted(os.listdir(APP_DIR)):
        p = os.path.join(APP_DIR, f)
        if os.path.isfile(p) and not f.endswith(".pyc"):
            with open(p, "rb") as fh:
                gh_put_file("app/" + f, fh.read(), "Version %s" % VERSION)
    gh_put_file("README.md", b"# Ashton's Origami\n\nThe app lives in `app/`. Raise `app/VERSION` to release a new version; "
                b"the app offers it to the admin. Improvement notes arrive in `notes/`.\n", "README")
    return True


def check_github():
    if not gh_ready():
        return None
    st, v = gh("GET", "contents/app/VERSION", raw=True)
    if st == 404:
        try:
            seed_repo()
            st, v = gh("GET", "contents/app/VERSION", raw=True)
        except Exception as e:
            STATE["checkError"] = "Couldn't copy the app into GitHub: %s" % str(e)[:200]
    STATE["lastCheck"] = int(time.time() * 1000)
    if st != 200:
        STATE["checkError"] = "Couldn't read app/VERSION from %s (%s)." % (CONFIG["github"]["repo"], st)
        jsave("state.json", STATE)
        return None
    v = v.decode().strip()
    STATE.pop("checkError", None)
    STATE["available"] = v if vtuple(v) > vtuple(VERSION) else None
    if STATE["available"] and STATE.get("notifiedVersion") != v:
        STATE["notifiedVersion"] = v
        notify_admins("update", "Version %s is ready" % v, "Open Settings › Updates and tap Install. Your orders aren’t touched.", "settings",
                      [("Version %s is ready to install (you have %s)." % (v, VERSION), "settings")])
    jsave("state.json", STATE)
    return STATE["available"]


def fetch_github_files():
    st, listing = gh("GET", "contents/app")
    if st != 200 or not isinstance(listing, list):
        raise RuntimeError("Couldn't list the app folder on GitHub (%s)." % st)
    files = {}
    for item in listing:
        if item.get("type") == "file":
            s, data = gh("GET", "contents/app/" + item["name"], raw=True)
            if s != 200:
                raise RuntimeError("Couldn't download %s (%s)." % (item["name"], s))
            files[item["name"]] = data
    return files


# ---------------------------------------------------------------- versions
def files_from_zip(blob):
    z = zipfile.ZipFile(io.BytesIO(blob))
    names = [n for n in z.namelist() if not n.endswith("/")]
    tops = [n for n in names if n.split("/")[-1] == "VERSION"]
    if not tops:
        raise RuntimeError("That zip has no VERSION file.")
    base = min(tops, key=len)[:-len("VERSION")]
    files = {}
    for n in names:
        if n.startswith(base):
            rel = n[len(base):]
            if "/" in rel or rel.startswith(".") or ".." in rel:
                continue
            files[rel] = z.read(n)
    return files


def install(files, source):
    for need in ("VERSION", "server.py", "index.html"):
        if need not in files:
            raise RuntimeError("The update is missing %s." % need)
    ver = files["VERSION"].decode().strip()
    if not re.fullmatch(r"[0-9][0-9A-Za-z.\-]{0,30}", ver):
        raise RuntimeError("That version number looks wrong.")
    if ver == VERSION:
        raise RuntimeError("Version %s is already running." % ver)
    tmp = tempfile.mkdtemp(dir=VERS, prefix=".new-")
    for name, data in files.items():
        if re.fullmatch(r"[A-Za-z0-9._-]+", name):
            with open(os.path.join(tmp, name), "wb") as f:
                f.write(data)
    py_compile.compile(os.path.join(tmp, "server.py"), doraise=True)
    dest = os.path.join(VERS, ver)
    if os.path.exists(dest):
        shutil.rmtree(dest)
    os.replace(tmp, dest)
    completed = []
    if "completed-notes.json" in files:
        try:
            completed = [str(x) for x in json.loads(files["completed-notes.json"])]
        except Exception:
            completed = []
    with LOCK:
        n = 0
        for nid in completed:
            note = STORE["records"]["notes"].get(nid)
            if note and not note.get("done"):
                note["done"] = True
                note["_rev"] = bump()
                n += 1
        if n:
            save_store()
            DIRTY["notes"] = True
        STATE["justUpdated"] = {"version": ver, "completed": n}
    switch_to(ver, source)
    return ver


def switch_to(ver, source):
    hist = STATE.setdefault("history", [])
    hist.append({"version": ver, "at": int(time.time() * 1000), "source": source})
    STATE["pending"] = {"version": ver, "previous": VERSION}
    STATE["available"] = None
    jsave("state.json", STATE)
    tmp = CURRENT + ".tmp"
    if os.path.lexists(tmp):
        os.remove(tmp)
    os.symlink(os.path.join(VERS, ver), tmp)
    os.replace(tmp, CURRENT)
    prune()
    threading.Timer(1.0, lambda: os._exit(0)).start()   # run.py starts the new version


def prune():
    keep = []
    for h in reversed(STATE.get("history", [])):
        if h["version"] not in keep:
            keep.append(h["version"])
    keep = keep[:KEEP_VERSIONS] + [VERSION]
    for d in os.listdir(VERS):
        if not d.startswith(".") and d not in keep and os.path.isdir(os.path.join(VERS, d)):
            shutil.rmtree(os.path.join(VERS, d), ignore_errors=True)


def versions_list():
    out = []
    for d in os.listdir(VERS) if os.path.isdir(VERS) else []:
        p = os.path.join(VERS, d)
        if not d.startswith(".") and os.path.isfile(os.path.join(p, "VERSION")):
            out.append({"version": d, "at": int(os.path.getmtime(p) * 1000), "current": d == VERSION})
    return sorted(out, key=lambda x: vtuple(x["version"]), reverse=True)


# ---------------------------------------------------------------- Dropbox
def dbx_cfg():
    return CONFIG.setdefault("dropbox", {})


def dbx_token():
    d = dbx_cfg()
    if not d.get("refresh"):
        raise RuntimeError("Dropbox isn't connected.")
    if d.get("access") and d.get("exp", 0) > time.time() + 60:
        return d["access"]
    body = urllib.parse.urlencode({"grant_type": "refresh_token", "refresh_token": d["refresh"],
                                   "client_id": d["appKey"]}).encode()
    st, res = http("POST", "https://api.dropboxapi.com/oauth2/token",
                   {"Content-Type": "application/x-www-form-urlencoded"}, body)
    if st != 200:
        raise RuntimeError("Dropbox sign-in has expired. Connect Dropbox again in Settings.")
    d["access"], d["exp"] = res["access_token"], time.time() + int(res.get("expires_in", 3600))
    jsave("config.json", CONFIG)
    return d["access"]


def dbx(endpoint, args):
    st, res = http("POST", "https://api.dropboxapi.com/2/" + endpoint,
                   {"Authorization": "Bearer " + dbx_token()}, args)
    if st != 200:
        raise RuntimeError("Dropbox %s: %s" % (endpoint, res))
    return res


def dbx_upload(path, data):
    arg = json.dumps({"path": path, "mode": "overwrite", "mute": True})   # ASCII-escaped, as Dropbox needs
    st, res = http("POST", "https://content.dropboxapi.com/2/files/upload",
                   {"Authorization": "Bearer " + dbx_token(), "Dropbox-API-Arg": arg,
                    "Content-Type": "application/octet-stream"}, data)
    if st != 200:
        raise RuntimeError("Dropbox upload of %s failed: %s" % (path, res))


def dbx_download(path):
    st, data = http("POST", "https://content.dropboxapi.com/2/files/download",
                    {"Authorization": "Bearer " + dbx_token(), "Dropbox-API-Arg": json.dumps({"path": path})},
                    b"", raw=True)
    if st != 200:
        raise RuntimeError("Couldn't download %s from Dropbox." % path)
    return data


def safe_name(s):
    return re.sub(r'[\\/:*?"<>|]+', "-", s or "").strip(" .")[:80] or "untitled"


def money(x):
    try:
        return "%.2f" % float(x)
    except (TypeError, ValueError):
        return ""


STATES = ["New order", "Accepted", "In production", "Ready for shipping", "Shipped"]


def order_total(o):
    c = 0
    for l in o.get("lines", []):
        try:
            c += round(float(l.get("price")) * 100) * int(l.get("qty") or 0)
        except (TypeError, ValueError):
            pass
    try:
        c += round(float(o.get("shipping") or 0) * 100)
    except (TypeError, ValueError):
        pass
    return "%.2f" % (c / 100)


def csv_bytes(rows):
    buf = io.StringIO()
    csv.writer(buf).writerows(rows)
    return ("﻿" + buf.getvalue()).encode("utf-8")   # BOM so Excel reads accents


def data_url_bytes(u):
    m = re.match(r"data:image/[a-z]+;base64,(.*)", u or "", re.S)
    return base64.b64decode(m.group(1)) if m else None


def dropbox_sync():
    d = dbx_cfg()
    if not d.get("refresh") or not d.get("folder"):
        return
    folder = d["folder"].rstrip("/")
    with LOCK:
        DIRTY["dropbox"] = False
        snap = json.loads(json.dumps(STORE))
    STATE["syncing"] = True
    try:
        orders = sorted(snap["records"]["orders"].values(), key=lambda o: o.get("number") or 0)
        rows = [["Order", "Status", "Customer", "Contact", "Address", "Due", "Items", "Shipping", "Total", "Paid",
                 "Tracking", "Created", "Shipped"]]
        for o in orders:
            items = "; ".join("%s x %s%s%s" % (l.get("qty"), l.get("name"),
                                                (" [" + " + ".join(l.get("colours") or []) + "]") if l.get("colours") else "",
                                                (" @ " + money(l.get("price"))) if l.get("price") not in ("", None) else " (to quote)")
                              for l in o.get("lines", []))
            st = o.get("stamps", {})
            fmt = lambda t: time.strftime("%Y-%m-%d", time.localtime(t / 1000)) if t else ""
            rows.append(["%04d" % (o.get("number") or 0), STATES[o.get("status", 0)], o.get("customer"), o.get("contact"),
                         ((o.get("recipient") or o.get("customer") or "") + "\n" + (o.get("address") or "")).strip(), o.get("due"), items, money(o.get("shipping")), order_total(o),
                         "Yes" if o.get("paid") else "No", o.get("tracking"), fmt(o.get("created")), fmt(st.get("4"))])
        dbx_upload(folder + "/Orders.csv", csv_bytes(rows))
        prods = list(snap["records"]["products"].values())
        dbx_upload(folder + "/Products.csv", csv_bytes([["Product", "Description", "Price", "Offered"]] +
                   [[p.get("name"), p.get("desc"), money(p.get("price")), "Yes" if p.get("active") else "No"] for p in prods]))
        leads = sorted(snap["records"]["leads"].values(), key=lambda l: l.get("created") or 0)
        dbx_upload(folder + "/Interested customers.csv", csv_bytes([["Name", "Contact", "Interested in", "Status", "Follow up", "Notes", "Added"]] +
                   [[l.get("name"), l.get("contact"), l.get("interest"), l.get("status"), l.get("follow"), l.get("notes"),
                     time.strftime("%Y-%m-%d", time.localtime((l.get("created") or 0) / 1000))] for l in leads]))
        costs = sorted(snap["records"]["costs"].values(), key=lambda c: c.get("date") or "")
        dbx_upload(folder + "/Costs.csv", csv_bytes([["Date", "What", "Category", "Amount", "Notes"]] +
                   [[c.get("date"), c.get("desc"), c.get("cat"), money(c.get("amount")), c.get("notes")] for c in costs]))
        ideas = sorted(snap["records"]["ideas"].values(), key=lambda i: i.get("created") or 0)
        dbx_upload(folder + "/Product ideas.csv", csv_bytes([["Idea", "Details", "Status", "Possible price"]] +
                   [[i.get("title"), i.get("details"), i.get("status"), money(i.get("price"))] for i in ideas]))
        sent = STATE.setdefault("photoHashes", {})
        pics = [("Products/" + safe_name(p.get("name")) + ".jpg", p.get("photo")) for p in prods]
        pics += [("Receipts/" + safe_name((c.get("date") or "") + " " + (c.get("desc") or "")) + ".jpg", c.get("photo")) for c in costs]
        pics += [("Ideas/" + safe_name(i.get("title")) + ".jpg", i.get("photo")) for i in ideas]
        pics += [("Paper colours/" + safe_name(c.get("name")) + ".jpg", c.get("img")) for c in snap["docs"]["colours"]["data"]]
        for path, url in pics:
            b = data_url_bytes(url)
            if b:
                h = hashlib.sha1(b).hexdigest()
                if sent.get(path) != h:
                    dbx_upload(folder + "/Photos/" + path, b)
                    sent[path] = h
        backup = json.dumps(export_data(snap), ensure_ascii=False).encode()
        dbx_upload(folder + "/Backups/latest.json", backup)
        dbx_upload(folder + "/Backups/" + time.strftime("%Y-%m-%d") + ".json", backup)
        try:
            old = [e for e in dbx("files/list_folder", {"path": folder + "/Backups"})["entries"]
                   if re.fullmatch(r"\d{4}-\d\d-\d\d\.json", e["name"])]
            for e in sorted(old, key=lambda e: e["name"])[:-30]:
                dbx("files/delete_v2", {"path": e["path_lower"]})
        except Exception:
            pass
        STATE["lastSync"] = int(time.time() * 1000)
        STATE.pop("syncError", None)
    except Exception as e:
        DIRTY["dropbox"] = True
        STATE["syncError"] = str(e)[:300]
        notify_admins("problems", "Saving to Dropbox has stopped", "Your orders are safe on the server, but the copy in Dropbox isn’t updating: " + STATE["syncError"][:160],
                      "settings", [("Dropbox said: " + STATE["syncError"], "settings"), ("Open Settings › Dropbox to check the connection.", "settings")],
                      once="problems:" + time.strftime("%Y-%m-%d"))
    STATE["syncing"] = False
    jsave("state.json", STATE)


def export_data(snap=None):
    s = snap or STORE
    clean = lambda r: {k: v for k, v in r.items() if k != "_rev"}
    return {"app": "ashtonsorigami", "exported": int(time.time() * 1000), "nextOrder": s["nextOrder"],
            "orders": [clean(r) for r in s["records"]["orders"].values()],
            "products": [clean(r) for r in s["records"]["products"].values()],
            "notes": [clean(r) for r in s["records"]["notes"].values()],
            "leads": [clean(r) for r in s["records"]["leads"].values()],
            "costs": [clean(r) for r in s["records"]["costs"].values()],
            "ideas": [clean(r) for r in s["records"]["ideas"].values()],
            "settings": s["docs"]["settings"]["data"], "colours": s["docs"]["colours"]["data"]}


def worker():
    last_check = 0
    while True:
        try:
            if time.time() - last_check > 6 * 3600 and gh_ready():
                last_check = time.time()
                check_github()
            if DIRTY["notes"] and gh_ready():
                push_notes()
            if DIRTY["dropbox"]:
                dropbox_sync()
        except Exception as e:
            print("worker:", e, file=sys.stderr)
        time.sleep(30)


# ---------------------------------------------------------------- data API
def public_status(user):
    d = dbx_cfg()
    st = {"dropbox": bool(d.get("refresh") and d.get("folder")), "dirty": DIRTY["dropbox"] or STATE.get("syncing", False),
          "lastSync": STATE.get("lastSync"), "syncError": STATE.get("syncError")}
    if user and USERS.get(user, {}).get("role") == "admin":
        st["available"] = STATE.get("available")
        st["justUpdated"] = STATE.get("justUpdated")
        st["failed"] = STATE.get("failed")
    return st


def snapshot():
    recs = {c: [dict(r) for r in STORE["records"][c].values()] for c in COLLS}
    docs = {k: {"rev": v["rev"], "data": v["data"]} for k, v in STORE["docs"].items()}
    return {"rev": STORE["rev"], "records": recs, "docs": docs}


def changes_since(since):
    if since < STORE.get("resetRev", 1):
        return {"reload": True, "rev": STORE["rev"]}
    ch = []
    for c in COLLS:
        for r in STORE["records"][c].values():
            if r.get("_rev", 0) > since:
                ch.append({"coll": c, "id": r["id"], "data": r})
    for t in STORE["tomb"]:
        if t[0] > since:
            ch.append({"coll": t[1], "id": t[2], "deleted": True})
    docs = {k: v for k, v in STORE["docs"].items() if v["rev"] > since}
    return {"rev": STORE["rev"], "changes": ch, "docs": docs}


def apply_saves(items, user):
    admin = USERS[user]["role"] == "admin"
    out = []
    for it in items:
        coll, rid, base = it.get("coll"), str(it.get("id", ""))[:40], int(it.get("base") or 0)
        if coll in DOCS:
            doc = STORE["docs"][coll]
            if coll == "settings" and not admin:
                out.append({"coll": coll, "error": "Only an admin can change Settings."})
                continue
            if base != doc["rev"]:
                out.append({"coll": coll, "conflict": True, "rev": doc["rev"], "data": doc["data"]})
                continue
            old = doc["data"]
            doc["data"], doc["rev"] = it["data"], bump()
            out.append({"coll": coll, "ok": True, "rev": doc["rev"]})
            if coll == "colours" and json.dumps(old, sort_keys=True) != json.dumps(it["data"], sort_keys=True):
                note_change("colours", old, it["data"], user)
            continue
        if coll not in COLLS or not rid:
            out.append({"coll": coll, "id": rid, "error": "Unknown record."})
            continue
        recs = STORE["records"][coll]
        cur = recs.get(rid)
        if coll == "notes" and not admin and (cur or it.get("delete")):
            out.append({"coll": coll, "id": rid, "error": "Only an admin can change notes.", "data": cur})
            continue
        if (cur.get("_rev", 0) if cur else 0) != base:
            out.append({"coll": coll, "id": rid, "conflict": True, "data": cur, "deleted": cur is None})
            continue
        if it.get("delete"):
            if cur:
                note_change(coll, cur, None, user)
                del recs[rid]
                STORE["tomb"].append([bump(), coll, rid])
                STORE["tomb"] = STORE["tomb"][-2000:]
            out.append({"coll": coll, "id": rid, "ok": True, "deleted": True})
            continue
        rec = dict(it.get("data") or {})
        rec["id"] = rid
        if coll == "orders":
            rec["number"] = cur["number"] if cur else STORE["nextOrder"]
            if not cur:
                STORE["nextOrder"] += 1
        if coll == "notes" and not cur:
            rec["by"] = USERS[user]["name"]
            DIRTY["notes"] = True
        if coll == "notes" and cur:
            DIRTY["notes"] = True
        rec["_rev"] = bump()
        recs[rid] = rec
        out.append({"coll": coll, "id": rid, "ok": True, "data": rec})
        note_change(coll, cur, rec, user)
    save_store()
    return out


# ================================================================ phone notifications
# Web Push from this server with no packages or paid service (adapted from the web-push-notifications skill / Split).
# data/push.json (holds the VAPID private key) and data/notices.json are private (0600) and never served or backed up.
import datetime
from urllib.parse import urlparse
try:
    from zoneinfo import ZoneInfo
except Exception:          # very old Python: fall back to the server's clock
    ZoneInfo = None

_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
_A = _P - 3
_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
_G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296, 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def _inv(a, m):
    return pow(a, -1, m)


def _jac_double(X, Y, Z):
    if Y == 0:
        return 0, 1, 0
    YY = Y * Y % _P
    S = 4 * X * YY % _P
    ZZ = Z * Z % _P
    M = 3 * (X - ZZ) * (X + ZZ) % _P
    X3 = (M * M - 2 * S) % _P
    Y3 = (M * (S - X3) - 8 * YY * YY) % _P
    Z3 = 2 * Y * Z % _P
    return X3, Y3, Z3


def _jac_add(p, q):
    X1, Y1, Z1 = p
    X2, Y2, Z2 = q
    if Z1 == 0:
        return q
    if Z2 == 0:
        return p
    Z1Z1, Z2Z2 = Z1 * Z1 % _P, Z2 * Z2 % _P
    U1, U2 = X1 * Z2Z2 % _P, X2 * Z1Z1 % _P
    S1, S2 = Y1 * Z2 * Z2Z2 % _P, Y2 * Z1 * Z1Z1 % _P
    if U1 == U2:
        return _jac_double(X1, Y1, Z1) if S1 == S2 else (0, 1, 0)
    H = (U2 - U1) % _P
    R = (S2 - S1) % _P
    HH = H * H % _P
    HHH = H * HH % _P
    V = U1 * HH % _P
    X3 = (R * R - HHH - 2 * V) % _P
    Y3 = (R * (V - X3) - S1 * HHH) % _P
    Z3 = H * Z1 * Z2 % _P
    return X3, Y3, Z3


def _mul(k, pt):
    """k * pt on P-256 (affine in, affine out)."""
    acc = (0, 1, 0)
    add = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            acc = _jac_add(acc, add)
        add = _jac_double(*add)
        k >>= 1
    X, Y, Z = acc
    if Z == 0:
        raise ValueError("point at infinity")
    zi = _inv(Z, _P)
    return X * zi * zi % _P, Y * zi * zi * zi % _P


def _on_curve(pt):
    x, y = pt
    return (y * y - (x * x * x + _A * x + _B)) % _P == 0


def ec_public_bytes(pt):
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def ec_point(raw):
    if len(raw) != 65 or raw[0] != 4:
        raise ValueError("not an uncompressed P-256 key")
    pt = (int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:], "big"))
    if not _on_curve(pt):
        raise ValueError("key not on the curve")
    return pt


def ec_new_key():
    d = secrets.randbelow(_N - 1) + 1
    return d, _mul(d, _G)


def ecdsa_sign(d, msg):
    """ES256 signature (r||s, 64 bytes) of msg with private key d."""
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    while True:
        k = secrets.randbelow(_N - 1) + 1
        r = _mul(k, _G)[0] % _N
        if not r:
            continue
        s = _inv(k, _N) * (z + r * d) % _N
        if s:
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_dec(s):
    s = str(s)
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# AES-128 (FIPS-197) and GCM (SP 800-38D)
_SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16]


def _xt(a):
    a <<= 1
    return (a ^ 0x11b) & 0xff if a & 0x100 else a


def _aes_keys(key):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [_SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xt(rcon)
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return [sum(w[r * 4:r * 4 + 4], []) for r in range(11)]


def _aes_block(rk, block):
    s = [b ^ k for b, k in zip(block, rk[0])]
    for rnd in range(1, 11):
        s = [_SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]   # shift rows (column-major state)
        if rnd != 10:
            out = []
            for c in range(4):
                a = s[c * 4:c * 4 + 4]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                out += [a[i] ^ t ^ _xt(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = out
        s = [b ^ k for b, k in zip(s, rk[rnd])]
    return bytes(s)


def _gmul(x, y):
    R = 0xe1 << 120
    z = 0
    for i in range(127, -1, -1):
        if (y >> i) & 1:
            z ^= x
        x = (x >> 1) ^ R if x & 1 else x >> 1
    return z


def aes128gcm_encrypt(key, nonce, plaintext):
    """AES-128-GCM with a 12-byte nonce and no associated data: ciphertext followed by the 16-byte tag."""
    rk = _aes_keys(key)
    H = int.from_bytes(_aes_block(rk, bytes(16)), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    out = bytearray()
    for i in range(0, len(plaintext), 16):
        ctr = nonce + (2 + i // 16).to_bytes(4, "big")
        ks = _aes_block(rk, ctr)
        out += bytes(a ^ b for a, b in zip(plaintext[i:i + 16], ks))
    g = 0
    padded = bytes(out) + bytes(-len(out) % 16)
    for i in range(0, len(padded), 16):
        g = _gmul(g ^ int.from_bytes(padded[i:i + 16], "big"), H)
    g = _gmul(g ^ (len(out) * 8), H)   # lengths block: 0 bits of associated data, then the ciphertext length
    tag = bytes(a ^ b for a, b in zip(g.to_bytes(16, "big"), _aes_block(rk, j0)))
    return bytes(out) + tag


def _hkdf(salt, ikm, info, length):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()[:length]


def webpush_encrypt(p256dh, auth, plaintext):
    """RFC 8291 aes128gcm body for a subscription's p256dh (65 bytes) and auth (16 bytes) keys."""
    ua_pub = ec_point(p256dh)
    as_d, as_pt = ec_new_key()
    as_pub = ec_public_bytes(as_pt)
    shared = _mul(as_d, ua_pub)[0].to_bytes(32, "big")
    ikm = _hkdf(auth, shared, b"WebPush: info\x00" + p256dh + as_pub, 32)
    salt = secrets.token_bytes(16)
    cek = _hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
    body = aes128gcm_encrypt(cek, nonce, plaintext + b"\x02")
    return salt + (4096).to_bytes(4, "big") + bytes([65]) + as_pub + body


def vapid_header(d, pub_bytes, endpoint, subject):
    u = urlparse(endpoint)
    head = b64u(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
    claims = b64u(json.dumps({"aud": "%s://%s" % (u.scheme, u.netloc), "exp": int(time.time()) + 12 * 3600, "sub": subject}, separators=(",", ":")).encode())
    sig = b64u(ecdsa_sign(d, ("%s.%s" % (head, claims)).encode()))
    return "vapid t=%s.%s.%s, k=%s" % (head, claims, sig, b64u(pub_bytes))


APP_TITLE = "Ashton's Origami"
PUSH_CFG = os.path.join(DATA, "push.json")
INBOX_FILE = os.path.join(DATA, "notices.json")
INBOX_DAYS = 120
GATHER_SECONDS = int(os.environ.get("AO_GATHER") or 180)     # changes are gathered for 3 minutes into one message
PUSH_LOCK = threading.RLock()
PUSH_HOSTS = (".push.apple.com", "fcm.googleapis.com", "updates.push.services.mozilla.com", ".notify.windows.com", "android.googleapis.com")
VIEW_NAMES = {"dash", "orders", "leads", "costs", "products", "colours", "ideas", "settings", "notices"}
TZ_CHOICES = [("America/Vancouver", "Vancouver (Pacific)"), ("America/Edmonton", "Edmonton (Mountain)"),
              ("America/Winnipeg", "Winnipeg (Central)"), ("America/Toronto", "Toronto (Eastern)"),
              ("America/Halifax", "Halifax (Atlantic)"), ("America/St_Johns", "St. John's (Newfoundland)")]
PACK_LABELS = {"photo": "Photos taken and sent to Nadia", "env": "Their name and address written on the front",
               "ret": "Our return address written in the top left corner", "card": "Piece of cardboard put in envelope",
               "note": "Thank you note put in envelope", "orig": "Origami put in envelope", "seal": "Envelope sealed",
               "stamp": "Stamp stuck in the top right corner"}

# (key, label in Settings, on to start [None = depends on role], group)
NOTIFY_TYPES = [
    ("due7", "An order is due in a week", True, "morning"),
    ("due1", "An order is due tomorrow", True, "morning"),
    ("due0", "An order is due today", True, "morning"),
    ("overdue", "An order is overdue (every day until it's shipped)", True, "morning"),
    ("neworder", "There's a new order", None, "instant"),
    ("changes", "Someone else changes something (orders, ticks, products, costs…)", None, "instant"),
    ("problems", "Saving to Dropbox stops working", True, "admin"),
    ("update", "A new version of the app is ready to install", True, "admin"),
]
NOTIFY_KEYS = [t[0] for t in NOTIFY_TYPES]


def view_ok(v):
    return v in VIEW_NAMES or bool(re.fullmatch(r"(order|lead)/[A-Za-z0-9_-]{1,40}", str(v or "")))


def _pload(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _psave(path, data):
    fd, tmp = tempfile.mkstemp(dir=DATA, prefix=".push")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def push_cfg():
    with PUSH_LOCK:
        c = _pload(PUSH_CFG, {}) or {}
        if not c.get("vapidPrivate"):          # made once, on first use
            d, pt = ec_new_key()
            c.update(vapidPrivate="%064x" % d, vapidPublic=b64u(ec_public_bytes(pt)))
            _psave(PUSH_CFG, c)
        for k in ("subs", "prefs", "sent", "digest"):
            c.setdefault(k, {})
        return c


def push_save(c):
    with PUSH_LOCK:
        _psave(PUSH_CFG, c)


def _type_default(uid, key, on):
    if on is not None:
        return on
    admin = USERS.get(uid, {}).get("role") == "admin"
    return (not admin) if key == "neworder" else admin     # Ashton hears about new orders; Nadia hears about changes


def notify_prefs(uid):
    p = dict(push_cfg()["prefs"].get(uid) or {})
    for k, _, on, _ in NOTIFY_TYPES:
        p.setdefault(k, _type_default(uid, k, on))
    p.setdefault("hour", 8)
    p.setdefault("tz", "America/Toronto")
    return p


def user_now(uid):
    tz = notify_prefs(uid).get("tz") or "America/Toronto"
    try:
        return datetime.datetime.now(ZoneInfo(tz)) if ZoneInfo else datetime.datetime.now()
    except Exception:
        return datetime.datetime.now()


def push_ok_endpoint(url):
    u = urlparse(str(url or ""))
    if os.environ.get("APP_PUSH_ANY"):   # tests only
        return u.scheme in ("http", "https") and bool(u.netloc)
    host = (u.hostname or "").lower()
    return u.scheme == "https" and any(host == h.lstrip(".") or host.endswith(h) for h in PUSH_HOSTS)


def device_label(ua):
    ua = ua or ""
    dev = "iPhone" if "iPhone" in ua else "iPad" if "iPad" in ua else "Android phone" if "Android" in ua else \
        "Mac or iPad" if "Macintosh" in ua else "Windows PC" if "Windows" in ua else "Linux" if "Linux" in ua else "Device"
    br = "Edge" if "Edg/" in ua else "Firefox" if "Firefox/" in ua else "Chrome" if ("Chrome/" in ua or "CriOS" in ua) else "Safari" if "Safari/" in ua else ""
    return "%s%s" % (dev, (" · " + br) if br else "")


def push_subscribe(uid, sub, ua, origin, tz=""):
    sub = sub if isinstance(sub, dict) else {}
    ep = str(sub.get("endpoint") or "")
    keys = sub.get("keys") if isinstance(sub.get("keys"), dict) else {}
    if not push_ok_endpoint(ep):
        raise ValueError("That isn't a push address this app can use.")
    try:
        ec_point(b64u_dec(keys.get("p256dh", "")))
        if len(b64u_dec(keys.get("auth", ""))) != 16:
            raise ValueError
    except Exception:
        raise ValueError("The device's notification keys don't look right. Try turning notifications off and on again.")
    with PUSH_LOCK:
        c = push_cfg()
        mine = [x for x in c["subs"].get(uid, []) if x["endpoint"] != ep]
        mine.append({"endpoint": ep, "p256dh": keys["p256dh"], "auth": keys["auth"], "device": device_label(ua)[:60],
                     "origin": origin if re.match(r"^https?://[A-Za-z0-9.:\[\]-]+$", origin or "") else "", "added": int(time.time())})
        c["subs"][uid] = mine[-8:]
        p = c["prefs"].setdefault(uid, {})
        if "tz" not in p and tz in dict(TZ_CHOICES):       # first device sets the person's time zone
            p["tz"] = tz
        push_save(c)


def push_unsubscribe(uid, endpoint=None, sid=None):
    with PUSH_LOCK:
        c = push_cfg()
        c["subs"][uid] = [x for x in c["subs"].get(uid, []) if x["endpoint"] != endpoint and str(x.get("added")) != str(sid)]
        push_save(c)


# ---------------------------------------------------------------- the Notifications page (inbox)
def inbox_all():
    d = _pload(INBOX_FILE, {})
    return d if isinstance(d, dict) else {}


def inbox_add(uid, kind, title, body, lines=None, go="dash"):
    nid = secrets.token_hex(6)
    clean = [[str(t)[:400], v if view_ok(v) else "dash"] for t, v in (lines or []) if t][:200]
    with PUSH_LOCK:
        d = inbox_all()
        cutoff = time.time() - INBOX_DAYS * 86400
        mine = [n for n in d.get(uid, []) if n.get("at", 0) >= cutoff]
        mine.append({"id": nid, "at": time.time(), "kind": kind, "title": str(title)[:120], "body": str(body)[:600],
                     "lines": clean, "go": go if view_ok(go) else "dash", "read": False})
        d[uid] = mine[-300:]
        _psave(INBOX_FILE, d)
    return nid


def inbox_list(uid):
    return list(reversed(inbox_all().get(uid, [])))


def inbox_read(uid, ids=None):
    with PUSH_LOCK:
        d = inbox_all()
        for n in d.get(uid, []):
            if ids is None or n["id"] in ids:
                n["read"] = True
        _psave(INBOX_FILE, d)


# ---------------------------------------------------------------- sending
def push_send(uid, title, body, go="dash", tag=None, lines=None, kind="other"):
    """Keep a copy on the Notifications page, then send to each of this person's devices. Tapping opens that entry."""
    url = "./#/notices/" + inbox_add(uid, kind, title, body, lines, go)
    c = push_cfg()
    subs = list(c["subs"].get(uid, []))
    if not subs:
        return 0
    d = int(c["vapidPrivate"], 16)
    pub = b64u_dec(c["vapidPublic"])
    payload = json.dumps({"title": title, "body": body, "url": url, "tag": tag or title}).encode()[:3000]
    ok, gone = 0, []
    for sub in subs:
        try:
            data = webpush_encrypt(b64u_dec(sub["p256dh"]), b64u_dec(sub["auth"]), payload)
            req = urllib.request.Request(sub["endpoint"], data=data, method="POST", headers={
                "Authorization": vapid_header(d, pub, sub["endpoint"], sub.get("origin") or "https://app.invalid"),
                "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", "TTL": "86400", "Urgency": "normal"})
            with urllib.request.urlopen(req, timeout=20) as r:
                r.read()
            ok += 1
        except urllib.error.HTTPError as e:
            if e.code in (404, 410):     # that device turned notifications off or removed the app
                gone.append(sub["endpoint"])
            else:
                print("Push to %s failed: %s" % (sub.get("device"), e.code), file=sys.stderr)
        except Exception as e:
            print("Push to %s failed: %s" % (sub.get("device"), e), file=sys.stderr)
    for ep in gone:
        push_unsubscribe(uid, ep)
    return ok


def notify(uid, kind, title, body, go="dash", tag=None, lines=None):
    if not notify_prefs(uid).get(kind):
        return 0
    return push_send(uid, title, body, go, tag, lines, kind)


def notify_admins(kind, title, body, go="settings", lines=None, once=None):
    """Admin-only notices (problems, updates). 'once' stops repeats per person."""
    for uid, u in list(USERS.items()):
        if u.get("role") != "admin":
            continue
        if once:
            with PUSH_LOCK:
                c = push_cfg()
                if c["sent"].get(once + ":" + uid):
                    continue
                c["sent"][once + ":" + uid] = datetime.date.today().isoformat()
                push_save(c)
        try:
            notify(uid, kind, title, body, go, kind, lines)
        except Exception as e:
            print("Admin notice failed:", e, file=sys.stderr)


# ---------------------------------------------------------------- someone else's changes, gathered for a few minutes
def queue_event(uid, kind, text, go):
    with PUSH_LOCK:
        c = push_cfg()
        d = c["digest"].get(uid) or {}
        if not d.get("items"):
            d = {"first": time.time(), "items": []}
        d["items"].append([kind, str(text)[:300], go if view_ok(go) else "dash"])
        d["items"] = d["items"][-200:]
        c["digest"][uid] = d
        push_save(c)


def flush_events(uid, force=False):
    with PUSH_LOCK:
        c = push_cfg()
        d = c["digest"].get(uid)
        if not d or not d.get("items"):
            return 0
        if not force and time.time() - d.get("first", 0) < GATHER_SECONDS:
            return 0
        c["digest"].pop(uid, None)
        push_save(c)
    p = notify_prefs(uid)
    items = [x for x in d["items"] if p.get(x[0])]
    if not items:
        return 0
    new = [x for x in items if x[0] == "neworder"]
    if len(new) == len(items):
        title = "New order" if len(new) == 1 else "%d new orders" % len(new)
    else:
        title = "Changes in " + APP_TITLE
    texts = [x[1] for x in items]
    body = "; ".join(texts[:4]) + (" and %d more" % (len(texts) - 4) if len(texts) > 4 else "") + "."
    gos = {x[2] for x in items}
    go = items[0][2] if len(gos) == 1 else "orders"
    push_send(uid, title, body, go, "changes", [(t + ".", g) for _, t, g in items], items[0][0])
    return 1


def _on(o):
    return "#%04d" % (o.get("number") or 0)


def describe_change(coll, before, after, who):
    """Plain-English summary of one saved record, for the other people. Returns (text, go) or None."""
    if coll == "notes":
        return None
    if coll == "orders":
        o = after or before
        go = "order/" + str(o.get("id"))
        if before is None:
            return ("%s added order %s for %s" % (who, _on(o), o.get("customer") or "a customer"), go)
        if after is None:
            return ("%s deleted order %s (%s)" % (who, _on(o), o.get("customer") or ""), "orders")
        parts = []
        sb, sa = before.get("status", 0), after.get("status", 0)
        if sa != sb:
            parts.append("moved %s to %s" % (_on(o), STATES[sa] if 0 <= sa < len(STATES) else sa))
        cb, ca = before.get("checks") or {}, after.get("checks") or {}
        added = [k for k in ca if ca.get(k) and not cb.get(k)]
        removed = [k for k in cb if cb.get(k) and not ca.get(k)]
        made = [k for k in added if "#" in k]
        steps = [PACK_LABELS[k] for k in added if k in PACK_LABELS]
        if made:
            parts.append("ticked %d item%s made on %s" % (len(made), "" if len(made) == 1 else "s", _on(o)))
        for s in steps:
            parts.append("ticked “%s” on %s" % (s, _on(o)))
        if removed and not (sa != sb):
            parts.append("unticked %d step%s on %s" % (len(removed), "" if len(removed) == 1 else "s", _on(o)))
        pb, pa = before.get("prio"), after.get("prio")
        if (pb is None) != (pa is None):
            parts.append("%s %s" % ("made" if pa is not None else "removed priority from", _on(o) + (" a priority" if pa is not None else "")))
        elif pa is not None and pa != pb:
            parts.append("moved %s to priority %s" % (_on(o), pa))
        if bool(after.get("paid")) != bool(before.get("paid")):
            parts.append("marked %s %s" % (_on(o), "paid" if after.get("paid") else "unpaid"))
        skip = {"status", "checks", "paid", "hist", "pos", "stamps", "_rev", "number", "id", "tracking", "prio"}
        if any(json.dumps(before.get(k), sort_keys=True) != json.dumps(after.get(k), sort_keys=True)
               for k in set(before) | set(after) if k not in skip):
            if not parts:
                parts.append("edited %s" % _on(o))
        if not parts:
            return None
        return ("%s %s" % (who, ", ".join(parts)), go)
    names = {"products": ("product", "name", "products"), "leads": ("interested customer", "name", "leads"),
             "costs": ("cost", "desc", "costs"), "ideas": ("idea", "title", "ideas")}
    if coll in names:
        what, field, view = names[coll]
        r = after or before
        label = (r.get(field) or "").strip()
        verb = "added" if before is None else "deleted" if after is None else "changed"
        go = ("lead/" + str(r.get("id"))) if (coll == "leads" and after) else view
        return ("%s %s %s%s" % (who, verb, what, (" “%s”" % label) if label else ""), go)
    if coll == "colours":
        return ("%s changed the paper colours" % who, "colours")
    return None


def note_change(coll, before, after, user):
    try:
        c = describe_change(coll, before, after, USERS[user]["name"])
    except Exception as e:
        print("Change note failed:", e, file=sys.stderr)
        return
    if not c:
        return
    text, go = c
    is_new_order = coll == "orders" and before is None and after is not None
    for uid in list(USERS):
        if uid == user:
            continue
        p = notify_prefs(uid)
        if is_new_order and p.get("neworder"):
            items = ", ".join("%s× %s" % (l.get("qty"), l.get("name")) for l in (after.get("lines") or [])[:4])
            queue_event(uid, "neworder", "Order %s for %s%s" % (_on(after), after.get("customer") or "a customer",
                                                                 (": " + items) if items else ""), go)
        elif p.get("changes"):
            queue_event(uid, "changes", text, go)


# ---------------------------------------------------------------- morning reminders
def daily_notices(uid, today, sent):
    """[(kind, title, body, go, tag, [sent keys], [(line, go)])] for this person today (their own time zone)."""
    t = datetime.date.fromisoformat(today)
    open_orders = [o for o in STORE["records"]["orders"].values() if o.get("status", 0) < 4 and o.get("due")]
    lab = lambda o: "%s for %s" % (_on(o), o.get("customer") or "a customer")
    items = lambda o: ", ".join("%s× %s" % (l.get("qty"), l.get("name")) for l in (o.get("lines") or [])[:4])
    out = []
    for kind, days, phrase in (("due7", 7, "due in a week"), ("due1", 1, "due tomorrow"), ("due0", 0, "due today")):
        day = (t + datetime.timedelta(days=days)).isoformat()
        hits = [o for o in open_orders if o["due"] == day and "%s:%s:%s" % (kind, o["id"], o["due"]) not in sent]
        if not hits:
            continue
        hits.sort(key=lambda o: o.get("number") or 0)
        title = ("Order %s is %s" % (_on(hits[0]), phrase)) if len(hits) == 1 else "%d orders are %s" % (len(hits), phrase)
        body = "; ".join("%s (%s, %s)" % (lab(o), items(o), STATES[o.get("status", 0)]) for o in hits[:3])
        out.append((kind, title, body, "order/" + hits[0]["id"] if len(hits) == 1 else "orders", kind,
                    ["%s:%s:%s" % (kind, o["id"], o["due"]) for o in hits],
                    [("%s · %s · %s" % (lab(o), items(o), STATES[o.get("status", 0)]), "order/" + o["id"]) for o in hits]))
    late = sorted([o for o in open_orders if o["due"] < today], key=lambda o: o["due"])
    if late and "overdue:%s" % today not in sent:
        def ago(o):
            n = (t - datetime.date.fromisoformat(o["due"])).days
            return "%d day%s late" % (n, "" if n == 1 else "s")
        title = ("Order %s is overdue" % _on(late[0])) if len(late) == 1 else "%d orders are overdue" % len(late)
        body = "; ".join("%s (%s, %s)" % (lab(o), ago(o), STATES[o.get("status", 0)]) for o in late[:3])
        out.append(("overdue", title, body, "order/" + late[0]["id"] if len(late) == 1 else "orders", "overdue",
                    ["overdue:%s" % today], [("%s · %s · %s" % (lab(o), ago(o), STATES[o.get("status", 0)]), "order/" + o["id"]) for o in late]))
    return out


def run_daily(uid, today, force=False):
    with PUSH_LOCK:
        c = push_cfg()
        if not force and c["sent"].get("daily:" + uid) == today:
            return 0
        c["sent"]["daily:" + uid] = today
        push_save(c)
    n = 0
    sent = {k.split("|", 1)[1]: v for k, v in push_cfg()["sent"].items() if k.startswith(uid + "|")}
    with LOCK:
        notices = daily_notices(uid, today, sent)
    for kind, title, body, go, tag, keys, lines in notices:
        if notify(uid, kind, title, body, go, tag, lines):
            n += 1
        with PUSH_LOCK:
            c = push_cfg()
            for k in keys or []:
                c["sent"][uid + "|" + k] = today
            cutoff = (datetime.date.fromisoformat(today) - datetime.timedelta(days=400)).isoformat()
            c["sent"] = {k: v for k, v in c["sent"].items() if not isinstance(v, str) or v >= cutoff}
            push_save(c)
    return n


def notify_scheduler():
    while True:
        time.sleep(float(os.environ.get("AO_NOTIFY_EVERY") or 60))
        try:
            c = push_cfg()
            for uid in list(c["digest"].keys()):
                flush_events(uid)
            for uid, subs in list(c["subs"].items()):
                if not subs or uid not in USERS:
                    continue
                now = user_now(uid)
                if now.hour >= int(notify_prefs(uid).get("hour", 8)):
                    run_daily(uid, now.date().isoformat())
        except Exception as e:
            print("Notifications failed:", e, file=sys.stderr)


# ---------------------------------------------------------------- POST /api/push {act: ...}
def push_status(uid, current_endpoint=""):
    c = push_cfg()
    p = notify_prefs(uid)
    admin = USERS.get(uid, {}).get("role") == "admin"
    return {"publicKey": c["vapidPublic"], "prefs": p, "hour": p["hour"], "tz": p["tz"], "tzs": TZ_CHOICES,
            "waiting": len((c["digest"].get(uid) or {}).get("items") or []),
            "types": [{"key": k, "label": l, "on": bool(p.get(k)), "group": g} for k, l, _, g in NOTIFY_TYPES if g != "admin" or admin],
            "devices": [{"id": str(x.get("added")), "device": x.get("device"), "added": x.get("added"), "current": x["endpoint"] == current_endpoint}
                        for x in c["subs"].get(uid, [])]}


def push_api(uid, req, ua):
    act = req.get("act")
    ep = str(req.get("endpoint") or "")
    if act == "status":
        return push_status(uid, ep)
    if act == "subscribe":
        push_subscribe(uid, req.get("subscription"), ua, str(req.get("origin") or ""), str(req.get("tz") or ""))
        return push_status(uid, (req.get("subscription") or {}).get("endpoint", ""))
    if act == "unsubscribe":
        push_unsubscribe(uid, ep or None, req.get("id"))
        return push_status(uid, ep)
    if act == "prefs":
        with PUSH_LOCK:
            c = push_cfg()
            p = dict(c["prefs"].get(uid) or {})
            for k in NOTIFY_KEYS:
                if k in (req.get("prefs") or {}):
                    p[k] = bool(req["prefs"][k])
            if "hour" in req:
                try:
                    h = int(req.get("hour"))
                except Exception:
                    h = 8
                p["hour"] = h if 0 <= h <= 23 else 8
            if req.get("tz") in dict(TZ_CHOICES):
                p["tz"] = req["tz"]
            c["prefs"][uid] = p
            push_save(c)
        return push_status(uid, ep)
    if act == "test":
        n = push_send(uid, APP_TITLE, "Notifications work on this device.", "settings", "test",
                      [("A test from Settings › Notifications.", "settings")], "test")
        if not n:
            raise ValueError("No device took the test. Turn notifications off and on again on that device.")
        return {"sent": n}
    if act == "daily-now":
        return {"sent": run_daily(uid, user_now(uid).date().isoformat(), force=True)}
    if act == "flush-now":
        return {"sent": flush_events(uid, force=True)}
    if act == "inbox":
        items = inbox_list(uid)
        return {"items": items, "unread": sum(1 for n in items if not n.get("read"))}
    if act == "read":
        inbox_read(uid, None if req.get("all") else set(str(x) for x in (req.get("ids") or [])))
        items = inbox_list(uid)
        return {"items": items, "unread": sum(1 for n in items if not n.get("read"))}
    raise ValueError("Unknown request.")


# ---------------------------------------------------------------- web server
PUBLIC_FILES = {"/sw.js": ("sw.js", "text/javascript; charset=utf-8", "no-cache"),
                "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json", "no-cache"),
                "/icon-192.png": ("icon-192.png", "image/png", "max-age=86400"),
                "/icon-512.png": ("icon-512.png", "image/png", "max-age=86400")}


class H(BaseHTTPRequestHandler):
    server_version = "ashtonsorigami"
    MAX = 30 * 1024 * 1024

    def log_message(self, fmt, *a):
        if not self.path.startswith("/api/changes"):
            sys.stderr.write("%s %s\n" % (self.command, self.path.split("?")[0]))

    def send(self, code, obj=None, body=None, ctype="application/json", extra=None):
        b = body if body is not None else json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        if "Cache-Control" not in (extra or {}):
            self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > self.MAX:
            raise ValueError("too big")
        return self.rfile.read(n)

    def jbody(self):
        b = self.body()
        return json.loads(b) if b else {}

    def user(self):
        c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        tok = c["ao_session"].value if "ao_session" in c else None
        s = SESSIONS.get(tok) if tok else None
        if s and s["exp"] > time.time() and s["user"] in USERS:
            return s["user"]
        return None

    def start_session(self, user):
        tok = secrets.token_urlsafe(32)
        with LOCK:
            now = time.time()
            for k in [k for k, v in SESSIONS.items() if v["exp"] < now]:
                del SESSIONS[k]
            SESSIONS[tok] = {"user": user, "exp": now + SESSION_DAYS * 86400}
            jsave("sessions.json", SESSIONS)
        return {"Set-Cookie": "ao_session=%s; Path=/; Max-Age=%d; HttpOnly; Secure; SameSite=Lax" % (tok, SESSION_DAYS * 86400)}

    def me(self, u):
        x = USERS[u]
        return {"username": u, "name": x["name"], "role": x["role"]}

    def do_GET(self):
        path = urllib.parse.urlparse(self.path)
        if path.path in ("/", "/index.html"):
            with open(os.path.join(APP_DIR, "index.html"), "rb") as f:
                return self.send(200, body=f.read(), ctype="text/html; charset=utf-8")
        if path.path in PUBLIC_FILES:
            name, ctype, cache = PUBLIC_FILES[path.path]
            p = os.path.join(APP_DIR, name)
            if os.path.isfile(p):
                with open(p, "rb") as fh:
                    return self.send(200, body=fh.read(), ctype=ctype, extra={"Cache-Control": cache})
            return self.send(404, {"error": "Not found"})
        if path.path in ("/apple-touch-icon.png", "/icon.png"):
            p = os.path.join(APP_DIR, "apple-touch-icon.png")
            if os.path.isfile(p):
                with open(p, "rb") as fh:
                    return self.send(200, body=fh.read(), ctype="image/png", extra={"Cache-Control": "max-age=86400"})
            return self.send(404, {"error": "Not found"})
        if path.path == "/healthz":
            return self.send(200, {"ok": True, "version": VERSION})
        if not path.path.startswith("/api/"):
            return self.send(404, {"error": "Not found"})
        u = self.user()
        if path.path == "/api/me":
            return self.send(200, {"setup": not USERS, "user": self.me(u) if u else None, "version": VERSION,
                                   "appName": STORE["docs"]["settings"]["data"].get("name")})
        if not u:
            return self.send(401, {"error": "Please log in."})
        q = urllib.parse.parse_qs(path.query)
        with LOCK:
            if path.path == "/api/data":
                s = snapshot()
                s.update(me=self.me(u), version=VERSION, status=public_status(u))
                return self.send(200, s)
            if path.path == "/api/changes":
                c = changes_since(int((q.get("since") or ["0"])[0]))
                c["status"] = public_status(u)
                return self.send(200, c)
        if USERS[u]["role"] != "admin":
            return self.send(403, {"error": "Admins only."})
        if path.path == "/api/admin/backup":
            b = json.dumps(export_data(), ensure_ascii=False).encode()
            return self.send(200, body=b, extra={"Content-Disposition": 'attachment; filename="ashtonsorigami-backup-%s.json"' % time.strftime("%Y-%m-%d")})
        if path.path == "/api/admin/info":
            return self.send(200, self.admin_info())
        return self.send(404, {"error": "Not found"})

    def admin_info(self):
        g, d = CONFIG.get("github", {}), dbx_cfg()
        return {"users": [dict(self.me(k)) for k in sorted(USERS)],
                "github": {"repo": g.get("repo", ""), "tokenSet": bool(g.get("token")), "tokenEnd": (g.get("token") or "")[-4:]},
                "dropbox": {"appKey": d.get("appKey", ""), "connected": bool(d.get("refresh")), "folder": d.get("folder", ""),
                            "account": d.get("account", "")},
                "state": {k: STATE.get(k) for k in ("lastCheck", "checkError", "available", "notesSent", "notesError",
                                                    "lastSync", "syncError", "justUpdated", "failed")},
                "history": STATE.get("history", [])[-20:], "versions": versions_list(), "version": VERSION,
                "openNotes": sum(1 for n in STORE["records"]["notes"].values() if not n.get("done")),
                "updatedAt": next((h["at"] for h in reversed(STATE.get("history", [])) if h["version"] == VERSION), None)}

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if not path.startswith("/api/"):
            return self.send(404, {"error": "Not found"})
        if self.headers.get("X-AO") != "1":         # blocks cross-site form posts
            return self.send(403, {"error": "Bad request."})
        try:
            return self.post(path)
        except (RuntimeError, ValueError, OSError, zipfile.BadZipFile, py_compile.PyCompileError) as e:
            return self.send(400, {"error": str(e)[:400]})

    def post(self, path):
        ip = self.headers.get("X-Forwarded-For", self.client_address[0]).split(",")[0].strip()
        if path == "/api/setup":
            b = self.jbody()
            with LOCK:
                if USERS:
                    return self.send(400, {"error": "The first account already exists. Please log in."})
                user, pw = clean_username(b.get("username")), b.get("password", "")
                if not user:
                    return self.send(400, {"error": "Choose a username."})
                if pw_problem(pw):
                    return self.send(400, {"error": pw_problem(pw)})
                salt, h = hash_pw(pw)
                USERS[user] = {"name": (b.get("name") or user).strip()[:40], "role": "admin", "salt": salt, "hash": h}
                jsave("users.json", USERS)
            return self.send(200, {"ok": True}, extra=self.start_session(user))
        if path == "/api/login":
            b = self.jbody()
            user = clean_username(b.get("username"))
            key = ip + "|" + user
            f = FAILS.get(key, [0, 0])
            if f[0] >= 5 and time.time() - f[1] < 60:
                return self.send(429, {"error": "Too many tries. Wait a minute and try again."})
            if not check_pw(user, b.get("password", "")):
                FAILS[key] = [f[0] + 1, time.time()]
                return self.send(401, {"error": "That username or password isn't right."})
            FAILS.pop(key, None)
            return self.send(200, {"ok": True}, extra=self.start_session(user))
        if path == "/api/logout":
            c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            with LOCK:
                if "ao_session" in c and SESSIONS.pop(c["ao_session"].value, None):
                    jsave("sessions.json", SESSIONS)
            return self.send(200, {"ok": True}, extra={"Set-Cookie": "ao_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"})
        u = self.user()
        if not u:
            return self.send(401, {"error": "Please log in again."})
        if path == "/api/save":
            b = self.jbody()
            with LOCK:
                return self.send(200, {"results": apply_saves(b.get("items", []), u), "rev": STORE["rev"]})
        if path == "/api/push":
            return self.send(200, push_api(u, self.jbody(), self.headers.get("User-Agent", "")))
        if path == "/api/password":
            b = self.jbody()
            if not check_pw(u, b.get("old", "")):
                return self.send(400, {"error": "Your current password isn't right."})
            if pw_problem(b.get("new")):
                return self.send(400, {"error": pw_problem(b.get("new"))})
            with LOCK:
                USERS[u]["salt"], USERS[u]["hash"] = hash_pw(b["new"])
                jsave("users.json", USERS)
                mine = self.headers.get("Cookie", "")
                for k in [k for k, v in SESSIONS.items() if v["user"] == u and k not in mine]:
                    del SESSIONS[k]          # log out other devices
                jsave("sessions.json", SESSIONS)
            return self.send(200, {"ok": True})
        if USERS[u]["role"] != "admin":
            return self.send(403, {"error": "Admins only."})
        return self.admin_post(path, u)

    def admin_post(self, path, u):
        if path == "/api/admin/users":
            b = self.jbody()
            act, name = b.get("action"), clean_username(b.get("username"))
            with LOCK:
                admins = [k for k, v in USERS.items() if v["role"] == "admin"]
                if act == "add":
                    if not name:
                        raise ValueError("Choose a username (letters and numbers).")
                    if name in USERS:
                        raise ValueError("That username is taken.")
                    if pw_problem(b.get("password")):
                        raise ValueError(pw_problem(b.get("password")))
                    salt, h = hash_pw(b["password"])
                    USERS[name] = {"name": (b.get("name") or name).strip()[:40], "role": "admin" if b.get("role") == "admin" else "user",
                                   "salt": salt, "hash": h}
                elif name not in USERS:
                    raise ValueError("No such user.")
                elif act == "role":
                    role = "admin" if b.get("role") == "admin" else "user"
                    if role == "user" and admins == [name]:
                        raise ValueError("There must always be at least one admin.")
                    USERS[name]["role"] = role
                elif act == "reset":
                    if pw_problem(b.get("password")):
                        raise ValueError(pw_problem(b.get("password")))
                    USERS[name]["salt"], USERS[name]["hash"] = hash_pw(b["password"])
                    for k in [k for k, v in SESSIONS.items() if v["user"] == name]:
                        del SESSIONS[k]
                elif act == "remove":
                    if name == u:
                        raise ValueError("You can't remove yourself.")
                    if admins == [name]:
                        raise ValueError("There must always be at least one admin.")
                    del USERS[name]
                    for k in [k for k, v in SESSIONS.items() if v["user"] == name]:
                        del SESSIONS[k]
                else:
                    raise ValueError("Unknown action.")
                jsave("users.json", USERS)
                jsave("sessions.json", SESSIONS)
            return self.send(200, self.admin_info())
        if path == "/api/admin/github":
            b = self.jbody()
            repo = (b.get("repo") or "").strip().strip("/")
            repo = re.sub(r"^https?://github\.com/", "", repo)
            if repo and not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+", repo):
                raise ValueError("Write the repository as owner/name, e.g. nadiadubeau/ashtonsorigami.")
            g = CONFIG.setdefault("github", {})
            g["repo"] = repo
            if (b.get("token") or "").strip():
                g["token"] = b["token"].strip()
            jsave("config.json", CONFIG)
            msg = "Saved."
            if gh_ready():
                st, res = gh("GET", "")
                if st != 200:
                    raise ValueError("Saved, but GitHub refused: %s. Check the repository name and that the token can read and write Contents." %
                                     (res.get("message") if isinstance(res, dict) else st))
                if seed_repo():
                    msg = "Connected. I copied this version (%s) into the repository so updates can start from it." % VERSION
                else:
                    msg = "Connected to GitHub."
                DIRTY["notes"] = True
                check_github()
            return self.send(200, {"message": msg, "info": self.admin_info()})
        if path == "/api/admin/check":
            if not gh_ready():
                raise ValueError("Add the repository and token first.")
            v = check_github()
            return self.send(200, {"available": v, "info": self.admin_info()})
        if path == "/api/admin/install-github":
            ver = install(fetch_github_files(), "GitHub")
            return self.send(200, {"installing": ver})
        if path == "/api/admin/install-zip":
            ver = install(files_from_zip(self.body()), "file")
            return self.send(200, {"installing": ver})
        if path == "/api/admin/dropbox-updates":
            b = self.jbody()
            folder = dbx_cfg().get("folder", "").rstrip("/") + "/_App updates"
            if b.get("name"):
                ver = install(files_from_zip(dbx_download(folder + "/" + b["name"])), "Dropbox")
                return self.send(200, {"installing": ver})
            try:
                entries = dbx("files/list_folder", {"path": folder})["entries"]
            except RuntimeError:
                dbx("files/create_folder_v2", {"path": folder})
                entries = []
            return self.send(200, {"files": sorted([e["name"] for e in entries if e["name"].lower().endswith(".zip")], reverse=True)})
        if path == "/api/admin/rollback":
            ver = self.jbody().get("version", "")
            if ver == VERSION or not os.path.isfile(os.path.join(VERS, ver, "VERSION")):
                raise ValueError("That version isn't available.")
            switch_to(ver, "Went back")
            return self.send(200, {"installing": ver})
        if path == "/api/admin/dismiss":
            STATE.pop("justUpdated", None)
            STATE.pop("failed", None)
            jsave("state.json", STATE)
            return self.send(200, {"ok": True})
        if path == "/api/admin/restore":
            b = self.jbody()
            if b.get("app") != "ashtonsorigami" or not isinstance(b.get("orders"), list):
                raise ValueError("That isn't a backup from this app.")
            with LOCK:
                rev = bump()
                for c in COLLS:
                    STORE["records"][c] = {}
                    for r in b.get(c, []):
                        if isinstance(r, dict) and r.get("id"):
                            r["_rev"] = rev
                            STORE["records"][c][str(r["id"])] = r
                STORE["nextOrder"] = max([int(b.get("nextOrder") or 1)] + [(o.get("number") or 0) + 1 for o in b["orders"]])
                STORE["docs"]["settings"] = {"rev": rev, "data": b.get("settings") or STORE["docs"]["settings"]["data"]}
                STORE["docs"]["colours"] = {"rev": rev, "data": b.get("colours") or []}
                STORE["tomb"], STORE["resetRev"] = [], rev
                save_store()
            return self.send(200, {"ok": True})
        if path == "/api/dropbox/start":
            key = (self.jbody().get("appKey") or dbx_cfg().get("appKey") or "").strip()
            if not re.fullmatch(r"[a-z0-9]{8,30}", key):
                raise ValueError("Paste the Dropbox app key first.")
            verifier = secrets.token_urlsafe(48)
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
            d = dbx_cfg()
            d["appKey"], d["verifier"] = key, verifier
            jsave("config.json", CONFIG)
            url = "https://www.dropbox.com/oauth2/authorize?" + urllib.parse.urlencode(
                {"client_id": key, "response_type": "code", "code_challenge": challenge,
                 "code_challenge_method": "S256", "token_access_type": "offline"})
            return self.send(200, {"url": url})
        if path == "/api/dropbox/finish":
            d = dbx_cfg()
            code = (self.jbody().get("code") or "").strip()
            body = urllib.parse.urlencode({"code": code, "grant_type": "authorization_code", "client_id": d.get("appKey", ""),
                                           "code_verifier": d.get("verifier", "")}).encode()
            st, res = http("POST", "https://api.dropboxapi.com/oauth2/token", {"Content-Type": "application/x-www-form-urlencoded"}, body)
            if st != 200 or not isinstance(res, dict) or "refresh_token" not in res:
                raise ValueError("Dropbox didn't accept that code. Press Start again and paste the new code.")
            d.update(refresh=res["refresh_token"], access=res["access_token"], exp=time.time() + int(res.get("expires_in", 3600)))
            d.pop("verifier", None)
            try:
                d["account"] = dbx("users/get_current_account", None)["email"]
            except Exception:
                d["account"] = ""
            jsave("config.json", CONFIG)
            return self.send(200, self.admin_info())
        if path == "/api/dropbox/disconnect":
            d = dbx_cfg()
            try:
                dbx("auth/token/revoke", None)
            except Exception:
                pass
            for k in ("refresh", "access", "exp", "account"):
                d.pop(k, None)
            jsave("config.json", CONFIG)
            return self.send(200, self.admin_info())
        if path == "/api/dropbox/list":
            p = self.jbody().get("path", "")
            res = dbx("files/list_folder", {"path": p})
            entries = res["entries"]
            while res.get("has_more") and len(entries) < 2000:
                res = dbx("files/list_folder/continue", {"cursor": res["cursor"]})
                entries += res["entries"]
            return self.send(200, {"folders": sorted([e["path_display"] for e in entries if e[".tag"] == "folder"], key=str.lower)})
        if path == "/api/dropbox/mkdir":
            p = self.jbody().get("path", "")
            dbx("files/create_folder_v2", {"path": p})
            return self.send(200, {"ok": True})
        if path == "/api/dropbox/folder":
            d = dbx_cfg()
            d["folder"] = self.jbody().get("path", "")
            jsave("config.json", CONFIG)
            DIRTY["dropbox"] = True
            threading.Thread(target=dropbox_sync, daemon=True).start()
            return self.send(200, self.admin_info())
        if path == "/api/dropbox/sync":
            dropbox_sync()
            if STATE.get("syncError"):
                raise ValueError(STATE["syncError"])
            return self.send(200, self.admin_info())
        return self.send(404, {"error": "Not found"})


def main():
    p = STATE.get("pending")
    if p and p.get("version") == VERSION:
        def ok():
            STATE.pop("pending", None)
            jsave("state.json", STATE)
        threading.Timer(20, ok).start()
    if not STATE.get("history"):
        STATE["history"] = [{"version": VERSION, "at": int(time.time() * 1000), "source": "First install"}]
        jsave("state.json", STATE)
    threading.Thread(target=worker, daemon=True).start()
    threading.Thread(target=notify_scheduler, daemon=True).start()
    srv = ThreadingHTTPServer((HOST, PORT), H)
    print("Ashton's Origami %s on %s:%d" % (VERSION, HOST, PORT), file=sys.stderr)
    srv.serve_forever()


if __name__ == "__main__":
    main()
