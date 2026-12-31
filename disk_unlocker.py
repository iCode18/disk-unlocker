#!/usr/bin/env python3
"""
Disk Unlocker - recover a forgotten password for YOUR OWN encrypted disk images (.dmg / .sparseimage / .sparsebundle) on macOS.

It builds password candidates from fragments you remember, tries each one with
macOS's own `hdiutil`, and keeps an overview per image (tried count, found password).

Run:  python3 disk_unlocker.py
Then open the address it prints (default http://127.0.0.1:8765) in your browser.

Only works on macOS (uses hdiutil). Pure standard library, no install needed.
"""
import json, os, sys, threading, itertools, subprocess, time, html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
STATE_FILE = os.path.join(HERE, "unlocker_state.json")
PORT = int(os.environ.get("UNLOCKER_PORT", "8765"))

# ---------------------------------------------------------------- state
_lock = threading.Lock()

DEFAULT_STATE = {
    # A neutral example so the format is clear. Edit or delete it, then add your own.
    "rules": [
        {
            "name": "example - edit me",
            "segments": [
                ["word", "Word", "WORD"],
                ["!", "@", ""],
                ["1", "12", "123", ""],
            ],
        },
    ],
    # images: {id, path, label, tried:[...], found: "pw" or null, status, total}
    "images": [],
    # sources: exported password files whose passwords are also tried
    # {id, path, label, count}  -- only the path is stored, never the passwords
    "sources": [],
}


def load_state():
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE) as f:
                return json.load(f)
        except Exception:
            pass
    return json.loads(json.dumps(DEFAULT_STATE))


def save_state(st):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, indent=2)
    os.replace(tmp, STATE_FILE)


STATE = load_state()

# runs[image_id] = {"stop": False, "running": True, "current": "", "tried_now": 0}
RUNS = {}


# ---------------------------------------------------------------- engine
def gen_candidates(rules):
    seen, out = set(), []
    for rule in rules:
        segs = rule.get("segments", [])
        segs = [s if s else [""] for s in segs]
        for combo in itertools.product(*segs):
            pw = "".join(combo)
            if pw and pw not in seen:
                seen.add(pw)
                out.append(pw)
    return out


import plistlib


def read_source(path):
    """Read passwords from an exported file: CSV (a 'password' column) or a plain
    .txt (one password per line). Returns a list. Never stored; read on demand."""
    import csv as _csv
    path = os.path.expanduser(path)
    if not os.path.exists(path):
        return []
    try:
        if path.lower().endswith(".csv"):
            with open(path, newline="", encoding="utf-8", errors="replace") as f:
                rows = list(_csv.reader(f))
            if not rows:
                return []
            header = [h.strip().lower() for h in rows[0]]
            if "password" not in header:
                return []
            col = header.index("password")
            return [r[col] for r in rows[1:] if len(r) > col and r[col]]
        with open(path, encoding="utf-8", errors="replace") as f:
            return [ln.rstrip("\n\r") for ln in f if ln.strip()]
    except Exception:
        return []


def gen_all(state):
    """Full ordered candidate list: generated combinations first, then every
    password from the added files, with duplicates removed."""
    combos = gen_candidates(state["rules"])
    seen = set(combos)
    out = list(combos)
    for s in state.get("sources", []):
        for pw in read_source(s["path"]):
            if pw and pw not in seen:
                seen.add(pw)
                out.append(pw)
    return out


def _parse_devs(out):
    devs = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("/dev/disk"):
            devs.append(line.split()[0])
    return devs


def _detach(dev):
    if dev:
        subprocess.run(["hdiutil", "detach", dev, "-force"],
                       capture_output=True, timeout=60)


def _find_locked_apfs(base_dev):
    """If the attached image holds an encrypted-but-locked APFS volume, return its id."""
    try:
        p = subprocess.run(["diskutil", "apfs", "list", "-plist"],
                           capture_output=True, timeout=60)
        d = plistlib.loads(p.stdout)
    except Exception:
        return None
    base_id = base_dev.split("/")[-1] if base_dev else None
    for cont in d.get("Containers", []):
        stores = [s.get("DeviceIdentifier", "") for s in cont.get("PhysicalStores", [])]
        on_ours = (not base_id) or any(s.startswith(base_id) for s in stores)
        if not on_ours:
            continue
        for vol in cont.get("Volumes", []):
            if vol.get("FileVault") and vol.get("Locked"):
                return vol.get("DeviceIdentifier")
    return None


def prepare_image(image_path):
    """Detect how the image is encrypted.
    Returns (mode, info). mode is 'hdiutil' (whole-image password) or
    'apfs' (image opens, but an APFS volume inside is locked)."""
    # -stdinpass (with an empty password) is critical: it stops macOS popping a
    # GUI password dialog and freezing. A whole-image-encrypted dmg rejects the
    # empty password fast -> 'hdiutil' mode. An image that is not encrypted at the
    # outer level attaches, and we look for a locked APFS volume inside -> 'apfs'.
    try:
        p = subprocess.run(
            ["hdiutil", "attach", "-readonly", "-nomount", "-noverify", "-passphrase", "", image_path],
            capture_output=True, timeout=45)
    except FileNotFoundError:
        raise RuntimeError("hdiutil not found - this tool only runs on macOS")
    except subprocess.TimeoutExpired:
        return ("hdiutil", {})
    if p.returncode == 0:
        devs = _parse_devs(p.stdout.decode(errors="replace"))
        base = devs[0] if devs else None
        vol = _find_locked_apfs(base)
        if vol:
            return ("apfs", {"attach_dev": base, "vol": vol})
        _detach(base)   # attached fine and nothing locked -> not our target
        return ("hdiutil", {})
    return ("hdiutil", {})


def _try_hdiutil(image_path, password):
    # -passphrase passes the exact password with no newline ambiguity.
    try:
        p = subprocess.run(
            ["hdiutil", "attach", "-readonly", "-nomount", "-noverify",
             "-passphrase", password, image_path],
            capture_output=True, timeout=90)
    except subprocess.TimeoutExpired:
        return None
    if p.returncode == 0:
        devs = _parse_devs(p.stdout.decode(errors="replace"))
        if devs:
            _detach(devs[0])
        return True
    return False


def _try_apfs(vol, password):
    try:
        p = subprocess.run(
            ["diskutil", "apfs", "unlockVolume", vol, "-nomount", "-passphrase", password],
            capture_output=True, timeout=90)
    except subprocess.TimeoutExpired:
        return None
    if p.returncode == 0:
        subprocess.run(["diskutil", "apfs", "lockVolume", vol],
                       capture_output=True, timeout=60)  # leave it as we found it
        return True
    return False


def choose_file():
    """Open a native macOS file picker and return the chosen path (or '')."""
    script = ('POSIX path of (choose file with prompt '
              '"Select your encrypted image (.dmg / .sparseimage / .sparsebundle)")')
    try:
        p = subprocess.run(["osascript", "-e", script], capture_output=True, timeout=300)
    except Exception:
        return ""
    return p.stdout.decode(errors="replace").strip() if p.returncode == 0 else ""


def normalize_path(raw):
    """Accept paths pasted from Terminal (with backslash-escaped spaces, quotes)."""
    import re
    p = (raw or "").strip()
    if len(p) >= 2 and p[0] in "'\"" and p[-1] == p[0]:
        p = p[1:-1]                      # surrounding quotes
    p = re.sub(r"\\(.)", r"\1", p)       # un-escape \<char>, e.g. "My\ Passport" -> "My Passport"
    return os.path.expanduser(p.strip())


def find_image(img_id):
    for im in STATE["images"]:
        if im["id"] == img_id:
            return im
    return None


def worker(img_id):
    im = find_image(img_id)
    if not im:
        return
    run = RUNS[img_id]
    if not os.path.exists(im["path"]):
        with _lock:
            im["status"] = "WARNING: path not found"
            save_state(STATE)
        run["running"] = False
        return
    candidates = gen_all(STATE)
    tried = set(im.get("tried", []))
    attach_dev = None
    try:
        with _lock:
            im["total"] = len(candidates)
            im["status"] = "detecting..."
            save_state(STATE)
        try:
            mode, info = prepare_image(im["path"])
        except RuntimeError as e:
            with _lock:
                im["status"] = "error: " + str(e)
                save_state(STATE)
            return
        attach_dev = info.get("attach_dev")
        vol = info.get("vol")
        with _lock:
            im["mode"] = mode
            im["status"] = "running (%s)" % mode
            save_state(STATE)
        for pw in candidates:
            if run["stop"]:
                break
            if pw in tried:
                continue
            run["current"] = pw
            res = _try_apfs(vol, pw) if mode == "apfs" else _try_hdiutil(im["path"], pw)
            tried.add(pw)
            im["tried"] = list(tried)
            run["tried_now"] += 1
            if res is True:
                with _lock:
                    im["found"] = pw
                    im["status"] = "FOUND"
                    save_state(STATE)
                return
            if run["tried_now"] % 20 == 0:
                with _lock:
                    save_state(STATE)
        with _lock:
            if not im.get("found"):
                im["status"] = "stopped" if run["stop"] else "done (not found)"
            save_state(STATE)
    finally:
        if attach_dev:
            _detach(attach_dev)
        run["running"] = False


# ---------------------------------------------------------------- http
class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj))

    def _body(self):
        n = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(n) or "{}")

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/?"):
            return self._send(200, PAGE, "text/html; charset=utf-8")
        if self.path == "/api/state":
            with _lock:
                imgs = []
                for im in STATE["images"]:
                    run = RUNS.get(im["id"], {})
                    imgs.append({
                        "id": im["id"], "path": im["path"], "label": im.get("label", ""),
                        "found": im.get("found"), "status": im.get("status", "idle"),
                        "tried": len(im.get("tried", [])), "total": im.get("total", 0),
                        "current": run.get("current", ""), "running": run.get("running", False),
                    })
                count = len(gen_candidates(STATE["rules"]))
                sources = [{"id": s["id"], "path": s["path"], "label": s.get("label", ""),
                            "count": s.get("count", 0)} for s in STATE.get("sources", [])]
                grand = len(gen_all(STATE))
            return self._json({"rules": STATE["rules"], "images": imgs,
                               "candidate_count": count, "sources": sources, "grand": grand})
        return self._send(404, "not found", "text/plain")

    def do_POST(self):
        try:
            if self.path == "/api/rules":
                data = self._body()
                with _lock:
                    STATE["rules"] = data.get("rules", [])
                    save_state(STATE)
                return self._json({"ok": True, "candidate_count": len(gen_candidates(STATE["rules"]))})
            if self.path == "/api/browse":
                return self._json({"path": choose_file()})
            if self.path == "/api/clear":
                with _lock:
                    STATE["rules"] = [{"name": "rule 1", "segments": [[""]]}]
                    STATE["images"] = []
                    STATE["sources"] = []
                    save_state(STATE)
                return self._json({"ok": True})
            if self.path == "/api/source/add":
                data = self._body()
                path = normalize_path(data.get("path", ""))
                if not path:
                    return self._json({"ok": False, "error": "empty path"}, 400)
                cnt = len(read_source(path))
                with _lock:
                    sid = "src%d" % (int(time.time() * 1000) % 100000000)
                    STATE.setdefault("sources", []).append({
                        "id": sid, "path": path,
                        "label": data.get("label", "") or os.path.basename(path),
                        "count": cnt})
                    save_state(STATE)
                return self._json({"ok": True, "count": cnt})
            if self.path == "/api/source/delete":
                sid = self._body().get("id")
                with _lock:
                    STATE["sources"] = [s for s in STATE.get("sources", []) if s["id"] != sid]
                    save_state(STATE)
                return self._json({"ok": True})
            if self.path == "/api/image/add":
                data = self._body()
                path = normalize_path(data.get("path", ""))
                if not path:
                    return self._json({"ok": False, "error": "empty path"}, 400)
                exists = os.path.exists(path)
                with _lock:
                    iid = "img%d" % (int(time.time() * 1000) % 100000000)
                    STATE["images"].append({
                        "id": iid, "path": path,
                        "label": data.get("label", "") or os.path.basename(path),
                        "tried": [], "found": None,
                        "status": "idle" if exists else "WARNING: path not found",
                        "total": 0,
                    })
                    save_state(STATE)
                return self._json({"ok": True, "exists": exists})
            if self.path == "/api/image/delete":
                iid = self._body().get("id")
                with _lock:
                    STATE["images"] = [i for i in STATE["images"] if i["id"] != iid]
                    save_state(STATE)
                return self._json({"ok": True})
            if self.path == "/api/image/reset":
                iid = self._body().get("id")
                with _lock:
                    im = find_image(iid)
                    if im:
                        im["tried"] = []; im["found"] = None; im["status"] = "idle"; im["total"] = 0
                        save_state(STATE)
                return self._json({"ok": True})
            if self.path == "/api/start":
                iid = self._body().get("id")
                im = find_image(iid)
                if not im:
                    return self._json({"ok": False, "error": "no image"}, 400)
                r = RUNS.get(iid)
                if r and r.get("running"):
                    return self._json({"ok": False, "error": "already running"}, 400)
                RUNS[iid] = {"stop": False, "running": True, "current": "", "tried_now": 0}
                threading.Thread(target=worker, args=(iid,), daemon=True).start()
                return self._json({"ok": True})
            if self.path == "/api/stop":
                iid = self._body().get("id")
                if iid in RUNS:
                    RUNS[iid]["stop"] = True
                return self._json({"ok": True})
            return self._send(404, "not found", "text/plain")
        except Exception as e:
            return self._json({"ok": False, "error": str(e)}, 500)


PAGE = r"""<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Disk Unlocker</title>
<style>
 :root{--bg:#0f1420;--card:#1a2232;--line:#2b3850;--ink:#e8eef7;--mut:#8aa0bd;--acc:#4da3ff;--ok:#30c98b;--warn:#ffb020}
 *{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}
 .wrap{max-width:900px;margin:0 auto;padding:22px}
 h1{font-size:21px;margin:0 0 4px} .sub{color:var(--mut);margin:0 0 18px;font-size:13px}
 .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin:14px 0}
 .card h2{font-size:15px;margin:0 0 12px;color:var(--acc)}
 label{display:block;font-size:12px;color:var(--mut);margin:10px 0 4px}
 input,textarea{width:100%;background:#0c111b;border:1px solid var(--line);color:var(--ink);border-radius:8px;padding:9px;font:13px/1.4 ui-monospace,Menlo,monospace}
 textarea{resize:vertical;min-height:54px}
 button{background:var(--acc);color:#04101f;border:0;border-radius:8px;padding:8px 14px;font-weight:600;cursor:pointer;font-size:13px}
 button.g{background:#26324a;color:var(--ink)} button.r{background:#3a2330;color:#ff9db0}
 .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
 .rule{border:1px solid var(--line);border-radius:8px;padding:10px;margin:8px 0;background:#121a28}
 .seg{margin:6px 0} .seg small{color:var(--mut)}
 .img{border:1px solid var(--line);border-radius:8px;padding:12px;margin:8px 0;background:#121a28}
 .img .p{font:12px ui-monospace,Menlo,monospace;color:var(--mut);word-break:break-all}
 .bar{height:7px;background:#0c111b;border-radius:4px;overflow:hidden;margin:8px 0}
 .bar>i{display:block;height:100%;background:var(--acc)}
 .pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600}
 .pill.ok{background:rgba(48,201,139,.15);color:var(--ok)} .pill.run{background:rgba(77,163,255,.15);color:var(--acc)}
 .pill.idle{background:#26324a;color:var(--mut)} .pill.warn{background:rgba(255,176,32,.15);color:var(--warn)}
 .found{background:rgba(48,201,139,.12);border:1px solid var(--ok);border-radius:8px;padding:10px;margin-top:8px;font:14px ui-monospace,Menlo,monospace;color:var(--ok);word-break:break-all}
 .note{font-size:12px;color:var(--mut)} code{background:#0c111b;padding:1px 5px;border-radius:4px}
 .big{font-size:18px;font-weight:700;color:var(--acc)}
</style></head><body><div class="wrap">
<h1>Disk Unlocker</h1>
<p class="sub">Recover a forgotten password for your own encrypted disk images. Candidate passwords are built from the fragments you give below and tested with macOS <code>hdiutil</code>.</p>

<div class="card">
 <h2>1 &middot; Your encrypted images</h2>
 <div id="images"></div>
 <label>Add an image file (.dmg, .sparseimage or .sparsebundle). Click Browse, or type/drag the path.</label>
 <div class="row"><button class="g" onclick="browse()">Browse&hellip;</button>
 <input id="newpath" placeholder="/Users/you/Pictures/private.sparseimage" style="flex:1;min-width:200px">
 <input id="newlabel" placeholder="label (optional)" style="width:130px"><button onclick="addImg()">Add</button></div>
 <p class="note">Browse opens a macOS file dialog (it may appear behind this window). For a .sparsebundle, type or drag its path instead.</p>
</div>

<div class="card">
 <h2>2 &middot; Password pieces <span class="note">(total candidates now: <span id="count" class="big">0</span>)</span></h2>
 <p class="note">Each rule is a set of slots. A candidate = one choice from each slot, joined together. Put one option per line. An empty line = "nothing here" (lets a slot be skipped).</p>
 <div id="rules"></div>
 <div class="row" style="margin-top:10px"><button class="g" onclick="addRule()">+ add rule</button><button onclick="saveRules()">Save pieces</button><button class="r" onclick="clearAll()">Clear all (fresh start)</button><span id="saved" class="note"></span></div>
</div>

<div class="card">
 <h2>3 &middot; Extra password files <span class="note">(optional)</span></h2>
 <p class="note">Add exported password files &mdash; macOS Passwords CSV, Chrome CSV, or a plain .txt with one password per line. Every password in them is tried too, with duplicates removed. Only the file path is kept; the passwords are read fresh at run time and never saved.</p>
 <div id="sources"></div>
 <div class="row" style="margin-top:8px"><button class="g" onclick="browseSrc()">Browse&hellip;</button>
 <input id="srcpath" placeholder="/Users/you/Downloads/Chrome Passwords.csv" style="flex:1;min-width:200px"><button onclick="addSrc()">Add file</button></div>
 <p class="note">Grand total to try (combinations + files, de-duplicated): <b id="grand" class="big" style="font-size:16px">0</b></p>
</div>

<p class="note">This tries one password at a time (about 1&ndash;2 per second). A few hundred candidates take a few minutes. Keep this tab open. Everything stays on your Mac; nothing is sent anywhere.</p>
</div>
<script>
// S.rules is the local, editable copy. The periodic refresh NEVER overwrites it
// (so your typing is never wiped); it only refreshes image status.
let S={rules:[],images:[]};
function esc(x){return (x+'').replace(/[&<>]/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[m]));}
function pill(s){let c='idle';if(s==='FOUND')c='ok';else if(/running/.test(s))c='run';else if(/WARNING|error/.test(s))c='warn';return '<span class="pill '+c+'">'+esc(s)+'</span>';}

// count candidates from the LOCAL rules, live as you edit
function recount(){
 const seen=new Set();
 for(const rule of S.rules){
  const segs=rule.segments.map(s=>s.length?s:['']);
  let combos=[''];
  for(const slot of segs){const out=[];for(const a of combos)for(const b of slot)out.push(a+b);combos=out;}
  for(const pw of combos){if(pw)seen.add(pw);}
 }
 document.getElementById('count').textContent=seen.size;
}

function drawImages(){
 let h='';
 for(const im of S.images){
  const pct=im.total?Math.round(im.tried/im.total*100):0;
  h+='<div class="img"><div class="row" style="justify-content:space-between"><b>'+esc(im.label||'image')+'</b>'+pill(im.status)+'</div>';
  h+='<div class="p">'+esc(im.path)+'</div>';
  h+='<div class="bar"><i style="width:'+pct+'%"></i></div>';
  h+='<div class="note">tried '+im.tried+' / '+im.total+(im.running&&im.current?' &middot; now: <code>'+esc(im.current)+'</code>':'')+'</div>';
  if(im.found)h+='<div class="found">PASSWORD: '+esc(im.found)+'</div>';
  h+='<div class="row" style="margin-top:10px">';
  if(im.running)h+='<button class="r" onclick="stop(\''+im.id+'\')">Stop</button>';
  else h+='<button onclick="start(\''+im.id+'\')">Start</button>';
  h+='<button class="g" onclick="reset(\''+im.id+'\')">Reset tried</button>';
  h+='<button class="g" onclick="del(\''+im.id+'\')">Remove</button></div></div>';
 }
 if(!S.images.length)h='<p class="note">No images yet. Add one below.</p>';
 document.getElementById('images').innerHTML=h;
}

// rebuilt ONLY on explicit edits (add/remove), never by the timer
function drawRules(){
 let r='';
 S.rules.forEach((rule,ri)=>{
  r+='<div class="rule"><div class="row" style="justify-content:space-between"><input value="'+esc(rule.name||'')+'" oninput="S.rules['+ri+'].name=this.value" style="width:160px"><button class="r" onclick="delRule('+ri+')">remove rule</button></div>';
  rule.segments.forEach((seg,si)=>{
   r+='<div class="seg"><small>slot '+(si+1)+'</small><textarea oninput="setSeg('+ri+','+si+',this.value)">'+esc(seg.join('\n'))+'</textarea></div>';
  });
  r+='<button class="g" onclick="addSlot('+ri+')">+ add slot</button></div>';
 });
 document.getElementById('rules').innerHTML=r;
 recount();
}
function setSeg(ri,si,v){S.rules[ri].segments[si]=v.split('\n').map(x=>x.replace(/\r/,''));recount();}
function addSlot(ri){S.rules[ri].segments.push(['']);drawRules();}
function addRule(){S.rules.push({name:'new',segments:[['']]});drawRules();}
function delRule(ri){S.rules.splice(ri,1);drawRules();}

async function saveRules(){
 const r=await (await fetch('/api/rules',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({rules:S.rules})})).json();
 document.getElementById('saved').textContent='saved - '+r.candidate_count+' candidates';
}

function drawSources(){
 let h='';
 for(const s of S.sources){
  h+='<div class="img"><div class="row" style="justify-content:space-between"><b>'+esc(s.label||'file')+'</b><span class="note">'+s.count+' passwords</span></div><div class="p">'+esc(s.path)+'</div><div class="row" style="margin-top:8px"><button class="g" onclick="delSrc(\''+s.id+'\')">Remove</button></div></div>';
 }
 if(!S.sources.length)h='<p class="note">No extra files added.</p>';
 document.getElementById('sources').innerHTML=h;
 document.getElementById('grand').textContent=S.grand;
}
// initial load: rules + images + sources. called once.
async function init(){
 const d=await (await fetch('/api/state')).json();
 S.rules=d.rules; S.images=d.images; S.sources=d.sources||[]; S.grand=d.grand||0;
 drawRules(); drawImages(); drawSources();
}
// timer: refresh image status + source counts; leave the rules editor alone
async function poll(){
 try{const d=await (await fetch('/api/state')).json();S.images=d.images;S.sources=d.sources||[];S.grand=d.grand||0;drawImages();drawSources();}catch(e){}
}
async function browseSrc(){
 const r=await (await fetch('/api/browse',{method:'POST'})).json();
 if(r.path)document.getElementById('srcpath').value=r.path;
}
async function addSrc(){
 const path=document.getElementById('srcpath').value;if(!path)return;
 await fetch('/api/source/add',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({path})});
 document.getElementById('srcpath').value='';poll();
}
async function delSrc(id){await fetch('/api/source/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id})});poll();}

async function browse(){
 const r=await (await fetch('/api/browse',{method:'POST'})).json();
 if(r.path)document.getElementById('newpath').value=r.path;
}
async function clearAll(){
 if(confirm('Clear ALL rules and images for a fresh start? (your saved pieces will be removed)')){
  await fetch('/api/clear',{method:'POST'});location.reload();
 }
}
async function addImg(){
 const path=document.getElementById('newpath').value,label=document.getElementById('newlabel').value;
 if(!path)return;
 await fetch('/api/image/add',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({path,label})});
 document.getElementById('newpath').value='';document.getElementById('newlabel').value='';poll();
}
async function start(id){await fetch('/api/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id})});poll();}
async function stop(id){await fetch('/api/stop',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id})});}
async function reset(id){if(confirm('Clear the tried list for this image?')){await fetch('/api/image/reset',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id})});poll();}}
async function del(id){if(confirm('Remove this image from the list?')){await fetch('/api/image/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id})});poll();}}

init();setInterval(poll,1500);
</script>
</body></html>"""


class Server(ThreadingHTTPServer):
    allow_reuse_address = True


def main():
    srv = None
    port = PORT
    for port in range(PORT, PORT + 20):   # if the port is busy, pick the next free one
        try:
            srv = Server(("127.0.0.1", port), H)
            break
        except OSError:
            continue
    if srv is None:
        print("Could not find a free port between %d and %d." % (PORT, PORT + 19))
        print("An old copy may still be running. Stop it with:  pkill -f disk_unlocker.py")
        sys.exit(1)
    url = "http://127.0.0.1:%d" % port
    print("=" * 52)
    print("  Disk Unlocker is running.")
    print("  Open this in your browser:  " + url)
    print("  Press Ctrl+C here to stop.")
    print("=" * 52)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")


if __name__ == "__main__":
    main()
