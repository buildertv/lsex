"""
Server quản lý bản quyền nhiều file Excel VBA (Flask + SQLite).

- Nhiều "mã file" (product): myapp, v255, v405, vbuildertv... mỗi mã có giá tháng/năm riêng (thêm trong /admin)
- Mỗi tài khoản + mỗi mã file chỉ có 1 phiên hoạt động: đăng nhập máy mới => máy cũ bị thu hồi,
  lần kiểm tra (heartbeat) kế tiếp của máy cũ sẽ nhận 401 và Excel tự thoát
- Thanh toán QR (VietQR + webhook SePay) tự cộng ngày

Biến môi trường: xem .env.example
"""
import os, re, secrets, sqlite3, string, time, hashlib
from functools import wraps
from urllib.parse import urlparse
from flask import Flask, request, jsonify, Response, g, render_template_string, redirect

env = os.getenv
ADMIN_USER = env("ADMIN_USER", "admin")
ADMIN_PASS = env("ADMIN_PASS", "")
SEPAY_API_KEY = env("SEPAY_API_KEY", "")
BANK_ACC = env("BANK_ACC", "")
BANK_BIN = env("BANK_BIN", "970418")
QR_BASE = env("QR_BASE", "https://vietqr.hoangtuan.net/api/v1/vietqr-core/image")
ORDER_PREFIX = re.sub(r"[^A-Z0-9]", "", env("ORDER_PREFIX", "XL").upper()) or "XL"
PUBLIC_URL = env("PUBLIC_URL", "").rstrip("/")
HEARTBEAT_MIN = max(1, min(30, int(env("HEARTBEAT_MIN", "3"))))
DB_PATH = env("DB_PATH", "/data/license.db")
PLAN_DAYS = {"month": 30, "year": 365}
PLAN_LABEL = {"month": "1 tháng", "year": "1 năm"}
DAY = 86400
VN_OFFSET = 7 * 3600  # hiển thị giờ Việt Nam, không cần tzdata

app = Flask(__name__)
app.json.ensure_ascii = False


# ---------------- DB ----------------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=15)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()


def init_db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=15)
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS products(code TEXT PRIMARY KEY, name TEXT DEFAULT '',
        price_month INTEGER DEFAULT 0, price_year INTEGER DEFAULT 0, trial_days INTEGER DEFAULT 0,
        active INTEGER DEFAULT 1, created INTEGER);
    CREATE TABLE IF NOT EXISTS users(phone TEXT PRIMARY KEY, pw TEXT, locked INTEGER DEFAULT 0, created INTEGER);
    CREATE TABLE IF NOT EXISTS licenses(phone TEXT, product TEXT, expires INTEGER DEFAULT 0, PRIMARY KEY(phone, product));
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, phone TEXT, product TEXT, device_id TEXT,
        device_name TEXT, ip TEXT, created INTEGER, last_seen INTEGER, revoked INTEGER DEFAULT 0, reason TEXT);
    CREATE INDEX IF NOT EXISTS ix_sess ON sessions(phone, product, revoked);
    CREATE TABLE IF NOT EXISTS orders(code TEXT PRIMARY KEY, phone TEXT, product TEXT, plan TEXT, amount INTEGER,
        status TEXT DEFAULT 'pending', created INTEGER, paid_at INTEGER, tx_id TEXT UNIQUE);
    """)
    c.execute("INSERT OR IGNORE INTO products(code,name,price_month,price_year,trial_days,active,created) "
              "VALUES('myapp','MyApp',20000,200000,0,1,?)", (int(time.time()),))
    c.commit()
    c.close()


init_db()


# ---------------- helpers ----------------
def err(msg, code=400, **extra):
    return jsonify(error=msg, **extra), code


def fmt(ts):
    return time.strftime("%d/%m/%Y %H:%M", time.gmtime(ts + VN_OFFSET)) if ts else "-"


def client_ip():
    return (request.headers.get("X-Forwarded-For") or request.remote_addr or "").split(",")[0].strip()


def dev_hash(raw):
    return hashlib.sha256((raw or "").strip().encode()).hexdigest()[:32]


def num(x, default=0):
    try:
        return int(float(x))
    except (TypeError, ValueError):
        return default


def get_product(code):
    return db().execute("SELECT * FROM products WHERE code=?", ((code or "").strip().lower(),)).fetchone()


def license_expires(phone, p):
    r = db().execute("SELECT expires FROM licenses WHERE phone=? AND product=?", (phone, p["code"])).fetchone()
    if r:
        return r["expires"]
    exp = int(time.time()) + p["trial_days"] * DAY  # lần đầu dùng file này: tặng ngày dùng thử (nếu có)
    db().execute("INSERT OR IGNORE INTO licenses(phone,product,expires) VALUES(?,?,?)", (phone, p["code"], exp))
    db().commit()
    return exp


def extend(phone, product, days):
    """Cộng ngày (không commit)."""
    db().execute("INSERT OR IGNORE INTO licenses(phone,product,expires) VALUES(?,?,0)", (phone, product))
    r = db().execute("SELECT expires FROM licenses WHERE phone=? AND product=?", (phone, product)).fetchone()
    base = max(int(time.time()), r["expires"])
    db().execute("UPDATE licenses SET expires=? WHERE phone=? AND product=?",
                 (base + int(float(days) * DAY), phone, product))


def license_view(phone, p):
    exp = license_expires(phone, p)
    left = max(0, exp - time.time())
    return dict(phone=phone, product=p["code"], product_name=p["name"], expires=exp, expires_text=fmt(exp),
                days_left=round(left / DAY, 2), active=left > 0, price_month=p["price_month"],
                price_year=p["price_year"], interval=HEARTBEAT_MIN)


def revoke(phone, product=None, reason="admin"):
    if product and product != "*":
        db().execute("UPDATE sessions SET revoked=1, reason=? WHERE phone=? AND product=? AND revoked=0",
                     (reason, phone, product))
    else:
        db().execute("UPDATE sessions SET revoked=1, reason=? WHERE phone=? AND revoked=0", (reason, phone))


def new_session(phone, product, dev, dname):
    """Mỗi (tài khoản, mã file) chỉ 1 phiên: máy mới đăng nhập => thu hồi phiên máy cũ.
    Cùng một máy mở 2 bản file thì dùng chung phiên (không tự đá nhau)."""
    now = int(time.time())
    for s in db().execute("SELECT * FROM sessions WHERE phone=? AND product=? AND revoked=0", (phone, product)):
        if s["device_id"] == dev:
            db().execute("UPDATE sessions SET last_seen=?, ip=?, device_name=? WHERE token=?",
                         (now, client_ip(), dname, s["token"]))
            db().commit()
            return s["token"]
    revoke(phone, product, "other_device")
    db().execute("DELETE FROM sessions WHERE revoked=1 AND COALESCE(last_seen,created)<?", (now - 30 * DAY,))
    tok = secrets.token_hex(24)
    db().execute("INSERT INTO sessions(token,phone,product,device_id,device_name,ip,created,last_seen) "
                 "VALUES(?,?,?,?,?,?,?,?)", (tok, phone, product, dev, dname, client_ip(), now, now))
    db().commit()
    return tok


_fails = {}


def throttled(key):
    now = time.time()
    _fails[key] = [t for t in _fails.get(key, []) if now - t < 600]
    return len(_fails[key]) >= 8


def note_fail(key):
    _fails.setdefault(key, []).append(time.time())


def auth(f):
    @wraps(f)
    def w(*a, **k):
        tok = request.headers.get("Authorization", "").replace("Bearer ", "").strip()
        s = db().execute("SELECT * FROM sessions WHERE token=?", (tok,)).fetchone() if tok else None
        if not s:
            return err("Phien dang nhap khong hop le, hay dang nhap lai", 401, reason="invalid")
        if s["revoked"]:
            msgs = {
                "other_device": "Tai khoan nay vua duoc dang nhap tren thiet bi khac, nen file tren may nay se thoat.",
                "admin": "Phien dang nhap da bi quan tri vien thu hoi. Vui long dang nhap lai.",
            }
            return err(msgs.get(s["reason"], "Phien dang nhap da het hieu luc"), 401, reason=s["reason"] or "revoked")
        if dev_hash(request.headers.get("X-Device-Id", "")) != s["device_id"]:
            return err("Phien dang nhap khong thuoc may nay, hay dang nhap lai", 401, reason="invalid")
        u = db().execute("SELECT * FROM users WHERE phone=?", (s["phone"],)).fetchone()
        if not u:
            return err("Tai khoan khong ton tai", 401, reason="invalid")
        if u["locked"]:
            return err("Tai khoan da bi khoa", 403, reason="locked")
        p = get_product(s["product"])
        if not p or not p["active"]:
            return err("File nay da ngung ho tro", 403, reason="product_off")
        db().execute("UPDATE sessions SET last_seen=?, ip=? WHERE token=?", (int(time.time()), client_ip(), tok))
        db().commit()
        g.user, g.sess, g.prod = u, s, p
        return f(*a, **k)
    return w


# ---------------- API cho client (VBA) - thong bao khong dau ----------------
@app.post("/api/register")
def register():
    d = request.get_json(force=True, silent=True) or {}
    phone, pw = (d.get("phone") or "").strip(), d.get("password") or ""
    if not re.fullmatch(r"0\d{9,10}", phone):
        return err("So dien thoai khong hop le")
    if len(pw) < 6:
        return err("Mat khau toi thieu 6 ky tu")
    if db().execute("SELECT 1 FROM users WHERE phone=?", (phone,)).fetchone():
        return err("So dien thoai da dang ky")
    db().execute("INSERT INTO users(phone,pw,created) VALUES(?,?,?)", (phone, generate_password_hash(pw), int(time.time())))
    db().commit()
    return jsonify(ok=True)


@app.post("/api/login")
def login():
    d = request.get_json(force=True, silent=True) or {}
    phone = (d.get("phone") or "").strip()
    key = f"{client_ip()}|{phone}"
    if throttled(key):
        return err("Dang nhap sai qua nhieu lan, hay thu lai sau 10 phut", 429)
    p = get_product(d.get("product"))
    if not p or not p["active"]:
        return err("Ma file khong hop le hoac da ngung ho tro")
    u = db().execute("SELECT * FROM users WHERE phone=?", (phone,)).fetchone()
    if not u or not check_password_hash(u["pw"], d.get("password") or ""):
        note_fail(key)
        return err("Sai so dien thoai hoac mat khau", 401)
    if u["locked"]:
        return err("Tai khoan da bi khoa", 403)
    raw = (d.get("device_id") or "").strip()
    if len(raw) < 8:
        return err("Thieu ma thiet bi")
    dname = (d.get("device_name") or "?").strip()[:60]
    tok = new_session(phone, p["code"], dev_hash(raw), dname)
    return jsonify(token=tok, **license_view(phone, p))


@app.get("/api/status")
@auth
def status():  # heartbeat: client goi moi 3-5 phut
    return jsonify(**license_view(g.user["phone"], g.prod))


@app.post("/api/bye")
@auth
def bye():  # client dong file: danh dau offline (khong thu hoi token)
    db().execute("UPDATE sessions SET last_seen=0 WHERE token=?", (g.sess["token"],))
    db().commit()
    return jsonify(ok=True)


@app.post("/api/change_password")
@auth
def change_password():
    d = request.get_json(force=True, silent=True) or {}
    if not check_password_hash(g.user["pw"], d.get("old") or ""):
        return err("Mat khau cu khong dung")
    if len(d.get("new") or "") < 6:
        return err("Mat khau moi toi thieu 6 ky tu")
    db().execute("UPDATE users SET pw=? WHERE phone=?", (generate_password_hash(d["new"]), g.user["phone"]))
    db().commit()
    return jsonify(ok=True)


def qr_url(code, amount):
    return f"{QR_BASE}?bankBin={BANK_BIN}&accountNo={BANK_ACC}&amount={amount}&description={code}"


@app.post("/api/order")
@auth
def create_order():
    plan = ((request.get_json(force=True, silent=True) or {}).get("plan") or "")
    if plan not in PLAN_DAYS:
        return err("Goi khong hop le")
    amount = g.prod["price_month"] if plan == "month" else g.prod["price_year"]
    if amount <= 0:
        return err("Goi nay chua mo ban")
    code = ORDER_PREFIX + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(8))
    db().execute("INSERT INTO orders(code,phone,product,plan,amount,created) VALUES(?,?,?,?,?,?)",
                 (code, g.user["phone"], g.prod["code"], plan, amount, int(time.time())))
    db().commit()
    base = PUBLIC_URL or request.url_root.rstrip("/")
    return jsonify(code=code, amount=amount, pay_url=f"{base}/pay/{code}", qr_url=qr_url(code, amount))


@app.get("/api/order/<code>")
@auth
def order_status(code):
    o = db().execute("SELECT * FROM orders WHERE code=? AND phone=?", (code, g.user["phone"])).fetchone()
    if not o:
        return err("Khong co don hang", 404)
    return jsonify(order_status=o["status"], status=o["status"], **{k: v for k, v in license_view(g.user["phone"], g.prod).items()})


# ---------------- Trang thanh toan (mo tren trinh duyet / dien thoai) ----------------
PAY = """<!doctype html><html lang=vi><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>Thanh toán gia hạn</title>
<style>body{font:16px system-ui,sans-serif;text-align:center;margin:0;padding:14px;background:#f5f6f8;color:#1f2933}
.box{max-width:380px;margin:auto;background:#fff;padding:18px;border-radius:12px;box-shadow:0 1px 6px #0002}
img{width:100%;max-width:300px}b{font-size:18px}.s{color:#667;font-size:14px}#st{margin-top:12px;font-weight:600}</style>
<div class=box><h3>Gia hạn {{name}} · {{plan}}</h3>
<img src="{{qr}}" alt="QR">
<p>Số tiền: <b>{{amount}}đ</b><br>Nội dung CK: <b>{{code}}</b></p>
<p class=s>Quét QR bằng app ngân hàng, giữ nguyên số tiền và nội dung. Hệ thống tự cộng ngày sau khi nhận tiền.</p>
<div id=st>⏳ Đang chờ thanh toán…</div></div>
<script>
var t=setInterval(function(){fetch('/pay/{{code}}/status').then(r=>r.json()).then(j=>{
 if(j.status==='paid'){document.getElementById('st').textContent='✅ Thanh toán thành công! Quay lại Excel để tiếp tục.';clearInterval(t);}
}).catch(function(){});},3000);
</script></html>"""


@app.get("/pay/<code>")
def pay_page(code):
    o = db().execute("SELECT * FROM orders WHERE code=?", (code,)).fetchone()
    if not o:
        return Response("Không tìm thấy đơn hàng", 404)
    p = get_product(o["product"])
    return render_template_string(PAY, name=(p["name"] or p["code"]) if p else o["product"],
                                  plan=PLAN_LABEL.get(o["plan"], o["plan"]), qr=qr_url(o["code"], o["amount"]),
                                  amount=f"{o['amount']:,}", code=o["code"])


@app.get("/pay/<code>/status")
def pay_status(code):
    o = db().execute("SELECT status FROM orders WHERE code=?", (code,)).fetchone()
    return jsonify(status=o["status"] if o else "none")


# ---------------- Webhook SePay ----------------
@app.post("/webhook/sepay")
def sepay_webhook():
    got = request.headers.get("Authorization", "")
    if not SEPAY_API_KEY or not secrets.compare_digest(got.encode(), f"Apikey {SEPAY_API_KEY}".encode()):
        return jsonify(success=False), 401
    d = request.get_json(force=True, silent=True) or {}
    if d.get("transferType") != "in":
        return jsonify(success=True)
    tx_id = str(d.get("id"))
    text = re.sub(r"[^A-Z0-9]", "", f"{d.get('content', '')}{d.get('code', '') or ''}".upper())
    amount = int(d.get("transferAmount") or 0)
    pend = db().execute("SELECT * FROM orders WHERE status='pending' AND created>?",
                        (int(time.time()) - 3 * DAY,)).fetchall()
    for o in pend:
        if o["code"] in text and amount >= o["amount"]:
            try:
                cur = db().execute("UPDATE orders SET status='paid', paid_at=?, tx_id=? WHERE code=? AND status='pending'",
                                   (int(time.time()), tx_id, o["code"]))
                if cur.rowcount:
                    extend(o["phone"], o["product"], PLAN_DAYS[o["plan"]])
                db().commit()
            except sqlite3.IntegrityError:  # giao dịch đã xử lý
                db().rollback()
            break
    return jsonify(success=True)


# ---------------- Admin web UI (Basic Auth => trình duyệt tự hiện cửa sổ đăng nhập) ----------------
from werkzeug.security import generate_password_hash, check_password_hash  # noqa: E402


@app.before_request
def csrf_guard():
    if request.method == "POST" and request.path.startswith("/admin"):
        o = request.headers.get("Origin") or request.headers.get("Referer")
        if o and urlparse(o).netloc != request.host:
            return Response("Forbidden", 403)


def admin(f):
    @wraps(f)
    def w(*a, **k):
        if not ADMIN_PASS:
            return Response("Chưa cấu hình ADMIN_PASS trong .env", 503)
        au = request.authorization
        if not au or not (secrets.compare_digest((au.username or "").encode(), ADMIN_USER.encode())
                          and secrets.compare_digest((au.password or "").encode(), ADMIN_PASS.encode())):
            return Response("Cần đăng nhập", 401, {"WWW-Authenticate": 'Basic realm="Quan ly ban quyen"'})
        return f(*a, **k)
    return w


PAGE = """<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Quản lý bản quyền</title>
<style>
:root {
  --bg: #f1f5f9;
  --surface: #ffffff;
  --surface-alt: #f8fafc;
  --text: #0f172a;
  --muted: #64748b;
  --border: #e2e8f0;
  --primary: #2563eb;
  --primary-hover: #1d4ed8;
  --danger: #dc2626;
  --danger-hover: #b91c1c;
  --secondary: #475569;
  --secondary-hover: #334155;
  --success-bg: #dcfce7;
  --success-fg: #166534;
  --danger-bg: #fee2e2;
  --danger-fg: #991b1b;
  --warn-bg: #fef3c7;
  --warn-fg: #92400e;
  --radius: 12px;
  --shadow: 0 1px 3px rgba(15, 23, 42, .06), 0 1px 2px rgba(15, 23, 42, .04);
}

* { box-sizing: border-box; }
html { scroll-behavior: smooth; }

body {
  font: 14.5px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  margin: 0;
  background: var(--bg);
  color: var(--text);
  -webkit-font-smoothing: antialiased;
}

header {
  background: #0f172a;
  color: #fff;
  padding: 12px 16px;
  position: sticky;
  top: 0;
  z-index: 20;
  border-bottom: 1px solid rgba(255, 255, 255, .08);
}

.header-inner {
  max-width: 1120px;
  margin: 0 auto;
  display: flex;
  gap: 12px;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
}

.brand {
  font-weight: 700;
  font-size: 16px;
  letter-spacing: -.01em;
  display: flex;
  align-items: center;
  gap: 8px;
}

nav {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
}

nav a {
  color: #cbd5e1;
  text-decoration: none;
  font-size: 13.5px;
  font-weight: 500;
  padding: 6px 12px;
  border-radius: 8px;
  transition: background .15s, color .15s;
}

nav a:hover, nav a:focus-visible {
  background: rgba(255, 255, 255, .12);
  color: #fff;
}

main {
  max-width: 1120px;
  margin: 0 auto;
  padding: 16px 14px 36px;
}

.stats {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 16px;
}

.stat {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 12px 14px;
  box-shadow: var(--shadow);
}

.stat-label { font-size: 12px; color: var(--muted); }
.stat-val { font-size: 20px; font-weight: 700; margin-top: 2px; }

section {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px;
  margin-bottom: 18px;
  box-shadow: var(--shadow);
  scroll-margin-top: 68px;
}

.sec-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 6px;
}

h2 {
  margin: 0;
  font-size: 17.5px;
  font-weight: 700;
  letter-spacing: -.01em;
}

.muted {
  color: var(--muted);
  font-size: 13px;
}

.hint {
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 8px 12px;
  color: var(--muted);
  font-size: 13px;
  margin: 8px 0 14px;
}

input, select, button {
  font: inherit;
  border-radius: 8px;
  min-height: 36px;
}

input, select {
  padding: 6px 10px;
  border: 1px solid #cbd5e1;
  background: #fff;
  color: var(--text);
  width: 100%;
  transition: border-color .15s, box-shadow .15s;
}

input:focus, select:focus {
  outline: none;
  border-color: var(--primary);
  box-shadow: 0 0 0 3px rgba(37, 99, 235, .14);
}

input[type="checkbox"] {
  width: 18px;
  height: 18px;
  min-height: 18px;
  accent-color: var(--primary);
  cursor: pointer;
  margin: 8px 0;
}

button {
  padding: 6px 13px;
  background: var(--primary);
  color: #fff;
  border: 0;
  font-weight: 600;
  font-size: 13.5px;
  cursor: pointer;
  white-space: nowrap;
  transition: background .15s, transform .05s;
}

button:hover { background: var(--primary-hover); }
button:active { transform: translateY(1px); }

button.r { background: var(--danger); }
button.r:hover { background: var(--danger-hover); }

button.g { background: var(--secondary); }
button.g:hover { background: var(--secondary-hover); }

.btn-group {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
  align-items: center;
}

/* Sản phẩm */
.prod-item {
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px;
  margin-bottom: 10px;
}

.prod-grid {
  display: grid;
  grid-template-columns: minmax(90px, .85fr) minmax(140px, 1.3fr) repeat(3, minmax(95px, 1fr)) auto auto;
  gap: 10px;
  align-items: end;
}

.prod-add {
  background: #eff6ff;
  border: 1px dashed #93c5fd;
  border-radius: 10px;
  padding: 12px;
  margin-top: 12px;
}

.prod-add-title {
  font-weight: 700;
  font-size: 14px;
  color: #1e40af;
  margin-bottom: 8px;
}

label.f {
  display: flex;
  flex-direction: column;
  font-size: 12px;
  font-weight: 500;
  color: var(--muted);
  gap: 4px;
}

.code-badge {
  display: inline-flex;
  align-items: center;
  min-height: 36px;
  padding: 6px 10px;
  background: #e2e8f0;
  color: #0f172a;
  border-radius: 8px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 13px;
  font-weight: 700;
  word-break: break-all;
}

/* Tìm kiếm & thêm user */
.toolbar {
  display: grid;
  grid-template-columns: minmax(220px, 1fr) minmax(320px, 2fr);
  gap: 10px;
  margin: 10px 0 14px;
}

.search-form {
  display: flex;
  gap: 8px;
  align-items: center;
}

.add-user-form {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
  align-items: center;
}

.add-user-form > * {
  flex: 1 1 120px;
}

.add-user-form button {
  flex: 0 0 auto;
}

/* Thẻ người dùng */
.card {
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px;
  margin: 12px 0;
  background: var(--surface);
}

.card-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 10px;
}

.user-title {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.phone {
  font-size: 16px;
  font-weight: 700;
}

.pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
}

.pill-ok { background: var(--success-bg); color: var(--success-fg); }
.pill-bad { background: var(--danger-bg); color: var(--danger-fg); }
.pill-wait { background: var(--warn-bg); color: var(--warn-fg); }

.user-actions {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
}

.action-box {
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 8px 10px;
  display: flex;
  gap: 6px;
  align-items: center;
  flex-wrap: wrap;
}

.action-box > input,
.action-box > select {
  flex: 1 1 110px;
  min-height: 34px;
}

.action-box > button {
  min-height: 34px;
  padding: 5px 11px;
  font-size: 13px;
}

/* Bảng */
.scroll {
  overflow-x: auto;
  border: 1px solid var(--border);
  border-radius: 8px;
}

table {
  width: 100%;
  border-collapse: collapse;
  background: #fff;
}

th {
  background: var(--surface-alt);
  color: var(--muted);
  font-size: 12px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: .03em;
}

td, th {
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  text-align: left;
  font-size: 13.5px;
  white-space: nowrap;
}

tbody tr:last-child td { border-bottom: 0; }
tbody tr:hover td { background: #f8fafc; }

.empty-state {
  text-align: center;
  padding: 24px 12px;
  color: var(--muted);
}

@media (max-width: 900px) {
  .prod-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .prod-grid .btn-group {
    grid-column: 1 / -1;
  }
  .toolbar {
    grid-template-columns: 1fr;
  }
  .user-actions {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 560px) {
  main { padding: 12px 10px 32px; }
  section { padding: 12px; }
  .stats { grid-template-columns: 1fr; gap: 8px; }
  .prod-grid { grid-template-columns: 1fr; }
  button { width: auto; }
  .btn-group button { flex: 1 1 auto; }
}
</style>
</head>
<body>
<header>
  <div class="header-inner">
    <div class="brand">🔐 Quản lý bản quyền</div>
    <nav>
      <a href="#sp">Sản phẩm</a>
      <a href="#nd">Người dùng</a>
      <a href="#gd">Giao dịch</a>
    </nav>
  </div>
</header>

<main>
  {% set opts %}{% for p in products %}<option>{{p.code}}</option>{% endfor %}{% endset %}

  <div class="stats">
    <div class="stat">
      <div class="stat-label">Sản phẩm / File</div>
      <div class="stat-val">{{products|length}}</div>
    </div>
    <div class="stat">
      <div class="stat-label">Người dùng</div>
      <div class="stat-val">{{users|length}}</div>
    </div>
    <div class="stat">
      <div class="stat-label">Giao dịch gần đây</div>
      <div class="stat-val">{{orders|length}}</div>
    </div>
  </div>

  <section id="sp">
    <div class="sec-head">
      <h2>Sản phẩm (mã file Excel)</h2>
    </div>
    <div class="hint">
      Giá <strong>0</strong> = chưa bán gói đó · <strong>Dùng thử</strong> = số ngày tặng khi user dùng file lần đầu · Bỏ chọn <strong>“Bật”</strong> để ngừng cho đăng nhập file đó.
    </div>

    {% for p in products %}
    <div class="prod-item">
      <form class="prod-grid" method="post" action="/admin/product_save">
        <input type="hidden" name="code" value="{{p.code}}">
        <label class="f">Mã
          <span class="code-badge">{{p.code}}</span>
        </label>
        <label class="f">Tên
          <input name="name" value="{{p.name}}">
        </label>
        <label class="f">Giá tháng (đ)
          <input name="price_month" type="number" min="0" value="{{p.price_month}}">
        </label>
        <label class="f">Giá năm (đ)
          <input name="price_year" type="number" min="0" value="{{p.price_year}}">
        </label>
        <label class="f">Dùng thử (ngày)
          <input name="trial_days" type="number" min="0" value="{{p.trial_days}}">
        </label>
        <label class="f">Bật
          <input type="checkbox" name="active" value="1" {{'checked' if p.active}}>
        </label>
        <div class="btn-group">
          <button type="submit">Lưu</button>
          <button type="submit" class="r" formaction="/admin/product_delete" onclick="return confirm('Xóa {{p.code}}?')">Xóa</button>
        </div>
      </form>
    </div>
    {% else %}
    <div class="empty-state">Chưa có sản phẩm nào. Thêm sản phẩm mới bên dưới.</div>
    {% endfor %}

    <div class="prod-add">
      <div class="prod-add-title">+ Thêm sản phẩm mới</div>
      <form class="prod-grid" method="post" action="/admin/product_save">
        <label class="f">Mã (a-z 0-9 _ -)
          <input name="code" required placeholder="vd: bao_cao_01">
        </label>
        <label class="f">Tên
          <input name="name" placeholder="Tên hiển thị">
        </label>
        <label class="f">Giá tháng (đ)
          <input name="price_month" type="number" min="0" value="20000">
        </label>
        <label class="f">Giá năm (đ)
          <input name="price_year" type="number" min="0" value="200000">
        </label>
        <label class="f">Dùng thử (ngày)
          <input name="trial_days" type="number" min="0" value="0">
        </label>
        <label class="f">Bật
          <input type="checkbox" name="active" value="1" checked>
        </label>
        <div class="btn-group">
          <button type="submit">Thêm</button>
        </div>
      </form>
    </div>
  </section>

  <section id="nd">
    <div class="sec-head">
      <h2>Người dùng ({{users|length}})</h2>
    </div>

    <div class="toolbar">
      <form class="search-form" method="get" action="/admin#nd">
        <input name="q" value="{{q}}" placeholder="Tìm theo SĐT...">
        <button type="submit" class="g">Tìm</button>
      </form>

      <form class="add-user-form" method="post" action="/admin/add">
        <input name="phone" placeholder="SĐT" required>
        <input name="password" placeholder="Mật khẩu" required>
        <select name="product">
          <option value="">(không cấp ngày)</option>
          {{opts|safe}}
        </select>
        <input name="days" type="number" step="any" value="0" title="Số ngày" placeholder="Ngày">
        <button type="submit">Thêm user</button>
      </form>
    </div>

    {% for u in users %}
    <div class="card">
      <div class="card-top">
        <div class="user-title">
          <span class="phone">{{u.phone}}</span>
          {% if u.locked %}
            <span class="pill pill-bad">● ĐANG KHÓA</span>
          {% else %}
            <span class="pill pill-ok">● Hoạt động</span>
          {% endif %}
        </div>
        <span class="muted">Tạo lúc: {{u.created}}</span>
      </div>

      <div class="scroll">
        <table>
          <thead>
            <tr>
              <th>File</th>
              <th>Hết hạn</th>
              <th>Còn lại</th>
              <th>Thiết bị đang đăng nhập</th>
            </tr>
          </thead>
          <tbody>
            {% for l in u.lic %}
            <tr>
              <td><strong>{{l.product}}</strong></td>
              <td>{{l.exp}}</td>
              <td>{{l.left}} ngày</td>
              <td>{{'🟢' if l.on else '⚪'}} {{l.dev}}</td>
            </tr>
            {% else %}
            <tr>
              <td colspan="4" class="muted">Chưa dùng file nào</td>
            </tr>
            {% endfor %}
          </tbody>
        </table>
      </div>

      <div class="user-actions">
        <form class="action-box" method="post" action="/admin/extend">
          <input type="hidden" name="phone" value="{{u.phone}}">
          <select name="product">{{opts|safe}}</select>
          <input name="days" type="number" step="any" value="30" title="Số ngày cộng">
          <button type="submit">Cộng ngày</button>
        </form>

        <form class="action-box" method="post" action="/admin/kick">
          <input type="hidden" name="phone" value="{{u.phone}}">
          <select name="product">
            <option value="*">Tất cả file</option>
            {{opts|safe}}
          </select>
          <button type="submit" class="g">Đăng xuất thiết bị</button>
        </form>

        <form class="action-box" method="post" action="/admin/reset">
          <input type="hidden" name="phone" value="{{u.phone}}">
          <input name="password" placeholder="Mật khẩu mới">
          <button type="submit" class="g">Đặt lại MK</button>
        </form>

        <form class="action-box" method="post" action="/admin/lock">
          <input type="hidden" name="phone" value="{{u.phone}}">
          <button type="submit" class="g">{{'Mở khóa' if u.locked else 'Khóa tài khoản'}}</button>
          <button type="submit" class="r" formaction="/admin/delete" onclick="return confirm('Xóa {{u.phone}}?')">Xóa user</button>
        </form>
      </div>
    </div>
    {% else %}
    <div class="empty-state">Không tìm thấy người dùng nào phù hợp.</div>
    {% endfor %}
  </section>

  <section id="gd">
    <div class="sec-head">
      <h2>Giao dịch gần đây</h2>
    </div>
    <div class="scroll">
      <table>
        <thead>
          <tr>
            <th>Mã</th>
            <th>SĐT</th>
            <th>File</th>
            <th>Gói</th>
            <th>Số tiền</th>
            <th>Trạng thái</th>
            <th>Tạo lúc</th>
            <th>Thanh toán lúc</th>
          </tr>
        </thead>
        <tbody>
          {% for o in orders %}
          <tr>
            <td><strong>{{o.code}}</strong></td>
            <td>{{o.phone}}</td>
            <td>{{o.product}}</td>
            <td>{{o.plan}}</td>
            <td>{{'{:,}'.format(o.amount)}}đ</td>
            <td>
              {% if o.status == 'paid' %}
                <span class="pill pill-ok">✅ đã trả</span>
              {% else %}
                <span class="pill pill-wait">chờ</span>
              {% endif %}
            </td>
            <td>{{o.c}}</td>
            <td>{{o.p}}</td>
          </tr>
          {% else %}
          <tr>
            <td colspan="8" class="muted">Chưa có giao dịch nào</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </section>
</main>
</body>
</html>"""


@app.get("/admin")
@admin
def admin_home():
    q = (request.args.get("q") or "").strip()
    now = time.time()
    products = db().execute("SELECT * FROM products ORDER BY code").fetchall()
    sess = {(s["phone"], s["product"]): s for s in db().execute("SELECT * FROM sessions WHERE revoked=0")}
    lic = {}
    for l in db().execute("SELECT * FROM licenses"):
        lic.setdefault(l["phone"], []).append(l)
    users = []
    for u in db().execute("SELECT * FROM users WHERE phone LIKE ? ORDER BY created DESC LIMIT 200", (f"%{q}%",)):
        ls = []
        for l in sorted(lic.get(u["phone"], []), key=lambda x: x["product"]):
            s = sess.get((u["phone"], l["product"]))
            dev, on = "-", False
            if s:
                on = now - (s["last_seen"] or 0) < HEARTBEAT_MIN * 120 + 30
                dev = f'{s["device_name"]} · {s["ip"]} · {fmt(s["last_seen"])}'
            ls.append(dict(product=l["product"], exp=fmt(l["expires"]),
                           left=round(max(0, l["expires"] - now) / DAY, 1), dev=dev, on=on))
        users.append(dict(phone=u["phone"], locked=u["locked"], created=fmt(u["created"]), lic=ls))
    orders = [dict(o, c=fmt(o["created"]), p=fmt(o["paid_at"]))
              for o in db().execute("SELECT * FROM orders ORDER BY created DESC LIMIT 50")]
    return render_template_string(PAGE, products=products, users=users, orders=orders, q=q)


@app.post("/admin/<act>")
@admin
def admin_action(act):
    f = request.form
    phone = f.get("phone", "").strip()
    prod = f.get("product", "").strip().lower()
    if act == "product_save":
        code = re.sub(r"[^a-z0-9_-]", "", f.get("code", "").strip().lower())[:32]
        if code:
            db().execute("""INSERT INTO products(code,name,price_month,price_year,trial_days,active,created)
                VALUES(?,?,?,?,?,?,?) ON CONFLICT(code) DO UPDATE SET name=excluded.name,
                price_month=excluded.price_month, price_year=excluded.price_year,
                trial_days=excluded.trial_days, active=excluded.active""",
                         (code, f.get("name", "").strip()[:60], max(0, num(f.get("price_month"))),
                          max(0, num(f.get("price_year"))), max(0, num(f.get("trial_days"))),
                          1 if f.get("active") else 0, int(time.time())))
    elif act == "product_delete":
        code = f.get("code", "").strip().lower()
        if not db().execute("SELECT 1 FROM licenses WHERE product=?", (code,)).fetchone():
            db().execute("DELETE FROM products WHERE code=?", (code,))  # đã có user dùng thì chỉ cho tắt "Bật"
    elif act == "add" and re.fullmatch(r"0\d{9,10}", phone) and len(f.get("password", "")) >= 6:
        try:
            db().execute("INSERT INTO users(phone,pw,created) VALUES(?,?,?)",
                         (phone, generate_password_hash(f["password"]), int(time.time())))
            if get_product(prod) and float(f.get("days") or 0):
                extend(phone, prod, float(f.get("days")))
        except sqlite3.IntegrityError:
            pass
    elif act == "extend" and get_product(prod) and db().execute("SELECT 1 FROM users WHERE phone=?", (phone,)).fetchone():
        extend(phone, prod, float(f.get("days") or 0))
    elif act == "reset" and len(f.get("password", "")) >= 6:
        db().execute("UPDATE users SET pw=? WHERE phone=?", (generate_password_hash(f["password"]), phone))
        revoke(phone)
    elif act == "lock":
        db().execute("UPDATE users SET locked=1-locked WHERE phone=?", (phone,))
        revoke(phone)
    elif act == "delete":
        db().execute("DELETE FROM users WHERE phone=?", (phone,))
        db().execute("DELETE FROM licenses WHERE phone=?", (phone,))
        db().execute("DELETE FROM sessions WHERE phone=?", (phone,))
    elif act == "kick":
        revoke(phone, prod or "*")
    db().commit()
    return redirect("/admin" + ("#sp" if act.startswith("product") else "#nd"))


if __name__ == "__main__":
    app.run("0.0.0.0", 8000)
