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
<meta name="color-scheme" content="light dark">
<title>Quản lý bản quyền</title>
<style>
:root {
  --bg: #f4f6f8; --surface: #fff; --alt: #f8fafb; --text: #14202b; --muted: #627282;
  --border: #e1e6eb; --accent: #0f766e; --accent-h: #115e59; --accent-soft: #e6f4f2;
  --danger: #c62828; --danger-h: #a31f1f; --neutral: #4b5b6b; --neutral-h: #36434f;
  --ok-bg: #dcf5e4; --ok-fg: #14602f; --bad-bg: #fde4e4; --bad-fg: #8f1d1d; --warn-bg: #fdf0cc; --warn-fg: #7a4a06;
  --r: 10px;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0e141a; --surface: #161e26; --alt: #1b252f; --text: #e6edf3; --muted: #92a3b3;
    --border: #28343f; --accent: #2bb3a6; --accent-h: #4fcabe; --accent-soft: #14312f;
    --danger: #e05252; --danger-h: #f06a6a; --neutral: #5d7183; --neutral-h: #73889b;
    --ok-bg: #12301d; --ok-fg: #7fdca0; --bad-bg: #3a1818; --bad-fg: #f59a9a; --warn-bg: #3a2c0c; --warn-fg: #f2c66b;
  }
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; scroll-padding-top: 64px; }
body { margin: 0; background: var(--bg); color: var(--text); -webkit-font-smoothing: antialiased;
  font: 14.5px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; font-variant-numeric: tabular-nums; }

header { position: sticky; top: 0; z-index: 20; background: var(--surface); border-bottom: 1px solid var(--border); }
.bar { max-width: 1120px; margin: 0 auto; padding: 10px 14px; display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.brand { font-weight: 700; font-size: 16px; }
nav { display: flex; gap: 4px; }
nav a { color: var(--muted); text-decoration: none; font-weight: 600; font-size: 13.5px; padding: 6px 12px; border-radius: 8px; }
nav a:hover, nav a.on { background: var(--accent-soft); color: var(--accent); }

main { max-width: 1120px; margin: 0 auto; padding: 16px 14px 40px; }
.stats { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 14px; }
.stat { flex: 1 1 140px; background: var(--surface); border: 1px solid var(--border); border-radius: var(--r); padding: 10px 14px; display: flex; align-items: baseline; justify-content: space-between; gap: 8px; }
.stat b { font-size: 22px; }
.stat span { color: var(--muted); font-size: 13px; }

section { background: var(--surface); border: 1px solid var(--border); border-radius: var(--r); padding: 16px; margin-bottom: 16px; }
.sec-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
h2 { margin: 0; font-size: 17px; }
.muted { color: var(--muted); font-size: 13px; }
.hint { background: var(--alt); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; color: var(--muted); font-size: 13px; margin: 6px 0 12px; }

input, select, button { font: inherit; border-radius: 8px; min-height: 36px; }
input, select { width: 100%; padding: 6px 10px; border: 1px solid var(--border); background: var(--surface); color: var(--text); }
input:focus-visible, select:focus-visible, button:focus-visible, summary:focus-visible, a:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
input[type=checkbox] { width: 18px; height: 18px; min-height: 18px; margin: 8px 0; accent-color: var(--accent); cursor: pointer; }
button { padding: 6px 13px; border: 0; background: var(--accent); color: #fff; font-weight: 600; font-size: 13.5px; cursor: pointer; white-space: nowrap; }
button:hover { background: var(--accent-h); }
button.r { background: var(--danger); } button.r:hover { background: var(--danger-h); }
button.g { background: var(--neutral); } button.g:hover { background: var(--neutral-h); }
button.ghost { background: transparent; color: var(--accent); border: 1px solid var(--border); }
button.ghost:hover { background: var(--accent-soft); }
.btn-group { display: flex; gap: 6px; align-items: center; }

label.f { display: flex; flex-direction: column; gap: 4px; font-size: 12px; font-weight: 500; color: var(--muted); }
.code-badge { display: inline-flex; align-items: center; min-height: 36px; padding: 6px 10px; border-radius: 8px; background: var(--accent-soft); color: var(--accent);
  font: 700 13px ui-monospace, Menlo, monospace; word-break: break-all; }

/* Sản phẩm */
.prod-grid,
.prod-head {
    display: grid;
    gap: 10px;
    grid-template-columns:
        minmax(80px, .7fr)
        minmax(200px, 3fr)
        minmax(105px, 1fr)
        minmax(105px, 1fr)
        minmax(105px, 1fr)
        44px
        130px;
}

.prod-grid {
    align-items: center;
}

.prod-grid input:not([type=checkbox]),
.prod-grid .code-badge,
.prod-grid button {
    font-size: 13px;
}

.prod-grid input[type=number] {
    padding-left: 8px;
    padding-right: 6px;
}

.prod-head {
    font-size: 12px;
    font-weight: 600;
    color: var(--muted);
    padding: 0 12px 8px;
    border-bottom: 1px solid var(--border);
    align-items: center;
}

.prod-head > div {
    padding-left: 2px;
}

.prod-item {
    padding: 8px 12px;
    border-bottom: 1px solid var(--border);
}

.prod-item .c {
    display: flex;
    flex-direction: column;
    justify-content: center;
    min-width: 0;
}

.prod-item .c::before {
    content: attr(data-l);
    display: none;
    font-size: 12px;
    font-weight: 500;
    color: var(--muted);
    margin-bottom: 4px;
}

.prod-item .code-badge {
    align-self: flex-start;
}

.prod-item input[type=checkbox] {
    margin: 0;
}

.prod-add {
    margin-top: 14px;
    padding: 12px;
    border: 1px dashed var(--accent);
    border-radius: var(--r);
    background: var(--accent-soft);
}

.prod-add b {
    display: block;
    margin-bottom: 8px;
    color: var(--accent);
}

/* Tablet và điện thoại */
@media (max-width: 900px) {
    .prod-head {
        display: none;
    }

    .prod-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    .prod-item .c::before {
        display: block;
    }

    .prod-grid .btn-group {
        grid-column: 1 / -1;
    }
}

@media (max-width: 560px) {
    .prod-grid {
        grid-template-columns: 1fr;
    }
}


/* Người dùng */
.toolbar {
    display: grid;
    grid-template-columns: minmax(260px, 1fr) minmax(500px, 2fr);
    gap: 16px;
    margin: 12px 0 16px;
    align-items: center;
}

/* Tìm kiếm */
.search-form {
    display: flex;
    gap: 8px;
    align-items: center;
    width: 100%;
    min-width: 0;
}

.search-form input {
    flex: 1;
    min-width: 0;
    height: 38px;
}

.search-form button {
    flex: 0 0 76px;
    height: 38px;
}

/* Thêm người dùng */
.add-user-form {
    display: flex;
    gap: 8px;
    align-items: center;
    flex-wrap: nowrap;
    min-width: 0;
}

.add-user-form > * {
    flex: 1 1 0;
    min-width: 0;
}

.add-user-form button {
    flex: 0 0 auto;
    height: 38px;
}

/* Công cụ danh sách */
.list-tools {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 8px;
    flex-wrap: wrap;
}

.list-tools .btn-group button {
    min-height: 30px;
    font-size: 12.5px;
    padding: 3px 10px;
}

/* Tablet và màn hình nhỏ */
@media (max-width: 900px) {
    .toolbar {
        grid-template-columns: 1fr;
        gap: 12px;
    }

    .add-user-form {
        flex-wrap: wrap;
    }

    .add-user-form > * {
        flex: 1 1 140px;
    }
}

@media (max-width: 560px) {
    .search-form,
    .add-user-form {
        width: 100%;
    }

    .add-user-form > * {
        flex: 1 1 100%;
    }

    .search-form button,
    .add-user-form button {
        flex: 0 0 auto;
    }
}

details.card { border: 1px solid var(--border); border-radius: var(--r); margin-bottom: 8px; background: var(--surface); }
details.card[open] { border-color: var(--accent); }
summary { list-style: none; cursor: pointer; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding: 10px 14px; }
summary::-webkit-details-marker { display: none; }
summary::before { content: "▸"; color: var(--muted); transition: transform .15s; }
details[open] > summary::before { transform: rotate(90deg); }
.phone { font-size: 15.5px; font-weight: 700; }
.sum-meta { margin-left: auto; color: var(--muted); font-size: 13px; }
.card-body { padding: 0 14px 14px; }
.pill { display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; white-space: nowrap; }
.ok { background: var(--ok-bg); color: var(--ok-fg); } .bad { background: var(--bad-bg); color: var(--bad-fg); } .wait { background: var(--warn-bg); color: var(--warn-fg); }

.scroll { overflow-x: auto; border: 1px solid var(--border); border-radius: 8px; }
table { width: 100%; border-collapse: collapse; }
th { background: var(--alt); color: var(--muted); font-size: 12px; font-weight: 600; }
td, th { padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; font-size: 13.5px; white-space: nowrap; }
tbody tr:last-child td { border-bottom: 0; }
tbody tr:hover td { background: var(--alt); }
.num { text-align: right; }

.user-actions { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; margin-top: 12px; }
.action-box { display: flex; gap: 6px; align-items: center; flex-wrap: wrap; padding: 8px 10px; background: var(--alt); border: 1px solid var(--border); border-radius: 8px; }
.action-box > input, .action-box > select { flex: 1 1 110px; min-height: 34px; }
.action-box > button { min-height: 34px; font-size: 13px; padding: 5px 11px; }
.empty-state { text-align: center; padding: 24px 12px; color: var(--muted); }

@media (max-width: 900px) {
  .prod-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .prod-grid .btn-group { grid-column: 1 / -1; }
  .prod-head { display: none; }
  .prod-item .c::before { display: block; }
  .prod-item { padding: 12px 0; }
  .toolbar, .user-actions { grid-template-columns: 1fr; }
}
@media (max-width: 560px) {
  main { padding: 12px 10px 32px; } section { padding: 12px; }
  .prod-grid { grid-template-columns: 1fr; }
  .btn-group button { flex: 1 1 auto; }
  .sum-meta { margin-left: 0; width: 100%; }
}
@media (prefers-reduced-motion: reduce) { * { transition: none !important; scroll-behavior: auto !important; } }
</style>
</head>
<body>
<header>
  <div class="bar">
    <div class="brand">🔐 Quản lý bản quyền</div>
    <nav id="nav">
      <a href="#sp">Sản phẩm</a>
      <a href="#nd">Người dùng</a>
      <a href="#gd">Giao dịch</a>
    </nav>
  </div>
</header>

<main>
  {% set opts %}{% for p in products %}<option>{{p.code}}</option>{% endfor %}{% endset %}

  <div class="stats">
    <div class="stat"><span>Sản phẩm</span><b>{{products|length}}</b></div>
    <div class="stat"><span>Người dùng</span><b>{{users|length}}</b></div>
    <div class="stat"><span>Giao dịch gần đây</span><b>{{orders|length}}</b></div>
  </div>

  <section id="sp">
    <div class="sec-head"><h2>Sản phẩm (mã file Excel)</h2></div>
    <div class="hint">
      Giá <strong>0</strong> = chưa bán gói đó. <strong>Dùng thử</strong> = số ngày tặng khi user dùng file lần đầu. Bỏ chọn <strong>Bật</strong> để ngừng cho đăng nhập file đó.
    </div>

    {% if products %}
    <div class="prod-grid prod-head" aria-hidden="true">
      <div>Mã</div><div>Tên</div><div>Giá tháng (đ)</div><div>Giá năm (đ)</div><div>Dùng thử (ngày)</div><div>Bật</div><div></div>
    </div>
    {% endif %}
    {% for p in products %}
    <div class="prod-item">
      <form class="prod-grid" method="post" action="/admin/product_save">
        <input type="hidden" name="code" value="{{p.code}}">
        <div class="c" data-l="Mã"><span class="code-badge">{{p.code}}</span></div>
        <div class="c" data-l="Tên"><input name="name" value="{{p.name}}" aria-label="Tên"></div>
        <div class="c" data-l="Giá tháng (đ)"><input name="price_month" type="number" min="0" value="{{p.price_month}}" aria-label="Giá tháng"></div>
        <div class="c" data-l="Giá năm (đ)"><input name="price_year" type="number" min="0" value="{{p.price_year}}" aria-label="Giá năm"></div>
        <div class="c" data-l="Dùng thử (ngày)"><input name="trial_days" type="number" min="0" value="{{p.trial_days}}" aria-label="Dùng thử"></div>
        <div class="c" data-l="Bật"><input type="checkbox" name="active" value="1" {{'checked' if p.active}} aria-label="Bật"></div>
        <div class="btn-group">
          <button type="submit">Lưu</button>
          <button type="submit" class="r" formaction="/admin/product_delete" onclick="return confirm('Xóa {{p.code}}?')">Xóa</button>
        </div>
      </form>
    </div>
    {% else %}
    <div class="empty-state">Chưa có sản phẩm nào. Thêm sản phẩm đầu tiên ở khung bên dưới.</div>
    {% endfor %}

    <div class="prod-add">
      <b>Thêm sản phẩm mới</b>
      <form class="prod-grid" method="post" action="/admin/product_save">
        <label class="f">Mã (a-z 0-9 _ -) <input name="code" required pattern="[a-z0-9_\\-]+" placeholder="vd: bao_cao_01"></label>
        <label class="f">Tên <input name="name" placeholder="Tên hiển thị"></label>
        <label class="f">Giá tháng (đ) <input name="price_month" type="number" min="0" value="20000"></label>
        <label class="f">Giá năm (đ) <input name="price_year" type="number" min="0" value="200000"></label>
        <label class="f">Dùng thử (ngày) <input name="trial_days" type="number" min="0" value="0"></label>
        <label class="f">Bật <input type="checkbox" name="active" value="1" checked></label>
        <div class="btn-group"><button type="submit">Thêm</button></div>
      </form>
    </div>
  </section>

  <section id="nd">
    <div class="sec-head"><h2>Người dùng ({{users|length}})</h2></div>

    <div class="toolbar">
      <form class="search-form" method="get" action="/admin#nd">
        <input name="q" value="{{q}}" placeholder="Tìm theo SĐT..." type="search" aria-label="Tìm theo SĐT">
        <button type="submit" class="g">Tìm</button>
      </form>
      <form class="add-user-form" method="post" action="/admin/add">
        <input name="phone" placeholder="SĐT" required>
        <input name="password" placeholder="Mật khẩu" required>
        <select name="product" aria-label="Sản phẩm">
          <option value="">(không cấp ngày)</option>
          {{opts|safe}}
        </select>
        <input name="days" type="number" step="any" value="0" title="Số ngày" placeholder="Ngày">
        <button type="submit">Thêm user</button>
      </form>
    </div>

    {% if users %}
    <div class="list-tools">
      <input id="filter" placeholder="Lọc nhanh trong danh sách..." style="max-width:260px" aria-label="Lọc nhanh">
      <div class="btn-group">
        <button type="button" class="ghost" id="openAll">Mở hết</button>
        <button type="button" class="ghost" id="closeAll">Thu gọn</button>
      </div>
    </div>
    {% endif %}

    <div id="ulist">
    {% for u in users %}
    <details class="card" data-phone="{{u.phone}}" {{'open' if (q or users|length == 1)}}>
      <summary>
        <span class="phone">{{u.phone}}</span>
        {% if u.locked %}<span class="pill bad">Đang khóa</span>{% else %}<span class="pill ok">Hoạt động</span>{% endif %}
        <span class="sum-meta">{{u.lic|length}} file · tạo {{u.created}}</span>
      </summary>

      <div class="card-body">
        <div class="scroll">
          <table>
            <thead>
              <tr><th>File</th><th>Hết hạn</th><th class="num">Còn lại</th><th>Thiết bị đang đăng nhập</th></tr>
            </thead>
            <tbody>
              {% for l in u.lic %}
              {% set d = l.left|float(0) %}
              <tr>
                <td><strong>{{l.product}}</strong></td>
                <td>{{l.exp}}</td>
                <td class="num"><span class="pill {{'bad' if d <= 0 else ('wait' if d <= 7 else 'ok')}}">{{l.left}} ngày</span></td>
                <td>{{'🟢' if l.on else '⚪'}} {{l.dev}}</td>
              </tr>
              {% else %}
              <tr><td colspan="4" class="muted">Chưa dùng file nào</td></tr>
              {% endfor %}
            </tbody>
          </table>
        </div>

        <div class="user-actions">
          <form class="action-box" method="post" action="/admin/extend">
            <input type="hidden" name="phone" value="{{u.phone}}">
            <select name="product" aria-label="File">{{opts|safe}}</select>
            <input name="days" type="number" step="any" value="30" title="Số ngày cộng">
            <button type="submit">Cộng ngày</button>
          </form>

          <form class="action-box" method="post" action="/admin/kick">
            <input type="hidden" name="phone" value="{{u.phone}}">
            <select name="product" aria-label="File">
              <option value="*">Tất cả file</option>
              {{opts|safe}}
            </select>
            <button type="submit" class="g">Đăng xuất thiết bị</button>
          </form>

          <form class="action-box" method="post" action="/admin/reset">
            <input type="hidden" name="phone" value="{{u.phone}}">
            <input name="password" placeholder="Mật khẩu mới" required>
            <button type="submit" class="g">Đặt lại MK</button>
          </form>

          <form class="action-box" method="post" action="/admin/lock">
            <input type="hidden" name="phone" value="{{u.phone}}">
            <button type="submit" class="g">{{'Mở khóa' if u.locked else 'Khóa tài khoản'}}</button>
            <button type="submit" class="r" formaction="/admin/delete" onclick="return confirm('Xóa {{u.phone}}?')">Xóa user</button>
          </form>
        </div>
      </div>
    </details>
    {% else %}
    <div class="empty-state">Không tìm thấy người dùng nào. Thử SĐT khác hoặc thêm user mới ở trên.</div>
    {% endfor %}
    </div>
    <div id="noMatch" class="empty-state" hidden>Không có user nào khớp bộ lọc.</div>
  </section>

  <section id="gd">
    <div class="sec-head"><h2>Giao dịch gần đây</h2></div>
    <div class="scroll">
      <table>
        <thead>
          <tr><th>Mã</th><th>SĐT</th><th>File</th><th>Gói</th><th class="num">Số tiền</th><th>Trạng thái</th><th>Tạo lúc</th><th>Thanh toán lúc</th></tr>
        </thead>
        <tbody>
          {% for o in orders %}
          <tr>
            <td><strong>{{o.code}}</strong></td>
            <td>{{o.phone}}</td>
            <td>{{o.product}}</td>
            <td>{{o.plan}}</td>
            <td class="num">{{'{:,}'.format(o.amount)}}đ</td>
            <td>{% if o.status == 'paid' %}<span class="pill ok">Đã trả</span>{% else %}<span class="pill wait">Chờ</span>{% endif %}</td>
            <td>{{o.c}}</td>
            <td>{{o.p}}</td>
          </tr>
          {% else %}
          <tr><td colspan="8" class="muted">Chưa có giao dịch nào</td></tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </section>
</main>

<script>
(function () {
  var cards = [].slice.call(document.querySelectorAll('details.card'));
  var f = document.getElementById('filter'), none = document.getElementById('noMatch');
  if (f) f.addEventListener('input', function () {
    var v = f.value.trim().toLowerCase(), shown = 0;
    cards.forEach(function (c) {
      var ok = c.dataset.phone.toLowerCase().indexOf(v) > -1;
      c.hidden = !ok; if (ok) shown++;
    });
    none.hidden = shown > 0;
  });
  function setAll(o) { cards.forEach(function (c) { c.open = o; }); }
  var oa = document.getElementById('openAll'), ca = document.getElementById('closeAll');
  if (oa) oa.onclick = function () { setAll(true); };
  if (ca) ca.onclick = function () { setAll(false); };

  var links = [].slice.call(document.querySelectorAll('#nav a'));
  if ('IntersectionObserver' in window) {
    var io = new IntersectionObserver(function (es) {
      es.forEach(function (e) {
        if (e.isIntersecting) links.forEach(function (a) {
          a.classList.toggle('on', a.getAttribute('href') === '#' + e.target.id);
        });
      });
    }, { rootMargin: '-30% 0px -60% 0px' });
    document.querySelectorAll('section[id]').forEach(function (s) { io.observe(s); });
  }
})();
</script>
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
