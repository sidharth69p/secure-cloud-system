"""
Secure Cloud Data System  (Task 2: SQL-injection / data-leak protection)
=======================================================================
Lightweight Flask API (2 dependencies: flask, cryptography) that is safe to expose
to the internet behind HTTPS.

  AES-256 ........ sensitive fields are encrypted with AES-256-GCM (authenticated, per-value
                   nonce, bound to table/column/row via AAD so ciphertext can't be swapped).
                   Passwords are hashed with scrypt (credentials should never be recoverable).
  Capability code  Clients never send SQL. The server owns a registry of named, fixed,
                   parameterised statements ("capabilities"). A client gets an HMAC-signed,
                   expiring token listing the capabilities it may use. The server injects the
                   bound parameters; the user id comes from the token, never from the request.
  Double layer ... Layer 1 (gate):  allow-list validation + SQLi signature screening, logged.
                   Layer 2 (core):  bound parameters only, fixed statements, read-only DB
                                    connection for read capabilities. Layer 2 holds even if
                                    Layer 1 is bypassed (the tests prove this).

Run:   APP_MASTER_KEY=$(python secure_cloud_system.py genkey)  python secure_cloud_system.py
Test:  python secure_cloud_system.py test
Deploy: put behind HTTPS (Cloud Run / Render / Fly.io / nginx+certbot) and run with
        `gunicorn -w 2 "secure_cloud_system:create_app()"`.
"""
import base64, hashlib, hmac, json, os, re, secrets, sqlite3, sys, tempfile, threading, time
from collections import defaultdict
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify, request

USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,32}")
SEARCH_RE = re.compile(r"[A-Za-z0-9_]{0,32}")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}")

# Layer-1 signature screen. Deliberately broad; it is a tripwire + logger, NOT the real defence.
SQLI_SIGNS = re.compile(
    r"(--|/\*|\*/|;|'|\"|\\x27|%27|\b(union|select|insert|update|delete|drop|alter|create|exec|"
    r"sleep|benchmark|waitfor|pragma|attach|load_extension)\b|\b(or|and)\b\s*['\"\w]+\s*=)", re.I)


# ----------------------------------------------------------------------------- crypto
class Crypto:
    def __init__(self, master: bytes):
        if len(master) != 32:
            raise ValueError("APP_MASTER_KEY must be 32 bytes (base64). Use `genkey`.")
        # separate keys per purpose, derived from the master key
        self._enc = hmac.new(master, b"enc-v1", hashlib.sha256).digest()
        self._cap = hmac.new(master, b"cap-v1", hashlib.sha256).digest()
        self._aes = AESGCM(self._enc)                 # 32-byte key => AES-256

    def encrypt(self, plaintext: str, aad: str) -> str:
        nonce = secrets.token_bytes(12)
        ct = self._aes.encrypt(nonce, plaintext.encode(), aad.encode())
        return base64.b64encode(nonce + ct).decode()

    def decrypt(self, blob: str, aad: str) -> str:
        raw = base64.b64decode(blob)
        return self._aes.decrypt(raw[:12], raw[12:], aad.encode()).decode()

    # --- capability tokens: base64url(payload).base64url(HMAC-SHA256)
    def issue_token(self, uid: int, caps: list, ttl: int = 900) -> str:
        body = _b64u(json.dumps({"sub": uid, "caps": caps, "exp": int(time.time()) + ttl}).encode())
        return body + "." + _b64u(hmac.new(self._cap, body.encode(), hashlib.sha256).digest())

    def verify_token(self, token: str):
        try:
            body, sig = token.split(".")
            good = _b64u(hmac.new(self._cap, body.encode(), hashlib.sha256).digest())
            if not hmac.compare_digest(sig, good):
                return None
            claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
            return claims if claims["exp"] > time.time() else None
        except Exception:
            return None


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def hash_password(pw: str, salt: bytes = None) -> str:
    salt = salt or secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return _b64u(salt) + "$" + _b64u(h)


def check_password(pw: str, stored: str) -> bool:
    salt_b64, _ = stored.split("$")
    salt = base64.urlsafe_b64decode(salt_b64 + "=" * (-len(salt_b64) % 4))
    return hmac.compare_digest(hash_password(pw, salt), stored)


# ----------------------------------------------------------------------------- capabilities
@dataclass
class Spec:                       # how one client-supplied parameter is validated
    pattern: re.Pattern = None
    maxlen: int = 200
    screen: bool = True           # run Layer-1 SQLi signature screen
    encrypt: bool = False         # AES-encrypt before binding


@dataclass
class Capability:                 # a fixed, server-owned statement
    sql: str
    write: bool = False
    params: dict = field(default_factory=dict)
    decrypt: tuple = ()           # result columns to decrypt
    wildcard_suffix: str = None   # param to which server appends '%'


CAPABILITIES = {
    "profile.read": Capability(
        "SELECT id, username, email_enc, secret_enc FROM users WHERE id = :uid",
        decrypt=("email_enc", "secret_enc")),
    "profile.update_secret": Capability(
        "UPDATE users SET secret_enc = :secret WHERE id = :uid", write=True,
        params={"secret": Spec(maxlen=2000, screen=False, encrypt=True)}),   # free text: stored encrypted, bound
    "users.search": Capability(
        "SELECT id, username FROM users WHERE username LIKE :q ESCAPE '\\' LIMIT 50",
        params={"q": Spec(pattern=SEARCH_RE, maxlen=32)}, wildcard_suffix="q"),
}
ROLE_CAPS = {"user": ["profile.read", "profile.update_secret"],
             "admin": ["profile.read", "profile.update_secret", "users.search"]}

for _name, _c in CAPABILITIES.items():          # startup self-check: one fixed statement only
    assert ";" not in _c.sql and _c.sql.split()[0] in ("SELECT", "UPDATE"), _name


class ApiError(Exception):
    def __init__(self, status, msg):
        self.status, self.msg = status, msg


# ----------------------------------------------------------------------------- app
def create_app(db_path: str = None, master_key: bytes = None) -> Flask:
    db_path = db_path or os.environ.get("DB_PATH", "secure.db")
    if master_key is None:
        env = os.environ.get("APP_MASTER_KEY")
        master_key = base64.b64decode(env) if env else secrets.token_bytes(32)
        if not env:
            print("WARNING: APP_MASTER_KEY not set; using an ephemeral key (data won't survive restart).",
                  file=sys.stderr)
    crypto = Crypto(master_key)
    lock = threading.Lock()

    rw = sqlite3.connect(db_path, check_same_thread=False)
    rw.execute("PRAGMA journal_mode = WAL")       # readers never block the writer
    rw.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE, pw_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
            email_enc TEXT NOT NULL, secret_enc TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS security_events(
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, detail TEXT, ip TEXT,
            at TEXT DEFAULT CURRENT_TIMESTAMP);""")
    rw.commit()
    # Layer 2: read capabilities run on a connection that physically cannot write.
    ro = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, check_same_thread=False,
                         isolation_level=None)
    ro.execute("PRAGMA query_only = ON")
    ro.row_factory = sqlite3.Row

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    app.extensions["rw"], app.extensions["ro"], app.extensions["crypto"] = rw, ro, crypto
    fails = defaultdict(list)                     # login rate limiter

    def event(kind, detail):
        with lock, rw:
            rw.execute("INSERT INTO security_events(kind, detail, ip) VALUES (?,?,?)",
                       (kind, str(detail)[:120], request.remote_addr))

    def screen(name, value):                      # LAYER 1a: signature tripwire
        if isinstance(value, str) and SQLI_SIGNS.search(value):
            event("sqli_suspected", f"{request.path} field={name} value={value}")
            raise ApiError(400, "request rejected")

    def validate(name, value, pattern, maxlen=200):   # LAYER 1b: strict allow-list
        if not isinstance(value, str):
            raise ApiError(400, f"invalid {name}")
        screen(name, value)                       # screen first so oversized payloads are logged too
        if len(value) > maxlen or (pattern is not None and not pattern.fullmatch(value)):
            raise ApiError(400, f"invalid {name}")
        return value

    def body() -> dict:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ApiError(400, "JSON object expected")
        return data

    @app.after_request
    def headers(resp):
        resp.headers.update({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                             "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
                             "Content-Security-Policy": "default-src 'none'"})
        return resp

    @app.errorhandler(ApiError)
    def _api_err(e):
        return jsonify(error=e.msg), e.status

    @app.errorhandler(Exception)
    def _any_err(e):                              # never leak DB/stack details
        code = getattr(e, "code", 500)
        if code == 500:
            event("server_error", type(e).__name__)
        return jsonify(error="internal error" if code == 500 else "request error"), code

    @app.get("/health")
    def health():
        return jsonify(ok=True)

    @app.post("/register")
    def register():
        d = body()
        user = validate("username", d.get("username"), USERNAME_RE)
        mail = validate("email", d.get("email"), EMAIL_RE, 254)
        pw = d.get("password")
        if not isinstance(pw, str) or not 10 <= len(pw) <= 128:
            raise ApiError(400, "password must be 10-128 characters")
        try:
            with lock, rw:
                cur = rw.execute(
                    "INSERT INTO users(username, pw_hash, email_enc, secret_enc) VALUES (?,?,?,?)",
                    (user, hash_password(pw), "", ""))
                uid = cur.lastrowid
                rw.execute("UPDATE users SET email_enc=?, secret_enc=? WHERE id=?",
                           (crypto.encrypt(mail, f"users.email_enc:{uid}"),
                            crypto.encrypt("", f"users.secret_enc:{uid}"), uid))
        except sqlite3.IntegrityError:
            raise ApiError(409, "username taken")
        return jsonify(id=uid), 201

    DUMMY = hash_password("dummy-password-for-timing")

    @app.post("/login")
    def login():
        d = body()
        user = validate("username", d.get("username"), USERNAME_RE)
        pw = d.get("password")
        key, now = (request.remote_addr, user.lower()), time.time()
        fails[key] = [t for t in fails[key] if now - t < 300]
        if len(fails[key]) >= 5:
            raise ApiError(429, "too many attempts, try later")
        with lock:
            row = ro.execute("SELECT id, pw_hash, role FROM users WHERE username = ?", (user,)).fetchall()
        row = row[0] if row else None
        ok = check_password(pw if isinstance(pw, str) else "", row["pw_hash"] if row else DUMMY)
        if not (row and ok):
            fails[key].append(now)
            event("login_failed", user)
            raise ApiError(401, "invalid credentials")
        return jsonify(token=crypto.issue_token(row["id"], ROLE_CAPS.get(row["role"], [])))

    @app.post("/query")
    def query():
        # --- authenticate: signed capability token
        auth = request.headers.get("Authorization", "")
        claims = crypto.verify_token(auth[7:]) if auth.startswith("Bearer ") else None
        if not claims:
            raise ApiError(401, "invalid or expired token")
        d = body()
        name = d.get("capability")
        cap = CAPABILITIES.get(name) if isinstance(name, str) else None
        if cap is None:
            raise ApiError(400, "unknown capability")
        if name not in claims["caps"]:                    # server access control
            event("capability_denied", f"uid={claims['sub']} cap={name}")
            raise ApiError(403, "capability not granted")

        # --- LAYER 1: validate every client parameter against its allow-list spec
        supplied = d.get("params", {})
        if not isinstance(supplied, dict) or set(supplied) != set(cap.params):
            raise ApiError(400, "invalid parameters")
        bound = {"uid": claims["sub"]}                    # identity comes from the token only
        for pname, spec in cap.params.items():
            val = supplied[pname]
            if not isinstance(val, str):
                raise ApiError(400, f"invalid {pname}")
            if spec.screen:
                screen(pname, val)                # screen first so oversized payloads are logged too
            if len(val) > spec.maxlen or (spec.pattern and not spec.pattern.fullmatch(val)):
                raise ApiError(400, f"invalid {pname}")
            if spec.encrypt:
                val = crypto.encrypt(val, f"users.{pname}_enc:{claims['sub']}")
            if cap.wildcard_suffix == pname:
                val = val + "%"
            bound[pname] = val

        # --- LAYER 2: fixed statement + bound parameters + least-privilege connection
        with lock:
            if cap.write:
                with rw:
                    n = rw.execute(cap.sql, bound).rowcount
                return jsonify(updated=n)
            rows = [dict(r) for r in ro.execute(cap.sql, bound).fetchall()]   # fetchall releases the read lock
        for r in rows:
            for col in cap.decrypt:
                r[col.replace("_enc", "")] = crypto.decrypt(r.pop(col), f"users.{col}:{r['id']}")
        return jsonify(rows=rows)

    return app


# ----------------------------------------------------------------------------- self-test
def _selftest():
    tmp = tempfile.mkdtemp()
    app = create_app(os.path.join(tmp, "t.db"), secrets.token_bytes(32))
    c, rw, ro = app.test_client(), app.extensions["rw"], app.extensions["ro"]
    crypto = app.extensions["crypto"]
    results = []

    def check(label, cond):
        results.append(cond)
        print(("PASS  " if cond else "FAIL  ") + label)

    def q(tok, cap, params=None):
        return c.post("/query", json={"capability": cap, "params": params or {}},
                      headers={"Authorization": f"Bearer {tok}"})

    pw = "correct-horse-battery"
    check("register user", c.post("/register", json={"username": "asha", "password": pw,
                                                     "email": "asha@example.com"}).status_code == 201)
    tok = c.post("/login", json={"username": "asha", "password": pw}).get_json()["token"]
    check("store encrypted secret via capability",
          q(tok, "profile.update_secret", {"secret": "my bank PIN 4821"}).status_code == 200)
    row = q(tok, "profile.read").get_json()["rows"][0]
    check("authorised read returns decrypted data", row["email"] == "asha@example.com"
          and row["secret"] == "my bank PIN 4821")
    raw = rw.execute("SELECT email_enc, secret_enc, pw_hash FROM users").fetchone()
    check("database holds only ciphertext/hash (no plaintext)",
          "asha@example.com" not in raw[0] and "4821" not in raw[1] and pw not in raw[2])
    check("AES-256-GCM key length is 32 bytes", len(crypto._enc) == 32)

    # --- SQL injection attempts
    r = c.post("/login", json={"username": "asha' OR '1'='1", "password": "x"})
    check("login SQLi blocked at Layer 1", r.status_code == 400)
    r = c.post("/login", json={"username": "asha", "password": "' OR '1'='1"})
    check("password-field SQLi gives plain 401", r.status_code == 401)
    rw.execute("UPDATE users SET role='admin' WHERE username='asha'"); rw.commit()
    atok = c.post("/login", json={"username": "asha", "password": pw}).get_json()["token"]
    r = q(atok, "users.search", {"q": "x' UNION SELECT pw_hash,1 FROM users--"})
    check("UNION injection blocked at Layer 1", r.status_code == 400)

    # Layer 1 bypass test: stacked/DROP payload goes straight into a screen=False field.
    evil = "'; DROP TABLE users; --"
    q(atok, "profile.update_secret", {"secret": evil})
    still = rw.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='users'").fetchone()[0]
    back = q(atok, "profile.read").get_json()["rows"][0]["secret"]
    check("Layer 2 alone neutralises payload (stored as inert text, table intact)",
          still == 1 and back == evil)
    try:
        ro.execute("INSERT INTO users(username,pw_hash,email_enc,secret_enc) VALUES('h','h','h','h')")
        check("read-only connection refuses writes", False)
    except sqlite3.OperationalError:
        check("read-only connection refuses writes", True)

    # --- access control
    check("tampered token rejected", q(tok[:-2] + "xx", "profile.read").status_code == 401)
    check("capability not in token denied (403)", q(tok, "users.search", {"q": "a"}).status_code == 403)
    check("unknown capability / raw SQL rejected",
          q(tok, "SELECT * FROM users").status_code == 400)
    check("extra params rejected (no uid override)",
          q(tok, "profile.read", {"uid": "2"}).status_code == 400)
    check("anonymous access rejected", c.post("/query", json={}).status_code == 401)
    for _ in range(5):
        c.post("/login", json={"username": "asha", "password": "wrong-password"})
    check("brute force rate-limited", c.post("/login", json={"username": "asha", "password": pw}).status_code == 429)
    n = rw.execute("SELECT COUNT(*) FROM security_events WHERE kind='sqli_suspected'").fetchone()[0]
    check(f"attacks logged for leak detection ({n} sqli events)", n >= 2)
    print(f"\n{sum(results)}/{len(results)} checks passed")
    return all(results)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "genkey":
        print(base64.b64encode(AESGCM.generate_key(256)).decode())
    elif len(sys.argv) > 1 and sys.argv[1] == "test":
        sys.exit(0 if _selftest() else 1)
    else:
        create_app().run(host="0.0.0.0", port=int(os.environ.get("PORT", 8080)))
