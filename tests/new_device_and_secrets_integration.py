#!/usr/bin/env python3
"""Live tests for new device verification and DATABASE_SECRETS_KEY against a built binary.
Usage: python3 tests/new_device_and_secrets_integration.py target/ci/vaultwarden   (needs `pip install aiosmtpd`)
All data is synthetic and lives in a temporary folder, the SMTP server is a local sink."""
import base64, email, hashlib, hmac, http.client, json, os, re, sqlite3, struct, subprocess, sys, tempfile, time, urllib.parse, uuid, datetime as dt
from aiosmtpd.controller import Controller

BIN = sys.argv[1]
PORT, SMTP_PORT = 18300, 18325
KEY = base64.b64encode(bytes(range(32))).decode()
WRONG_KEY = base64.b64encode(bytes(32)).decode()
DATA = tempfile.mkdtemp(prefix="vw-live-")
MAILS = []
OTHER = []
FAILED = []

def ok(cond, msg):
    print(("PASS: " if cond else "FAIL: ") + msg, flush=True)
    if not cond: FAILED.append(msg)

class Sink:
    async def handle_DATA(self, server, session, envelope):
        msg = email.message_from_bytes(envelope.content)
        body = ""
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                body += part.get_payload(decode=True).decode()
        if "Verification Code" in (msg["Subject"] or ""):
            MAILS.append((envelope.rcpt_tos[0], msg["Subject"], body))
        else:
            OTHER.append((envelope.rcpt_tos[0], msg["Subject"]))
        return "250 OK"

smtp = Controller(Sink(), hostname="127.0.0.1", port=SMTP_PORT); smtp.start()

def start(key=None, expect_up=True):
    env = dict(os.environ, DATA_FOLDER=DATA, DATABASE_URL="sqlite://" + DATA + "/db.sqlite3", WEB_VAULT_ENABLED="false",
               DOMAIN="https://vault.test", ROCKET_ADDRESS="127.0.0.1", ROCKET_PORT=str(PORT), LOG_LEVEL="info",
               SMTP_HOST="127.0.0.1", SMTP_PORT=str(SMTP_PORT), SMTP_SECURITY="off", SMTP_FROM="vw@vault.test",
               I_REALLY_WANT_VOLATILE_STORAGE="true", LOGIN_RATELIMIT_MAX_BURST="1000", LOGIN_RATELIMIT_SECONDS="1")
    env.pop("DATABASE_SECRETS_KEY", None)
    if key: env["DATABASE_SECRETS_KEY"] = key
    log = open(DATA + "/server.log", "a")
    p = subprocess.Popen([BIN], env=env, stdout=log, stderr=subprocess.STDOUT)
    for _ in range(90):
        if p.poll() is not None: return p
        try:
            c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=2); c.request("GET", "/alive")
            if c.getresponse().status == 200: return p
        except OSError: pass
        time.sleep(0.5)
    return p

def stop(p): p.terminate(); p.wait()

def db(): return sqlite3.connect(DATA + "/db.sqlite3")

PW = "c3ludGhldGljLW1hc3Rlci1wYXNzd29yZC1oYXNo"
def add_user(mail, age_days, totp_secret=None, recover=None):
    uid = str(uuid.uuid4()); salt = os.urandom(16)
    created = (dt.datetime.now(dt.UTC).replace(tzinfo=None) - dt.timedelta(days=age_days)).strftime("%Y-%m-%d %H:%M:%S")
    with db() as c:
        c.execute("""INSERT INTO users (uuid,enabled,created_at,updated_at,verified_at,login_verify_count,email,name,
            password_hash,salt,password_iterations,akey,security_stamp,equivalent_domains,excluded_globals,
            client_kdf_type,client_kdf_iter,totp_recover) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (uid, 1, created, created, created, 0, mail, "Test", hashlib.pbkdf2_hmac("sha256", PW.encode(), salt, 1000),
             salt, 1000, "2.akey", str(uuid.uuid4()), "[]", "[]", 0, 600000, recover))
        if totp_secret:
            c.execute("INSERT INTO twofactor (uuid,user_uuid,atype,enabled,data,last_used) VALUES (?,?,0,1,?,0)",
                      (str(uuid.uuid4()), uid, totp_secret))
    return uid

def totp(secret, offset=0):
    key = base64.b32decode(secret); counter = int(time.time()) // 30 + offset
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 15; return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 1000000)

def login(mail, device, otp=None, provider=None, token=None):
    f = {"grant_type": "password", "username": mail, "password": PW, "scope": "api offline_access", "client_id": "web",
         "deviceType": "9", "deviceIdentifier": device, "deviceName": "chrome"}
    if otp is not None: f["newDeviceOtp"] = otp
    if provider is not None: f.update(twoFactorProvider=str(provider), twoFactorToken=token)
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)
    c.request("POST", "/identity/connect/token", urllib.parse.urlencode(f),
              {"Content-Type": "application/x-www-form-urlencoded", "Bitwarden-Client-Version": "2026.11.0", "Device-Type": "9"})
    r = c.getresponse(); body = r.read().decode(); c.close()
    try: body = json.loads(body)
    except ValueError: pass
    return r.status, body

def post_json(path, payload):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)
    c.request("POST", path, json.dumps(payload), {"Content-Type": "application/json"})
    r = c.getresponse(); r.read(); return r.status

def code_from_mail():
    for _ in range(40):
        if MAILS: break
        time.sleep(0.25)
    if not MAILS: return None, None
    to, subject, body = MAILS.pop(0)
    m = re.search(r"verification code is: (\d+)", body)
    return to, m.group(1) if m else None

try:
    p = start(); stop(p)  # creates the database
    SECRET = base64.b32encode(os.urandom(20)).decode()
    u_plain = add_user("plain@example.invalid", 3)
    u_totp = add_user("totp@example.invalid", 3, totp_secret=SECRET, recover="recoverycodeplaintext1234")
    u_new = add_user("fresh@example.invalid", 0)

    # --- Secrets at rest ---
    p = start(KEY)
    with db() as c:
        data = c.execute("SELECT data FROM twofactor WHERE user_uuid=?", (u_totp,)).fetchone()[0]
        rec = c.execute("SELECT totp_recover FROM users WHERE uuid=?", (u_totp,)).fetchone()[0]
    ok(data.startswith("enc1:") and SECRET not in data, "existing TOTP secret is encrypted at startup")
    ok(rec.startswith("enc1:") and "recoverycode" not in rec, "existing recovery code is encrypted at startup")
    s, b = login("totp@example.invalid", str(uuid.uuid4()), provider=0, token=totp(SECRET))
    ok(s == 200 and "access_token" in b, f"TOTP login works with the encrypted secret (status {s})")
    time.sleep(1)
    ok(not MAILS, "account with 2FA is not asked for a new device code")
    print("   (other mails so far: %s)" % OTHER)

    # --- New device verification ---
    dev = str(uuid.uuid4())
    s, b = login("plain@example.invalid", dev)
    em = b.get("ErrorModel", {}) if isinstance(b, dict) else {}
    ok(s == 400 and b.get("error") == "device_error" and em.get("Message") == "new device verification required",
       f"new device without code is refused with the Bitwarden response (status {s}, {b})")
    to, code = code_from_mail()
    ok(to == "plain@example.invalid" and code and len(code) == 6, f"verification code mailed to the account ({to})")
    with db() as c:
        known = c.execute("SELECT count(*) FROM devices WHERE uuid=?", (dev,)).fetchone()[0]
    ok(known == 0, "refused attempt does not register the device")
    s, b = login("plain@example.invalid", dev, otp="000000" if code != "000000" else "111111")
    ok(s == 400 and b.get("ErrorModel", {}).get("Message") == "invalid new device otp", f"wrong code refused ({s})")
    s, b = login("plain@example.invalid", str(uuid.uuid4()), otp=code)
    ok(s == 400, "code does not work from another device")
    s, b = login("plain@example.invalid", dev, otp=code)
    ok(s == 200 and "access_token" in b, f"correct code completes the login ({s})")
    s, b = login("plain@example.invalid", dev, otp=code)
    s2, b2 = login("plain@example.invalid", dev)
    ok(s2 == 200, f"known device logs in without a code afterwards ({s2})")
    ok(not MAILS, "no mail for a known device")

    dev2 = str(uuid.uuid4())
    s, _ = login("plain@example.invalid", dev2); _, code2 = code_from_mail()
    for g in ("000001", "000002", "000003"):
        login("plain@example.invalid", dev2, otp=g if g != code2 else "999998")
    s, _ = login("plain@example.invalid", dev2, otp=code2)
    ok(s == 400, "right code refused after EMAIL_ATTEMPTS_LIMIT wrong guesses")
    ok(post_json("/api/accounts/resend-new-device-otp", {"email": "nobody@example.invalid", "masterPasswordHash": PW}) == 200,
       "resend answers 200 for an unknown account (no enumeration)")
    ok(post_json("/api/accounts/resend-new-device-otp", {"email": "plain@example.invalid", "masterPasswordHash": "wrong"}) == 200 and not MAILS,
       "resend with a wrong password answers 200 and sends nothing")

    s, b = login("fresh@example.invalid", str(uuid.uuid4()))
    ok(s == 200, f"accounts younger than 24 hours are not asked, as at Bitwarden ({s})")

    # Transplant: copy the encrypted TOTP secret of one account into another one
    with db() as c:
        c.execute("INSERT INTO twofactor (uuid,user_uuid,atype,enabled,data,last_used) VALUES (?,?,0,1,?,0)",
                  (str(uuid.uuid4()), u_plain, data))
    s, b = login("plain@example.invalid", dev, provider=0, token=totp(SECRET))
    ok(s != 200, f"a TOTP ciphertext copied into another account doesn't work there ({s})")
    stop(p)

    # --- Key handling ---
    p = start(None)
    for _ in range(40):
        if p.poll() is not None: break
        time.sleep(0.25)
    ok(p.poll() not in (None, 0), "refuses to start when secrets are encrypted but no key is set")
    if p.poll() is None: stop(p)
    p = start(WRONG_KEY)
    s, b = login("totp@example.invalid", str(uuid.uuid4()), provider=0, token=totp(SECRET))
    ok(s != 200, f"with a wrong key TOTP fails closed ({s})")
    stop(p)
finally:
    smtp.stop()
    print("\n--- server log (errors/warnings) ---")
    for line in open(DATA + "/server.log"):
        if "ERROR" in line or "WARN" in line or "Encrypted" in line or "Exiting" in line:
            print(line.rstrip()[:220])
    print("\nFAILED:", FAILED if FAILED else "none")
sys.exit(1 if FAILED else 0)
