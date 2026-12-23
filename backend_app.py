import os, time, secrets, sqlite3
from functools import wraps
from datetime import datetime, timedelta
from flask import Flask, request, jsonify, g
from flask_cors import CORS
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from werkzeug.security import generate_password_hash, check_password_hash

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.getenv("RYDEX_DB", os.path.join(APP_DIR, "rydex.sqlite3"))
SECRET = os.getenv("RYDEX_SECRET_KEY", "")
if len(SECRET) < 32:
    raise RuntimeError("Set RYDEX_SECRET_KEY to a random secret of at least 32 characters.")
app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": os.getenv("CORS_ORIGINS", "*")}})
signer = URLSafeTimedSerializer(SECRET, salt="rydex-auth-v1")

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close_db(exc):
    con = g.pop("db", None)
    if con is not None: con.close()

def init_db():
    con = sqlite3.connect(DB_PATH)
    con.executescript("""
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY, phone TEXT UNIQUE NOT NULL, address TEXT DEFAULT '',
      role TEXT NOT NULL CHECK(role IN ('customer','driver','admin')),
      area TEXT DEFAULT '',
      password_hash TEXT, name TEXT DEFAULT '', approved INTEGER DEFAULT 0,
      active INTEGER DEFAULT 1, blocked INTEGER DEFAULT 0, membership_until TEXT,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS otp(
      phone TEXT PRIMARY KEY, code_hash TEXT NOT NULL, expires INTEGER NOT NULL,
      attempts INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS drivers(
      user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      driver_code TEXT UNIQUE, vehicle_name TEXT, vehicle_model TEXT,
      plate TEXT, colour TEXT, lat REAL, lon REAL, last_seen INTEGER
    );
    CREATE TABLE IF NOT EXISTS rides(
      id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES users(id),
      driver_id INTEGER REFERENCES users(id), pickup TEXT NOT NULL, dropoff TEXT NOT NULL,
      distance_km REAL NOT NULL, waiting_minutes REAL DEFAULT 0,
      estimated_fare REAL NOT NULL, final_fare REAL, status TEXT NOT NULL,
      created_at TEXT NOT NULL, accepted_at TEXT, started_at TEXT, completed_at TEXT
    );
    CREATE TABLE IF NOT EXISTS fare_settings(
      id INTEGER PRIMARY KEY CHECK(id=1), first_km REAL NOT NULL,
      extra_km REAL NOT NULL, waiting_hour REAL NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit(
      id INTEGER PRIMARY KEY, actor_id INTEGER, action TEXT NOT NULL,
      target TEXT, created_at TEXT NOT NULL
    );
    INSERT OR IGNORE INTO fare_settings(id,first_km,extra_km,waiting_hour) VALUES(1,120,110,200);
    """)
    cols = [r[1] for r in con.execute("PRAGMA table_info(users)").fetchall()]
    if "area" not in cols:
        con.execute("ALTER TABLE users ADD COLUMN area TEXT DEFAULT ''")
    con.commit(); con.close()

init_db()

def audit(actor, action, target=""):
    db().execute("INSERT INTO audit(actor_id,action,target,created_at) VALUES(?,?,?,?)",
                 (actor, action, target, datetime.utcnow().isoformat()))

def token_for(user):
    return signer.dumps({"uid": user["id"], "role": user["role"]})

def auth_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            hdr = request.headers.get("Authorization","")
            if not hdr.startswith("Bearer "): return jsonify(error="Authentication required"),401
            try: payload = signer.loads(hdr[7:], max_age=60*60*24*7)
            except (BadSignature, SignatureExpired): return jsonify(error="Invalid or expired session"),401
            u = db().execute("SELECT * FROM users WHERE id=?", (payload.get("uid"),)).fetchone()
            if not u or not u["active"] or u["blocked"]: return jsonify(error="Account unavailable"),403
            if roles and u["role"] not in roles: return jsonify(error="Not permitted"),403
            g.user = u
            return fn(*args, **kwargs)
        return wrapped
    return deco

def send_otp(phone, code):
    sid=os.getenv("TWILIO_ACCOUNT_SID"); token=os.getenv("TWILIO_AUTH_TOKEN")
    sender=os.getenv("TWILIO_FROM_NUMBER")
    if sid and token and sender:
        import requests
        r=requests.post(f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
            data={"From":sender,"To":phone,"Body":f"Your RYDEX verification code is {code}"},
            auth=(sid,token), timeout=15)
        r.raise_for_status()
        return "sent"
    if os.getenv("ALLOW_DEV_OTP") == "true":
        app.logger.warning("RYDEX DEV OTP for %s: %s", phone, code)
        return "development"
    raise RuntimeError("SMS provider is not configured")

def fare(distance, waiting):
    s=db().execute("SELECT * FROM fare_settings WHERE id=1").fetchone()
    d=max(0,float(distance)); w=max(0,float(waiting))
    km_cost=s["first_km"] if d>0 else 0
    if d>1: km_cost += (d-1)*s["extra_km"]
    return round(km_cost + (w/60.0)*s["waiting_hour"],2)

@app.get("/api/health")
def health(): return jsonify(status="ok", service="RYDEX API")

@app.post("/api/customer/request-otp")
def request_otp():
    data=request.get_json(force=True); phone=(data.get("phone") or "").strip()
    if not phone or len(phone)<8: return jsonify(error="Valid phone number required"),400
    code=f"{secrets.randbelow(1000000):06d}"
    db().execute("INSERT OR REPLACE INTO otp(phone,code_hash,expires,attempts) VALUES(?,?,?,0)",
                 (phone,generate_password_hash(code),int(time.time())+300))
    try: delivery=send_otp(phone,code)
    except Exception as e:
        db().execute("DELETE FROM otp WHERE phone=?",(phone,))
        return jsonify(error=str(e)),503
    return jsonify(message="Verification code sent", delivery=delivery)

@app.post("/api/customer/register")
def customer_register():
    data=request.get_json(force=True); phone=(data.get("phone") or "").strip()
    address=(data.get("address") or "").strip(); area=(data.get("area") or "").strip(); code=(data.get("otp") or "").strip()
    if not phone or not address or not area or not code: return jsonify(error="Phone, address, area and OTP are required"),400
    if area not in ("ගාල්ල අවට", "ගාල්ල", "ඇල්පිටිය", "මාපලගම", "තල්ගස්ල"): return jsonify(error="Invalid service area"),400
    row=db().execute("SELECT * FROM otp WHERE phone=?",(phone,)).fetchone()
    if not row or row["expires"]<int(time.time()) or row["attempts"]>=5:
        return jsonify(error="OTP expired or unavailable"),400
    if not check_password_hash(row["code_hash"],code):
        db().execute("UPDATE otp SET attempts=attempts+1 WHERE phone=?",(phone,))
        return jsonify(error="Incorrect OTP"),400
    try:
        db().execute("INSERT INTO users(phone,address,area,role,created_at) VALUES(?,?,?,?,?)",
                     (phone,address,area,"customer",datetime.utcnow().isoformat()))
    except sqlite3.IntegrityError: return jsonify(error="Phone already registered"),409
    db().execute("DELETE FROM otp WHERE phone=?",(phone,))
    u=db().execute("SELECT * FROM users WHERE phone=?",(phone,)).fetchone()
    return jsonify(token=token_for(u), user={"id":u["id"],"phone":u["phone"],"address":u["address"],"area":u["area"]})

@app.post("/api/customer/login-otp")
def customer_login():
    data=request.get_json(force=True); phone=(data.get("phone") or "").strip(); code=(data.get("otp") or "").strip()
    row=db().execute("SELECT * FROM otp WHERE phone=?",(phone,)).fetchone()
    if not row or row["expires"]<int(time.time()) or not check_password_hash(row["code_hash"],code):
        return jsonify(error="Invalid OTP"),401
    u=db().execute("SELECT * FROM users WHERE phone=? AND role='customer'",(phone,)).fetchone()
    db().execute("DELETE FROM otp WHERE phone=?",(phone,))
    if not u: return jsonify(error="Customer not registered"),404
    return jsonify(token=token_for(u),user={"id":u["id"],"phone":u["phone"],"address":u["address"]})

@app.post("/api/admin/login")
def admin_login():
    data=request.get_json(force=True); phone=(data.get("phone") or "").strip(); password=data.get("password") or ""
    u=db().execute("SELECT * FROM users WHERE phone=? AND role='admin'",(phone,)).fetchone()
    if not u or not u["password_hash"] or not check_password_hash(u["password_hash"],password):
        return jsonify(error="Invalid credentials"),401
    return jsonify(token=token_for(u),user={"id":u["id"],"role":"admin"})

@app.post("/api/driver/login")
def driver_login():
    data=request.get_json(force=True); phone=(data.get("phone") or "").strip(); password=data.get("password") or ""
    u=db().execute("SELECT * FROM users WHERE phone=? AND role='driver'",(phone,)).fetchone()
    if not u or not u["password_hash"] or not check_password_hash(u["password_hash"],password):
        return jsonify(error="Invalid credentials"),401
    if not u["approved"] or not u["active"] or u["blocked"]:
        return jsonify(error="Driver account is not approved or active"),403
    if u["membership_until"] and u["membership_until"] < datetime.utcnow().date().isoformat():
        return jsonify(error="Membership expired"),403
    return jsonify(token=token_for(u),user={"id":u["id"],"role":"driver"})

@app.post("/api/admin/bootstrap")
def bootstrap_admin():
    # One-time setup. Must be called only on a private deployment using setup secret.
    data=request.get_json(force=True)
    if not os.getenv("RYDEX_SETUP_SECRET") or data.get("setup_secret") != os.getenv("RYDEX_SETUP_SECRET"):
        return jsonify(error="Forbidden"),403
    phone=(data.get("phone") or "").strip(); password=data.get("password") or ""
    if len(password)<12: return jsonify(error="Use a password of at least 12 characters"),400
    try:
        db().execute("INSERT INTO users(phone,role,password_hash,approved,created_at) VALUES(?,?,?,?,?)",
          (phone,"admin",generate_password_hash(password),1,datetime.utcnow().isoformat()))
    except sqlite3.IntegrityError: return jsonify(error="Phone already exists"),409
    audit(None,"bootstrap_admin",phone)
    return jsonify(message="Admin created")

@app.post("/api/admin/drivers")
@auth_required("admin")
def create_driver():
    d=request.get_json(force=True); phone=(d.get("phone") or "").strip(); password=d.get("temporary_password") or ""
    if len(password)<12: return jsonify(error="Temporary password must be at least 12 characters"),400
    con=db()
    try:
        cur=con.execute("INSERT INTO users(phone,address,role,password_hash,name,approved,created_at) VALUES(?,?,?,?,?,?,?)",
            (phone,d.get("address",""),"driver",generate_password_hash(password),d.get("name",""),0,datetime.utcnow().isoformat()))
        uid=cur.lastrowid
        code="RYD-"+secrets.token_hex(3).upper()
        con.execute("INSERT INTO drivers(user_id,driver_code,vehicle_name,vehicle_model,plate,colour) VALUES(?,?,?,?,?,?)",
            (uid,code,d.get("vehicle_name",""),d.get("vehicle_model",""),d.get("plate",""),d.get("colour","")))
    except sqlite3.IntegrityError: return jsonify(error="Phone already exists"),409
    audit(g.user["id"],"create_driver",phone)
    return jsonify(driver_id=code,approved=False),201

@app.post("/api/admin/drivers/<int:uid>/approve")
@auth_required("admin")
def approve_driver(uid):
    db().execute("UPDATE users SET approved=1,active=1,blocked=0 WHERE id=? AND role='driver'",(uid,))
    audit(g.user["id"],"approve_driver",str(uid)); return jsonify(message="Driver approved")

@app.post("/api/admin/drivers/<int:uid>/membership")
@auth_required("admin")
def membership(uid):
    days=int((request.get_json(force=True) or {}).get("days",30))
    if days<1 or days>366: return jsonify(error="days must be 1..366"),400
    db().execute("UPDATE users SET membership_until=date(COALESCE(membership_until,date('now')),?) WHERE id=? AND role='driver'",
                 (f"+{days} days",uid))
    audit(g.user["id"],"extend_membership",str(uid)); return jsonify(message="Membership extended")

@app.post("/api/admin/drivers/<int:uid>/status")
@auth_required("admin")
def driver_status(uid):
    d=request.get_json(force=True); action=d.get("action")
    if action not in ("suspend","reactivate","block"): return jsonify(error="Invalid action"),400
    if action=="suspend": db().execute("UPDATE users SET active=0 WHERE id=? AND role='driver'",(uid,))
    elif action=="reactivate": db().execute("UPDATE users SET active=1,blocked=0,approved=1 WHERE id=? AND role='driver'",(uid,))
    else: db().execute("UPDATE users SET blocked=1,active=0 WHERE id=? AND role='driver'",(uid,))
    audit(g.user["id"],action,str(uid)); return jsonify(message="Status updated")

@app.get("/api/admin/drivers")
@auth_required("admin")
def list_drivers():
    rows=db().execute("""SELECT u.id,u.phone,u.name,u.approved,u.active,u.blocked,u.membership_until,
      d.driver_code,d.vehicle_name,d.vehicle_model,d.plate,d.colour,d.lat,d.lon,d.last_seen
      FROM users u LEFT JOIN drivers d ON d.user_id=u.id WHERE u.role='driver' ORDER BY u.id DESC""").fetchall()
    return jsonify(drivers=[dict(r) for r in rows])

@app.post("/api/driver/location")
@auth_required("driver")
def driver_location():
    d=request.get_json(force=True)
    db().execute("UPDATE drivers SET lat=?,lon=?,last_seen=? WHERE user_id=?",
                 (float(d["lat"]),float(d["lon"]),int(time.time()),g.user["id"]))
    return jsonify(message="Location updated")

@app.post("/api/customer/estimate")
@auth_required("customer")
def estimate():
    d=request.get_json(force=True); km=float(d.get("distance_km",0)); wait=float(d.get("waiting_minutes",0))
    if km<0 or km>500: return jsonify(error="Invalid distance"),400
    return jsonify(distance_km=km,waiting_minutes=wait,estimated_fare=fare(km,wait))

@app.post("/api/customer/rides")
@auth_required("customer")
def create_ride():
    d=request.get_json(force=True)
    pickup=(d.get("pickup") or "").strip(); dropoff=(d.get("dropoff") or "").strip()
    km=float(d.get("distance_km",0))
    if not pickup or not dropoff or km<=0 or km>500: return jsonify(error="Pickup, dropoff and valid distance required"),400
    amount=fare(km,0)
    cur=db().execute("""INSERT INTO rides(customer_id,pickup,dropoff,distance_km,estimated_fare,status,created_at)
      VALUES(?,?,?,?,?,'searching',?)""",(g.user["id"],pickup,dropoff,km,amount,datetime.utcnow().isoformat()))
    return jsonify(ride_id=cur.lastrowid,status="searching",estimated_fare=amount),201

@app.get("/api/driver/rides/available")
@auth_required("driver")
def available_rides():
    # Driver sees only the oldest unassigned request; dispatch selection can be expanded with routing API.
    rows=db().execute("SELECT * FROM rides WHERE status='searching' AND driver_id IS NULL ORDER BY id LIMIT 10").fetchall()
    return jsonify(rides=[dict(r) for r in rows])

@app.post("/api/driver/rides/<int:rid>/accept")
@auth_required("driver")
def accept_ride(rid):
    con=db()
    cur=con.execute("""UPDATE rides SET driver_id=?,status='accepted',accepted_at=?
       WHERE id=? AND status='searching' AND driver_id IS NULL""",
       (g.user["id"],datetime.utcnow().isoformat(),rid))
    if cur.rowcount!=1: return jsonify(error="Ride already assigned or unavailable"),409
    audit(g.user["id"],"accept_ride",str(rid)); return jsonify(message="Ride accepted")

@app.post("/api/driver/rides/<int:rid>/start")
@auth_required("driver")
def start_ride(rid):
    cur=db().execute("UPDATE rides SET status='in_progress',started_at=? WHERE id=? AND driver_id=? AND status='accepted'",
        (datetime.utcnow().isoformat(),rid,g.user["id"]))
    if cur.rowcount!=1: return jsonify(error="Ride cannot be started"),409
    return jsonify(message="Trip started")

@app.post("/api/driver/rides/<int:rid>/complete")
@auth_required("driver")
def complete_ride(rid):
    d=request.get_json(force=True); km=float(d.get("distance_km",0)); wait=float(d.get("waiting_minutes",0))
    if km<=0 or km>500 or wait<0: return jsonify(error="Invalid trip values"),400
    amount=fare(km,wait)
    cur=db().execute("""UPDATE rides SET status='completed',distance_km=?,waiting_minutes=?,final_fare=?,completed_at=?
       WHERE id=? AND driver_id=? AND status='in_progress'""",
       (km,wait,amount,datetime.utcnow().isoformat(),rid,g.user["id"]))
    if cur.rowcount!=1: return jsonify(error="Trip cannot be completed"),409
    return jsonify(final_fare=amount,payment_method="cash")

@app.get("/api/customer/rides")
@auth_required("customer")
def customer_rides():
    rows=db().execute("SELECT * FROM rides WHERE customer_id=? ORDER BY id DESC",(g.user["id"],)).fetchall()
    return jsonify(rides=[dict(r) for r in rows])

@app.get("/api/admin/rides")
@auth_required("admin")
def admin_rides():
    rows=db().execute("SELECT * FROM rides ORDER BY id DESC LIMIT 500").fetchall()
    return jsonify(rides=[dict(r) for r in rows])

@app.put("/api/admin/fare")
@auth_required("admin")
def set_fare():
    d=request.get_json(force=True)
    vals=[float(d.get("first_km",120)),float(d.get("extra_km",110)),float(d.get("waiting_hour",200))]
    if min(vals)<0: return jsonify(error="Fare values cannot be negative"),400
    db().execute("UPDATE fare_settings SET first_km=?,extra_km=?,waiting_hour=? WHERE id=1",vals)
    audit(g.user["id"],"update_fare",str(vals)); return jsonify(message="Fare settings updated")

@app.get("/api/admin/audit")
@auth_required("admin")
def audit_log():
    rows=db().execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200").fetchall()
    return jsonify(log=[dict(r) for r in rows])

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=int(os.getenv("PORT","8000")))
