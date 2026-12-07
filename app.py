"""SMARTEMS - Smart Employee Management System (Flask + SQLite) - Pro edition.

Run:  pip install -r requirements.txt
      python app.py          ->  http://127.0.0.1:5000
"""
import csv
import hmac
import io
import os
import random
import re
import secrets
import sqlite3
from datetime import date, datetime, timedelta
from functools import wraps

from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-me-in-production")
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "smartems.db")

ROLES = ["Admin", "HR", "Manager", "Employee"]
ANNUAL_LEAVE = 18  # leave days per year
ALL_TABS = ["overview", "employees", "departments", "attendance", "leave", "payroll",
            "performance", "announcements", "analytics", "reports", "activity", "profile"]
TABS = {
    "Admin": ALL_TABS,
    "HR": [t for t in ALL_TABS if t != "activity"],
    "Manager": ["overview", "attendance", "leave", "performance", "announcements",
                "analytics", "reports", "profile"],
    "Employee": ["overview", "attendance", "leave", "payroll", "performance",
                 "announcements", "profile"],
}
EMAIL_RE = re.compile(r"^\S+@\S+\.\S+$")
ACTIVE = "COALESCE(active,1)=1"

SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs(
  id TEXT PRIMARY KEY, name TEXT, about TEXT, type TEXT, industry TEXT, email TEXT, phone TEXT);
CREATE TABLE IF NOT EXISTS employees(
  id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT, name TEXT, email TEXT, pw_hash TEXT,
  role TEXT, dept TEXT, salary REAL DEFAULT 0, rating INTEGER DEFAULT 0, UNIQUE(org_id, email));
CREATE TABLE IF NOT EXISTS depts(org_id TEXT, name TEXT, UNIQUE(org_id, name));
CREATE TABLE IF NOT EXISTS attendance(
  id INTEGER PRIMARY KEY AUTOINCREMENT, emp_id INTEGER, day TEXT, check_in TEXT, check_out TEXT);
CREATE TABLE IF NOT EXISTS leaves(
  id INTEGER PRIMARY KEY AUTOINCREMENT, emp_id INTEGER, type TEXT, from_day TEXT, to_day TEXT,
  reason TEXT, status TEXT DEFAULT 'Pending');
CREATE TABLE IF NOT EXISTS invites(
  id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT, name TEXT, email TEXT, role TEXT, temp_password TEXT);
CREATE TABLE IF NOT EXISTS announcements(
  id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT, title TEXT, body TEXT, author TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS activity(
  id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT, who TEXT, action TEXT, created TEXT);
"""
NEW_COLUMNS = [("active", "INTEGER DEFAULT 1"), ("phone", "TEXT DEFAULT ''"),
               ("joined", "TEXT"), ("review", "TEXT DEFAULT ''")]


# ------------------------------------------------------------------ database
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


def q(sql, args=(), one=False):
    rows = db().execute(sql, args).fetchall()
    return (rows[0] if rows else None) if one else rows


def run(sql, args=()):
    cur = db().execute(sql, args)
    db().commit()
    return cur


def count(sql, args=()):
    return q(sql, args, one=True)[0]


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)
    have = {r[1] for r in conn.execute("PRAGMA table_info(employees)")}
    for name, ddl in NEW_COLUMNS:  # upgrades databases made by older versions
        if name not in have:
            conn.execute(f"ALTER TABLE employees ADD COLUMN {name} {ddl}")
    conn.commit()
    conn.close()


def log(action):
    run("INSERT INTO activity(org_id,who,action,created) VALUES(?,?,?,?)",
        (g.user["org_id"], g.user["name"], action, datetime.now().strftime("%Y-%m-%d %H:%M")))


# ------------------------------------------------- security: csrf, sessions
@app.before_request
def csrf_protect():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if request.method == "POST":
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(sent, session["csrf"]):
            abort(400)


@app.context_processor
def inject_csrf():
    return {"csrf": session.get("csrf", "")}


@app.before_request
def load_user():
    g.user = g.org = None
    uid = session.get("uid")
    if uid:
        g.user = q("SELECT * FROM employees WHERE id=?", (uid,), one=True)
        if g.user and g.user["active"] == 0:
            session.pop("uid")
            g.user = None
        if g.user:
            g.org = q("SELECT * FROM orgs WHERE id=?", (g.user["org_id"],), one=True)


def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if not g.user:
            flash("Please log in first.", "err")
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapper


def roles_required(*roles):
    def deco(view):
        @wraps(view)
        @login_required
        def wrapper(*a, **kw):
            if g.user["role"] not in roles:
                abort(403)
            return view(*a, **kw)
        return wrapper
    return deco


def back(tab, **kw):
    return redirect(url_for("dashboard", tab=tab, **kw))


# --------------------------------------------- public pages, registration
@app.route("/")
def home():
    return render_template("public.html", page="home")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = {k: request.form.get(k, "").strip() for k in
             ("name", "about", "type", "industry", "email", "phone", "admin_name")}
        password = request.form.get("password", "")
        f["email"] = f["email"].lower()
        if not all([f["name"], f["industry"], f["phone"], f["admin_name"], password]) \
                or not EMAIL_RE.match(f["email"]):
            flash("Fill in every field with a valid email address.", "err")
        elif len(password) < 6:
            flash("Password must be at least 6 characters.", "err")
        else:
            org_id = f"ORG{1001 + count('SELECT COUNT(*) FROM orgs')}"
            run("INSERT INTO orgs VALUES(?,?,?,?,?,?,?)", (org_id, f["name"], f["about"], f["type"],
                                                         f["industry"], f["email"], f["phone"]))
            for d in ("Management", "HR", "Engineering", "Sales"):
                run("INSERT INTO depts VALUES(?,?)", (org_id, d))
            run("""INSERT INTO employees(org_id,name,email,pw_hash,role,dept,salary,joined)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (org_id, f["admin_name"], f["email"], generate_password_hash(password),
                 "Admin", "Management", 90000, date.today().isoformat()))
            return render_template("public.html", page="done", org_id=org_id, f=f)
        return render_template("public.html", page="register", f=f)
    return render_template("public.html", page="register", f={})


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        org_id = request.form.get("org_id", "").strip().upper()
        user = request.form.get("username", "").strip().lower()
        emp = q("SELECT * FROM employees WHERE org_id=? AND email=?", (org_id, user), one=True)
        if emp and check_password_hash(emp["pw_hash"], request.form.get("password", "")):
            if emp["active"] == 0:
                flash("This account has been deactivated. Contact your administrator.", "err")
            else:
                session.clear()
                session["uid"] = emp["id"]
                return redirect(url_for("dashboard"))
        else:
            flash("Wrong Organization ID, username or password.", "err")
    return render_template("public.html", page="login")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


# ------------------------------------------------------------ analytics
def leave_days(start, end):
    try:
        return (date.fromisoformat(end) - date.fromisoformat(start)).days + 1
    except ValueError:
        return 0


def leave_used(emp_id):
    rows = q("SELECT from_day,to_day FROM leaves WHERE emp_id=? AND status='Approved' AND from_day LIKE ?",
             (emp_id, f"{date.today().year}%"))
    return sum(leave_days(r["from_day"], r["to_day"]) for r in rows)


def working_days_elapsed():
    d, t, n = date.today().replace(day=1), date.today(), 0
    while d <= t:
        n += d.weekday() < 5
        d += timedelta(days=1)
    return max(n, 1)


def chart_data(oid):
    emps = q(f"SELECT * FROM employees WHERE org_id=? AND {ACTIVE}", (oid,))
    depts = [r["name"] for r in q("SELECT name FROM depts WHERE org_id=? ORDER BY name", (oid,))]
    days = [date.today() - timedelta(days=i) for i in range(6, -1, -1)]
    trend = [count("""SELECT COUNT(*) FROM attendance a JOIN employees e ON e.id=a.emp_id
                      WHERE e.org_id=? AND a.day=?""", (oid, d.isoformat())) for d in days]
    return dict(dept_labels=depts, dept_values=[sum(e["dept"] == d for e in emps) for d in depts],
                trend_labels=[d.strftime("%d %b") for d in days], trend_values=trend,
                rating_values=[sum(e["rating"] == n for e in emps) for n in range(1, 6)])


def analytics(oid):
    emps = q(f"SELECT * FROM employees WHERE org_id=? AND {ACTIVE}", (oid,))
    depts = [r["name"] for r in q("SELECT name FROM depts WHERE org_id=? ORDER BY name", (oid,))]
    rated = [e for e in emps if e["rating"]]
    avg = sum(e["rating"] for e in rated) / len(rated) if rated else 0
    out = []
    for d in depts:
        r = [e["rating"] for e in rated if e["dept"] == d]
        if r and sum(r) / len(r) < 3:
            out.append(("warn", f'Department "{d}" averages below 3 in performance. Consider coaching or a workload review.'))
    wd = working_days_elapsed()
    month = date.today().strftime("%Y-%m") + "%"
    for e in emps:
        used = leave_used(e["id"])
        days = count("SELECT COUNT(*) FROM attendance WHERE emp_id=? AND day LIKE ?", (e["id"], month))
        if used >= ANNUAL_LEAVE * 0.75:
            out.append(("warn", f'{e["name"]} has used {used} of {ANNUAL_LEAVE} leave days this year.'))
        if wd >= 5 and days / wd < 0.5:
            out.append(("warn", f'{e["name"]} has attendance below 50% this month.'))
    pending = count("""SELECT COUNT(*) FROM leaves l JOIN employees e ON e.id=l.emp_id
                       WHERE e.org_id=? AND l.status='Pending'""", (oid,))
    if pending > 2:
        out.append(("info", f"{pending} leave requests are waiting for a decision."))
    if emps and not rated:
        out.append(("info", "No performance ratings yet. Rate employees to unlock performance trends."))
    top = [e["name"] for e in rated if e["rating"] >= 4]
    if top:
        out.append(("good", "Top performers: " + ", ".join(top) + "."))
    if not out:
        out.append(("good", "No alerts. Workforce data looks healthy."))
    attendance = count("""SELECT COUNT(*) FROM attendance a JOIN employees e ON e.id=a.emp_id
                          WHERE e.org_id=?""", (oid,))
    return dict(total=len(emps), avg=avg, insights=out, attendance=attendance)


# ------------------------------------------------------------ dashboard
@app.route("/dashboard")
@login_required
def dashboard():
    u, oid = g.user, g.user["org_id"]
    role = u["role"]
    tab = request.args.get("tab", "overview")
    if tab not in TABS[role]:
        tab = "overview"
    reviewer, hr = role != "Employee", role in ("Admin", "HR")
    today = date.today().isoformat()
    ctx = dict(tab=tab, tabs=TABS[role], roles=ROLES, today=today, reviewer=reviewer,
               annual=ANNUAL_LEAVE, charts=None)
    staff = q(f"SELECT * FROM employees WHERE org_id=? AND {ACTIVE} ORDER BY id", (oid,))
    depts = [r["name"] for r in q("SELECT name FROM depts WHERE org_id=? ORDER BY name", (oid,))]
    ctx["depts"] = depts

    if tab == "overview":
        mine = q("SELECT * FROM attendance WHERE emp_id=? AND day=?", (u["id"], today), one=True)
        month = date.today().strftime("%Y-%m") + "%"
        ctx.update(
            n_emps=len(staff), n_depts=len(depts), mine_today=mine,
            n_pending=count("""SELECT COUNT(*) FROM leaves l JOIN employees e ON e.id=l.emp_id
                               WHERE e.org_id=? AND l.status='Pending' AND (?=1 OR e.id=?)""",
                            (oid, int(reviewer), u["id"])),
            n_today=count("""SELECT COUNT(*) FROM attendance a JOIN employees e ON e.id=a.emp_id
                             WHERE e.org_id=? AND a.day=?""", (oid, today)),
            my_days=count("SELECT COUNT(*) FROM attendance WHERE emp_id=? AND day LIKE ?", (u["id"], month)),
            used=leave_used(u["id"]),
            news=q("SELECT * FROM announcements WHERE org_id=? ORDER BY id DESC LIMIT 3", (oid,)))
        if reviewer:
            ctx["charts"] = chart_data(oid)

    elif tab == "employees":
        qtxt, dept_f = request.args.get("q", "").strip(), request.args.get("dept", "")
        sql, args = "SELECT * FROM employees WHERE org_id=?", [oid]
        if qtxt:
            sql += " AND (name LIKE ? OR email LIKE ?)"
            args += [f"%{qtxt}%"] * 2
        if dept_f:
            sql += " AND dept=?"
            args.append(dept_f)
        ctx.update(emps=q(sql + " ORDER BY id", args), qtxt=qtxt, dept_f=dept_f,
                   invites=q("SELECT * FROM invites WHERE org_id=? ORDER BY id DESC LIMIT 8", (oid,)),
                   edit=q("SELECT * FROM employees WHERE id=? AND org_id=?",
                          (request.args.get("edit", 0), oid), one=True))

    elif tab == "departments":
        ctx["dept_counts"] = {r["dept"]: r["c"] for r in q(
            f"SELECT dept, COUNT(*) c FROM employees WHERE org_id=? AND {ACTIVE} GROUP BY dept", (oid,))}

    elif tab == "attendance":
        ctx["mine_today"] = q("SELECT * FROM attendance WHERE emp_id=? AND day=?", (u["id"], today), one=True)
        where, args = ("e.org_id=?", (oid,)) if reviewer else ("e.id=?", (u["id"],))
        ctx["records"] = q(f"""SELECT a.*, e.name FROM attendance a JOIN employees e ON e.id=a.emp_id
                               WHERE {where} ORDER BY a.id DESC LIMIT 25""", args)
        if reviewer:
            wd, month = working_days_elapsed(), date.today().strftime("%Y-%m") + "%"
            ctx["summary"] = [dict(
                name=e["name"], dept=e["dept"],
                days=(n := count("SELECT COUNT(*) FROM attendance WHERE emp_id=? AND day LIKE ?", (e["id"], month))),
                pct=min(100, round(n / wd * 100))) for e in staff]

    elif tab == "leave":
        where, args = ("e.org_id=?", (oid,)) if reviewer else ("e.id=?", (u["id"],))
        rows = q(f"""SELECT l.*, e.name FROM leaves l JOIN employees e ON e.id=l.emp_id
                     WHERE {where} ORDER BY l.id DESC""", args)
        ctx.update(leaves=[dict(r, days=leave_days(r["from_day"], r["to_day"])) for r in rows],
                   used=leave_used(u["id"]))

    elif tab == "payroll":
        people = staff if hr else [u]
        ctx["payroll"] = [dict(id=e["id"], name=e["name"], dept=e["dept"], gross=e["salary"],
                               tax=round(e["salary"] * .10), pf=round(e["salary"] * .05),
                               net=e["salary"] - round(e["salary"] * .10) - round(e["salary"] * .05))
                          for e in people]
        ctx["total_net"] = sum(p["net"] for p in ctx["payroll"])

    elif tab == "performance":
        ctx["emps"] = staff if reviewer else [u]

    elif tab == "announcements":
        ctx["news"] = q("SELECT * FROM announcements WHERE org_id=? ORDER BY id DESC", (oid,))

    elif tab == "analytics":
        ctx.update(a=analytics(oid), charts=chart_data(oid))

    elif tab == "reports":
        ctx.update(
            a=analytics(oid), charts=chart_data(oid), emps=staff,
            role_counts=[sum(e["role"] == r for e in staff) for r in ROLES],
            gross=sum(e["salary"] for e in staff),
            leave_counts=[count("""SELECT COUNT(*) FROM leaves l JOIN employees e ON e.id=l.emp_id
                                   WHERE e.org_id=? AND l.status=?""", (oid, s))
                          for s in ("Approved", "Rejected", "Pending")],
            report_rows=[dict(
                name=e["name"], dept=e["dept"], role=e["role"], rating=e["rating"] or "—",
                leaves=leave_used(e["id"]),
                days=count("SELECT COUNT(*) FROM attendance WHERE emp_id=?", (e["id"],))) for e in staff])

    elif tab == "activity":
        ctx["logs"] = q("SELECT * FROM activity WHERE org_id=? ORDER BY id DESC LIMIT 100", (oid,))

    return render_template("dashboard.html", **ctx)


# ------------------------------------------------ employees + accounts
def create_account(oid, name, email, dept, role, salary, phone=""):
    """Create an employee account with a temporary password and an invitation record."""
    temp = secrets.token_urlsafe(6)
    cur = run("""INSERT INTO employees(org_id,name,email,pw_hash,role,dept,salary,phone,joined)
                 VALUES(?,?,?,?,?,?,?,?,?)""",
              (oid, name, email, generate_password_hash(temp), role, dept, salary, phone,
               date.today().isoformat()))
    run("INSERT INTO invites(org_id,name,email,role,temp_password) VALUES(?,?,?,?,?)",
        (oid, name, email, role, temp))
    # Hook: send a real email here (smtplib) instead of the on-screen outbox.
    return cur.lastrowid


def email_taken(oid, email):
    return q("SELECT 1 FROM employees WHERE org_id=? AND email=?", (oid, email), one=True)


@app.post("/employees/add")
@roles_required("Admin", "HR")
def add_employee():
    oid, f = g.user["org_id"], request.form
    name, email = f.get("name", "").strip(), f.get("email", "").strip().lower()
    role, dept = f.get("role", "Employee"), f.get("dept", "General")
    if not name or not EMAIL_RE.match(email) or role not in ROLES:
        flash("Enter a name, a valid email and a valid role.", "err")
    elif role == "Admin" and g.user["role"] != "Admin":
        flash("Only an Admin can create another Admin.", "err")
    elif email_taken(oid, email):
        flash("That email already has an account.", "err")
    else:
        create_account(oid, name, email, dept, role, float(f.get("salary") or 0), f.get("phone", ""))
        log(f"Added employee {name} ({role})")
        flash(f"Account created for {name}. Invitation is in the outbox.")
    return back("employees")


@app.post("/employees/import")
@roles_required("Admin", "HR")
def import_employees():
    oid = g.user["org_id"]
    upload = request.files.get("file")
    text = upload.read().decode("utf-8-sig", "ignore") if upload and upload.filename \
        else request.form.get("rows", "")
    ok, bad = 0, []
    for i, row in enumerate(csv.reader(io.StringIO(text)), start=1):
        row = [c.strip() for c in row]
        if not row or not any(row) or (i == 1 and row[0].lower() == "name"):
            continue
        row += [""] * (5 - len(row))
        name, email, dept, role, salary = row[:5]
        email = email.lower()
        role = next((r for r in ROLES if r.lower() == role.lower()), None)
        try:
            salary = float(salary)
        except ValueError:
            salary = None
        if (not name or not EMAIL_RE.match(email) or not role or salary is None
                or (role == "Admin" and g.user["role"] != "Admin") or email_taken(oid, email)):
            bad.append(i)
            continue
        dept = dept or "General"
        run("INSERT OR IGNORE INTO depts VALUES(?,?)", (oid, dept))
        create_account(oid, name, email, dept, role, salary)
        ok += 1
    log(f"Imported {ok} employees from CSV")
    msg = f"Imported {ok} employee(s) and created their accounts."
    if bad:
        msg += f" Rejected rows: {', '.join(map(str, bad))} (invalid data or duplicate)."
    flash(msg, "err" if bad and not ok else "ok")
    return back("employees")


def target_employee():
    emp = q("SELECT * FROM employees WHERE id=? AND org_id=?",
            (request.form.get("emp_id"), g.user["org_id"]), one=True)
    if emp and emp["role"] == "Admin" and g.user["role"] != "Admin":
        return None  # HR cannot touch Admin accounts
    return emp


@app.post("/employees/edit")
@roles_required("Admin", "HR")
def edit_employee():
    emp, f = target_employee(), request.form
    if not emp or not f.get("name", "").strip():
        flash("Cannot update that employee.", "err")
        return back("employees")
    run("UPDATE employees SET name=?, dept=?, phone=?, salary=? WHERE id=?",
        (f["name"].strip(), f.get("dept", emp["dept"]), f.get("phone", "").strip(),
         float(f.get("salary") or 0), emp["id"]))
    log(f"Updated employee {f['name'].strip()}")
    flash("Employee updated.")
    return back("employees")


@app.post("/employees/role")
@roles_required("Admin")
def change_role():
    emp, role = target_employee(), request.form.get("role")
    if emp and role in ROLES and emp["email"] != g.org["email"]:
        run("UPDATE employees SET role=? WHERE id=?", (role, emp["id"]))
        log(f"Changed role of {emp['name']} to {role}")
        flash("Role updated.")
    else:
        flash("Cannot change that role.", "err")
    return back("employees")


@app.post("/employees/reset")
@roles_required("Admin", "HR")
def reset_password():
    emp = target_employee()
    if not emp:
        flash("Cannot reset that password.", "err")
        return back("employees")
    temp = secrets.token_urlsafe(6)
    run("UPDATE employees SET pw_hash=? WHERE id=?", (generate_password_hash(temp), emp["id"]))
    run("INSERT INTO invites(org_id,name,email,role,temp_password) VALUES(?,?,?,?,?)",
        (emp["org_id"], emp["name"], emp["email"], emp["role"], temp))
    log(f"Reset password for {emp['name']}")
    flash(f"New temporary password created for {emp['name']}. See the invitation outbox.")
    return back("employees")


@app.post("/employees/toggle")
@roles_required("Admin")
def toggle_employee():
    emp = target_employee()
    if not emp or emp["id"] == g.user["id"] or emp["email"] == g.org["email"]:
        flash("Cannot change that account.", "err")
    else:
        new = 0 if emp["active"] != 0 else 1
        run("UPDATE employees SET active=? WHERE id=?", (new, emp["id"]))
        log(f"{'Reactivated' if new else 'Deactivated'} {emp['name']}")
        flash("Account reactivated." if new else "Account deactivated. They can no longer log in.")
    return back("employees")


@app.post("/demo/load")
@roles_required("Admin")
def load_demo():
    oid, rnd = g.user["org_id"], random.Random(7)
    people = [("Priya Nair", "Engineering", "Employee", 52000), ("Arun Kumar", "Sales", "Manager", 65000),
              ("Meena Iyer", "HR", "HR", 58000), ("Ravi Das", "Engineering", "Employee", 47000),
              ("Sara Khan", "Sales", "Employee", 41000), ("Vikram Rao", "Engineering", "Manager", 72000)]
    added = 0
    for name, dept, role, salary in people:
        email = name.split()[0].lower() + "@demo.example"
        if email_taken(oid, email):
            continue
        eid = create_account(oid, name, email, dept, role, salary)
        run("UPDATE employees SET rating=? WHERE id=?", (rnd.choice([2, 3, 4, 4, 5]), eid))
        for i in range(1, 7):
            day = date.today() - timedelta(days=i)
            if day.weekday() < 5 and rnd.random() > .15:
                run("INSERT INTO attendance(emp_id,day,check_in,check_out) VALUES(?,?,?,?)",
                    (eid, day.isoformat(), rnd.choice(["09:02", "09:10", "09:45"]), "17:30"))
        if rnd.random() > .4:
            d = (date.today() + timedelta(days=rnd.randint(2, 9))).isoformat()
            run("INSERT INTO leaves(emp_id,type,from_day,to_day,reason,status) VALUES(?,?,?,?,?,?)",
                (eid, rnd.choice(["Casual", "Sick", "Annual"]), d, d, "Personal work", "Pending"))
        added += 1
    log(f"Loaded {added} demo employees")
    flash(f"Added {added} demo employees with attendance, leave and ratings.")
    return back("employees")


@app.post("/departments/add")
@roles_required("Admin", "HR")
def add_department():
    name = request.form.get("name", "").strip()
    if not name:
        flash("Enter a department name.", "err")
    elif q("SELECT 1 FROM depts WHERE org_id=? AND name=?", (g.user["org_id"], name), one=True):
        flash("That department already exists.", "err")
    else:
        run("INSERT INTO depts VALUES(?,?)", (g.user["org_id"], name))
        log(f"Added department {name}")
        flash("Department added.")
    return back("departments")


# ------------------------------------------------ management modules
@app.post("/attendance/in")
@login_required
def check_in():
    today = date.today().isoformat()
    if not q("SELECT 1 FROM attendance WHERE emp_id=? AND day=?", (g.user["id"], today), one=True):
        run("INSERT INTO attendance(emp_id,day,check_in) VALUES(?,?,?)",
            (g.user["id"], today, datetime.now().strftime("%H:%M")))
        flash("Checked in. Have a productive day!")
    return back("attendance")


@app.post("/attendance/out")
@login_required
def check_out():
    run("UPDATE attendance SET check_out=? WHERE emp_id=? AND day=? AND check_out IS NULL",
        (datetime.now().strftime("%H:%M"), g.user["id"], date.today().isoformat()))
    flash("Checked out.")
    return back("attendance")


@app.post("/leave/apply")
@login_required
def apply_leave():
    f = request.form
    start, end = f.get("from_day", ""), f.get("to_day", "")
    days = leave_days(start, end)
    if days < 1:
        flash("Choose valid dates. The end date cannot be before the start date.", "err")
    elif leave_used(g.user["id"]) + days > ANNUAL_LEAVE and f.get("type") != "Sick":
        flash(f"This would exceed your {ANNUAL_LEAVE}-day annual leave balance.", "err")
    else:
        run("INSERT INTO leaves(emp_id,type,from_day,to_day,reason) VALUES(?,?,?,?,?)",
            (g.user["id"], f.get("type", "Casual"), start, end, f.get("reason", "").strip()))
        flash(f"Leave request for {days} day(s) submitted.")
    return back("leave")


@app.post("/leave/decide")
@roles_required("Admin", "HR", "Manager")
def decide_leave():
    status = request.form.get("status")
    leave = q("""SELECT l.*, e.name FROM leaves l JOIN employees e ON e.id=l.emp_id
                 WHERE l.id=? AND e.org_id=?""", (request.form.get("leave_id"), g.user["org_id"]), one=True)
    if leave and status in ("Approved", "Rejected") and leave["emp_id"] != g.user["id"]:
        run("UPDATE leaves SET status=? WHERE id=?", (status, leave["id"]))
        log(f"{status} leave for {leave['name']}")
        flash(f"Leave {status.lower()}.")
    else:
        flash("Cannot update that request.", "err")
    return back("leave")


@app.post("/performance/rate")
@roles_required("Admin", "HR", "Manager")
def rate():
    try:
        rating = int(request.form.get("rating", 0))
    except ValueError:
        rating = -1
    if 0 <= rating <= 5:
        run("UPDATE employees SET rating=?, review=? WHERE id=? AND org_id=?",
            (rating, request.form.get("review", "").strip()[:300], request.form.get("emp_id"),
             g.user["org_id"]))
        log(f"Saved performance review (rating {rating})")
        flash("Performance review saved.")
    return back("performance")


@app.post("/announcements/add")
@roles_required("Admin", "HR")
def add_announcement():
    title, body = request.form.get("title", "").strip(), request.form.get("body", "").strip()
    if title and body:
        run("INSERT INTO announcements(org_id,title,body,author,created) VALUES(?,?,?,?,?)",
            (g.user["org_id"], title, body, g.user["name"], datetime.now().strftime("%d %b %Y")))
        log(f"Posted announcement: {title}")
        flash("Announcement published to everyone.")
    else:
        flash("Enter a title and a message.", "err")
    return back("announcements")


@app.post("/announcements/delete")
@roles_required("Admin", "HR")
def delete_announcement():
    run("DELETE FROM announcements WHERE id=? AND org_id=?",
        (request.form.get("id"), g.user["org_id"]))
    flash("Announcement removed.")
    return back("announcements")


# ------------------------------------------------ profile
@app.post("/profile/update")
@login_required
def update_profile():
    run("UPDATE employees SET phone=? WHERE id=?", (request.form.get("phone", "").strip(), g.user["id"]))
    flash("Profile updated.")
    return back("profile")


@app.post("/profile/password")
@login_required
def change_password():
    cur, new, conf = (request.form.get(k, "") for k in ("current", "new", "confirm"))
    if not check_password_hash(g.user["pw_hash"], cur):
        flash("Current password is incorrect.", "err")
    elif len(new) < 6:
        flash("New password must be at least 6 characters.", "err")
    elif new != conf:
        flash("New passwords do not match.", "err")
    else:
        run("UPDATE employees SET pw_hash=? WHERE id=?", (generate_password_hash(new), g.user["id"]))
        log("Changed own password")
        flash("Password changed.")
    return back("profile")


# ------------------------------------------------ exports and payslips
def csv_response(name, header, rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    w.writerows(rows)
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={name}"})


@app.get("/export/employees.csv")
@roles_required("Admin", "HR")
def export_employees():
    rows = q("SELECT * FROM employees WHERE org_id=? ORDER BY id", (g.user["org_id"],))
    return csv_response("employees.csv", ["ID", "Name", "Email", "Department", "Role", "Salary", "Phone",
                                          "Joined", "Status"],
                        [[e["id"], e["name"], e["email"], e["dept"], e["role"], e["salary"], e["phone"],
                          e["joined"], "Inactive" if e["active"] == 0 else "Active"] for e in rows])


@app.get("/export/payroll.csv")
@roles_required("Admin", "HR")
def export_payroll():
    rows = q(f"SELECT * FROM employees WHERE org_id=? AND {ACTIVE} ORDER BY id", (g.user["org_id"],))
    return csv_response("payroll.csv", ["Name", "Gross", "Tax (10%)", "PF (5%)", "Net pay"],
                        [[e["name"], e["salary"], round(e["salary"] * .1), round(e["salary"] * .05),
                          e["salary"] - round(e["salary"] * .1) - round(e["salary"] * .05)] for e in rows])


@app.get("/export/attendance.csv")
@roles_required("Admin", "HR", "Manager")
def export_attendance():
    rows = q("""SELECT e.name, a.day, a.check_in, a.check_out FROM attendance a
                JOIN employees e ON e.id=a.emp_id WHERE e.org_id=? ORDER BY a.day DESC""",
             (g.user["org_id"],))
    return csv_response("attendance.csv", ["Employee", "Date", "Check in", "Check out"],
                        [[r["name"], r["day"], r["check_in"], r["check_out"] or ""] for r in rows])


@app.get("/payslip/<int:emp_id>")
@login_required
def payslip(emp_id):
    emp = q("SELECT * FROM employees WHERE id=? AND org_id=?", (emp_id, g.user["org_id"]), one=True)
    if not emp or (emp_id != g.user["id"] and g.user["role"] not in ("Admin", "HR")):
        abort(404)
    gross, tax, pf = emp["salary"], round(emp["salary"] * .10), round(emp["salary"] * .05)
    return render_template("payslip.html", emp=emp, gross=gross, tax=tax, pf=pf,
                           net=gross - tax - pf, month=date.today().strftime("%B %Y"))


init_db()

if __name__ == "__main__":
    app.run(debug=True)
