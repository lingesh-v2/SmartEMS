"""SMARTEMS - Smart Employee Management System (Flask + SQLite).

Run:  pip install -r requirements.txt
      python app.py          ->  http://127.0.0.1:5000
"""
import csv
import io
import os
import re
import secrets
import sqlite3
from datetime import date, datetime
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-me-in-production")
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "smartems.db")

ROLES = ["Admin", "HR", "Manager", "Employee"]
ALL_TABS = ["overview", "employees", "departments", "attendance", "leave",
            "payroll", "performance", "analytics", "reports"]
TABS = {
    "Admin": ALL_TABS,
    "HR": ALL_TABS,
    "Manager": ["overview", "attendance", "leave", "performance", "analytics", "reports"],
    "Employee": ["overview", "attendance", "leave", "payroll", "performance"],
}
TAB_LABELS = {"analytics": "AI Analytics"}
EMAIL_RE = re.compile(r"^\S+@\S+\.\S+$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs(
  id TEXT PRIMARY KEY, name TEXT, about TEXT, type TEXT, industry TEXT,
  email TEXT, phone TEXT);
CREATE TABLE IF NOT EXISTS employees(
  id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT, name TEXT, email TEXT,
  pw_hash TEXT, role TEXT, dept TEXT, salary REAL DEFAULT 0, rating INTEGER DEFAULT 0,
  UNIQUE(org_id, email));
CREATE TABLE IF NOT EXISTS depts(org_id TEXT, name TEXT, UNIQUE(org_id, name));
CREATE TABLE IF NOT EXISTS attendance(
  id INTEGER PRIMARY KEY AUTOINCREMENT, emp_id INTEGER, day TEXT,
  check_in TEXT, check_out TEXT);
CREATE TABLE IF NOT EXISTS leaves(
  id INTEGER PRIMARY KEY AUTOINCREMENT, emp_id INTEGER, type TEXT,
  from_day TEXT, to_day TEXT, reason TEXT, status TEXT DEFAULT 'Pending');
CREATE TABLE IF NOT EXISTS invites(
  id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT, name TEXT, email TEXT,
  role TEXT, temp_password TEXT);
"""


# ------------------------------------------------------------------ database
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


def q(sql, args=(), one=False):
    cur = db().execute(sql, args)
    rows = cur.fetchall()
    return (rows[0] if rows else None) if one else rows


def run(sql, args=()):
    cur = db().execute(sql, args)
    db().commit()
    return cur


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()


# ------------------------------------------------------------- auth helpers
@app.before_request
def load_user():
    g.user = g.org = None
    uid = session.get("uid")
    if uid:
        g.user = q("SELECT * FROM employees WHERE id=?", (uid,), one=True)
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


def back(tab):
    return redirect(url_for("dashboard", tab=tab))


# ------------------------------------------- 1-3. public pages, registration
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
            return render_template("public.html", page="register", f=f)
        count = q("SELECT COUNT(*) c FROM orgs", one=True)["c"]
        org_id = f"ORG{1001 + count}"
        run("INSERT INTO orgs VALUES(?,?,?,?,?,?,?)",
            (org_id, f["name"], f["about"], f["type"], f["industry"], f["email"], f["phone"]))
        for d in ("Management", "HR", "Engineering", "Sales"):
            run("INSERT INTO depts VALUES(?,?)", (org_id, d))
        run("INSERT INTO employees(org_id,name,email,pw_hash,role,dept,salary) VALUES(?,?,?,?,?,?,?)",
            (org_id, f["admin_name"], f["email"], generate_password_hash(password),
             "Admin", "Management", 90000))
        return render_template("public.html", page="done", org_id=org_id, f=f)
    return render_template("public.html", page="register", f={})


# ----------------------------------------------------------- 4/7. login
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        org_id = request.form.get("org_id", "").strip().upper()
        user = request.form.get("username", "").strip().lower()
        pw = request.form.get("password", "")
        emp = q("SELECT * FROM employees WHERE org_id=? AND email=?", (org_id, user), one=True)
        if emp and check_password_hash(emp["pw_hash"], pw):
            session.clear()
            session["uid"] = emp["id"]
            return redirect(url_for("dashboard"))
        flash("Wrong Organization ID, username or password.", "err")
    return render_template("public.html", page="login")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


# ------------------------------------------------ 8-11. role dashboards
def analytics(oid):
    emps = q("SELECT * FROM employees WHERE org_id=?", (oid,))
    depts = [r["name"] for r in q("SELECT name FROM depts WHERE org_id=? ORDER BY name", (oid,))]
    rated = [e for e in emps if e["rating"]]
    avg = sum(e["rating"] for e in rated) / len(rated) if rated else 0
    insights = []
    for d in depts:
        r = [e["rating"] for e in rated if e["dept"] == d]
        if r and sum(r) / len(r) < 3:
            insights.append(f'Department "{d}" averages below 3 in performance. Consider coaching or workload review.')
    for e in emps:
        leaves = q("SELECT COUNT(*) c FROM leaves WHERE emp_id=? AND status='Approved'", (e["id"],), one=True)["c"]
        days = q("SELECT COUNT(*) c FROM attendance WHERE emp_id=?", (e["id"],), one=True)["c"]
        if leaves >= 3:
            insights.append(f'{e["name"]} has taken {leaves} approved leaves. Check in on workload or wellbeing.')
        if 0 < days < 2:
            insights.append(f'{e["name"]} has very few attendance records so far.')
    pending = q("""SELECT COUNT(*) c FROM leaves l JOIN employees e ON e.id=l.emp_id
                   WHERE e.org_id=? AND l.status='Pending'""", (oid,), one=True)["c"]
    if pending > 2:
        insights.append(f"{pending} leave requests are waiting for a decision.")
    if emps and not rated:
        insights.append("No performance ratings yet. Rate employees to unlock performance trends.")
    top = [e["name"] for e in rated if e["rating"] >= 4]
    if top:
        insights.append("Top performers: " + ", ".join(top) + ".")
    if not insights:
        insights.append("No alerts. Workforce data looks healthy.")
    counts = [(d, sum(1 for e in emps if e["dept"] == d)) for d in depts]
    att = q("""SELECT COUNT(*) c FROM attendance a JOIN employees e ON e.id=a.emp_id
               WHERE e.org_id=?""", (oid,), one=True)["c"]
    return dict(total=len(emps), avg=avg, counts=counts, insights=insights,
                max=max([c for _, c in counts] + [1]), attendance=att)


@app.route("/dashboard")
@login_required
def dashboard():
    u, oid = g.user, g.user["org_id"]
    tab = request.args.get("tab", "overview")
    if tab not in TABS[u["role"]]:
        tab = "overview"
    reviewer = u["role"] != "Employee"
    ctx = dict(tab=tab, tabs=TABS[u["role"]], labels=TAB_LABELS, roles=ROLES, today=date.today().isoformat())
    if tab == "overview":
        ctx.update(
            n_emps=q("SELECT COUNT(*) c FROM employees WHERE org_id=?", (oid,), one=True)["c"],
            n_depts=q("SELECT COUNT(*) c FROM depts WHERE org_id=?", (oid,), one=True)["c"],
            n_pending=q("""SELECT COUNT(*) c FROM leaves l JOIN employees e ON e.id=l.emp_id
                           WHERE e.org_id=? AND l.status='Pending' AND (?=1 OR e.id=?)""",
                        (oid, int(reviewer), u["id"]), one=True)["c"],
            n_today=q("""SELECT COUNT(*) c FROM attendance a JOIN employees e ON e.id=a.emp_id
                         WHERE e.org_id=? AND a.day=?""", (oid, date.today().isoformat()), one=True)["c"])
    if tab in ("employees", "payroll", "performance", "reports"):
        emps = q("SELECT * FROM employees WHERE org_id=? ORDER BY id", (oid,))
        ctx["emps"] = emps if (reviewer and (tab != "payroll" or u["role"] in ("Admin", "HR"))) else [u]
    if tab in ("employees", "departments"):
        ctx["depts"] = [r["name"] for r in q("SELECT name FROM depts WHERE org_id=? ORDER BY name", (oid,))]
        ctx["dept_counts"] = {r["dept"]: r["c"] for r in q(
            "SELECT dept, COUNT(*) c FROM employees WHERE org_id=? GROUP BY dept", (oid,))}
    if tab == "employees":
        ctx["invites"] = q("SELECT * FROM invites WHERE org_id=? ORDER BY id DESC LIMIT 8", (oid,))
    if tab == "attendance":
        ctx["mine_today"] = q("SELECT * FROM attendance WHERE emp_id=? AND day=?",
                              (u["id"], ctx["today"]), one=True)
        where, args = ("e.org_id=?", (oid,)) if reviewer else ("e.id=?", (u["id"],))
        ctx["records"] = q(f"""SELECT a.*, e.name FROM attendance a JOIN employees e ON e.id=a.emp_id
                               WHERE {where} ORDER BY a.id DESC LIMIT 25""", args)
    if tab == "leave":
        where, args = ("e.org_id=?", (oid,)) if reviewer else ("e.id=?", (u["id"],))
        ctx["leaves"] = q(f"""SELECT l.*, e.name FROM leaves l JOIN employees e ON e.id=l.emp_id
                              WHERE {where} ORDER BY l.id DESC""", args)
    if tab == "payroll":
        ctx["payroll"] = [dict(name=e["name"], gross=e["salary"], tax=round(e["salary"] * .10),
                               pf=round(e["salary"] * .05),
                               net=e["salary"] - round(e["salary"] * .10) - round(e["salary"] * .05))
                          for e in ctx["emps"]]
    if tab == "analytics":
        ctx["a"] = analytics(oid)
    if tab == "reports":
        emps = ctx["emps"]
        ctx["role_counts"] = [sum(1 for e in emps if e["role"] == r) for r in ROLES]
        ctx["gross"] = sum(e["salary"] for e in emps)
        ctx["leave_counts"] = [q("""SELECT COUNT(*) c FROM leaves l JOIN employees e ON e.id=l.emp_id
                                    WHERE e.org_id=? AND l.status=?""", (oid, s), one=True)["c"]
                               for s in ("Approved", "Rejected", "Pending")]
        ctx["report_rows"] = [dict(
            name=e["name"], dept=e["dept"], role=e["role"], rating=e["rating"] or "—",
            leaves=q("SELECT COUNT(*) c FROM leaves WHERE emp_id=? AND status='Approved'", (e["id"],), one=True)["c"],
            days=q("SELECT COUNT(*) c FROM attendance WHERE emp_id=?", (e["id"],), one=True)["c"]) for e in emps]
        ctx["a"] = analytics(oid)
    return render_template("dashboard.html", **ctx)


# ----------------------------------- 5/6. employees + automatic accounts
def create_account(oid, name, email, dept, role, salary):
    """Create employee account with a temporary password and an invitation record."""
    temp = secrets.token_urlsafe(6)
    run("INSERT INTO employees(org_id,name,email,pw_hash,role,dept,salary) VALUES(?,?,?,?,?,?,?)",
        (oid, name, email, generate_password_hash(temp), role, dept, salary))
    run("INSERT INTO invites(org_id,name,email,role,temp_password) VALUES(?,?,?,?,?)",
        (oid, name, email, role, temp))
    # Hook: send a real email here (smtplib) instead of the on-screen outbox.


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
    elif q("SELECT 1 FROM employees WHERE org_id=? AND email=?", (oid, email), one=True):
        flash("That email already has an account.", "err")
    else:
        create_account(oid, name, email, dept, role, float(f.get("salary") or 0))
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
                or (role == "Admin" and g.user["role"] != "Admin")
                or q("SELECT 1 FROM employees WHERE org_id=? AND email=?", (oid, email), one=True)):
            bad.append(i)
            continue
        dept = dept or "General"
        run("INSERT OR IGNORE INTO depts VALUES(?,?)", (oid, dept))
        create_account(oid, name, email, dept, role, salary)
        ok += 1
    msg = f"Imported {ok} employee(s) and created their accounts."
    if bad:
        msg += f" Rejected rows: {', '.join(map(str, bad))} (invalid data or duplicate)."
    flash(msg, "err" if bad and not ok else "ok")
    return back("employees")


@app.post("/employees/role")
@roles_required("Admin")
def change_role():
    emp_id, role = request.form.get("emp_id"), request.form.get("role")
    emp = q("SELECT * FROM employees WHERE id=? AND org_id=?", (emp_id, g.user["org_id"]), one=True)
    if emp and role in ROLES and emp["email"] != g.org["email"]:
        run("UPDATE employees SET role=? WHERE id=?", (role, emp["id"]))
        flash("Role updated.")
    else:
        flash("Cannot change that role.", "err")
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
        flash("Department added.")
    return back("departments")


# ------------------------------------------------ 9. management modules
@app.post("/attendance/in")
@login_required
def check_in():
    today = date.today().isoformat()
    if not q("SELECT 1 FROM attendance WHERE emp_id=? AND day=?", (g.user["id"], today), one=True):
        run("INSERT INTO attendance(emp_id,day,check_in) VALUES(?,?,?)",
            (g.user["id"], today, datetime.now().strftime("%H:%M")))
        flash("Checked in.")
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
    if not start or not end or end < start:
        flash("Choose valid dates. The end date cannot be before the start date.", "err")
    else:
        run("INSERT INTO leaves(emp_id,type,from_day,to_day,reason) VALUES(?,?,?,?,?)",
            (g.user["id"], f.get("type", "Casual"), start, end, f.get("reason", "").strip()))
        flash("Leave request submitted.")
    return back("leave")


@app.post("/leave/decide")
@roles_required("Admin", "HR", "Manager")
def decide_leave():
    status = request.form.get("status")
    leave = q("""SELECT l.* FROM leaves l JOIN employees e ON e.id=l.emp_id
                 WHERE l.id=? AND e.org_id=?""", (request.form.get("leave_id"), g.user["org_id"]), one=True)
    if leave and status in ("Approved", "Rejected") and leave["emp_id"] != g.user["id"]:
        run("UPDATE leaves SET status=? WHERE id=?", (status, leave["id"]))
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
        run("UPDATE employees SET rating=? WHERE id=? AND org_id=?",
            (rating, request.form.get("emp_id"), g.user["org_id"]))
        flash("Rating saved.")
    return back("performance")


init_db()

if __name__ == "__main__":
    app.run(debug=True)
