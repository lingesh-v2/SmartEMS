# SMARTEMS – Smart Employee Management System (Flask)

## Run
```
python -m venv venv
venv\Scripts\activate        # Windows   (Mac/Linux: source venv/bin/activate)
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

## Flow
Register organization -> get Organization ID -> login -> add employees (manual / CSV)
-> automatic accounts with temporary passwords (invitation outbox) -> role-based login
-> Admin / HR / Manager / Employee dashboards -> Employees, Departments, Attendance,
Leave, Payroll, Performance -> AI Analytics -> Reports.

## Files
- app.py – Flask routes, SQLite database, role checks, analytics
- templates/ – base, public pages, dashboard
- static/style.css – styling
- smartems.db – created automatically on first run

## Notes
Passwords are hashed. Set SECRET_KEY as an environment variable before real use.
Add CSRF protection and real email sending before production.
Sample CSV: Priya Nair,priya@example.com,Engineering,Employee,42000
