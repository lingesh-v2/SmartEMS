# SmartEMS – Smart Employee Management System (Pro edition)

Tagline: Smarter People | Better Workforce. Logo files are in static/.

## Run
```
python -m venv venv
venv\Scripts\activate        # Windows  (Mac/Linux: source venv/bin/activate)
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000. For a quick demo: register an organization, log in as Admin,
open Employees and click **Load demo data**.

## Features
- Organization registration, unique Organization ID, separate workspace per organization
- Add employees manually or by CSV, automatic accounts, invitation outbox, password reset
- Role-based access: Admin, HR, Manager, Employee
- Employee search, edit, deactivate/reactivate, role change
- Attendance with late marks and monthly attendance %, leave with yearly balance and approvals
- Payroll with printable payslips, performance ratings with review comments
- Announcements, activity log (Admin), profile page and change password
- AI analytics with charts and smart alerts, reports with CSV export and print
- Dark mode, responsive layout, CSRF protection, hashed passwords

## Files
- app.py – routes, SQLite database, access control, analytics
- templates/ – base layout, public pages, dashboard, payslip
- static/style.css – design system
- smartems.db – created automatically (upgrades older databases automatically)

## Deploy (Render)
Build: `pip install -r requirements.txt`   Start: `gunicorn app:app`
Set the SECRET_KEY environment variable. Use a hosted database for permanent data.
