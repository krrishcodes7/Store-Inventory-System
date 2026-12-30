# StockFlow — Store Inventory Management System

A full-stack Flask web application for managing campus store inventory, tracking product assignments to students, monitoring low-stock and overdue alerts, and exporting analytics reports.

## Features

- **Authentication & Security**
  - Password hashing with Werkzeug (`generate_password_hash` / `check_password_hash`)
  - Session-based login with role-based access control (Admin / Staff)
  - CSRF protection across all forms and AJAX requests (`Flask-WTF`)
  - Demo mode support so recruiters can explore safely with 1-click auto-fill
- **Dashboard (`/`)**
  - Real-time KPI cards (Total Products, Units in Stock, Active Assignments, Low Stock Alerts)
  - Category distribution doughnut chart (`Chart.js`)
  - Recent assignment history and active student assignment tracker
- **Inventory Store (`/store`)**
  - Add, edit, and delete products (supports quantity down to `0`)
  - Live search, category filter, and stock status filter
  - Visual stock-level health meters and low-stock badges
- **Student Management (`/students`)**
  - Register and remove students with roll number & email validation
  - Assign available products (auto-decrements stock) and process returns (auto-restores stock)
  - Search by name/roll number and filter by department
- **Reports & Analytics (`/reports`)**
  - Interactive charts: Products by Category, Students by Department, and 30-day Stock Levels Trend (`/api/analytics`)
  - One-click CSV exports (`/export/products`, `/export/students`)
- **Notifications (`/notifications`)**
  - Low-stock warnings with direct restock shortcuts
  - Overdue return alerts (> 30 days)
- **Activity Logs (`/activity_logs`) & Settings (`/settings`)**
  - Paginated admin audit trail of logins, stock updates, and assignments
  - System overview and password management (locked when `DEMO_MODE=true`)

## Demo Login Credentials

- **Username:** `admin`
- **Password:** `admin`

*(Configurable via `ADMIN_USERNAME` and `ADMIN_PASSWORD` environment variables.)*

## Local Setup

```bash
git clone https://github.com/krrishcodes7/Store-Inventory-System.git
cd Store-Inventory-System
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser. Database tables and realistic sample data are created automatically on first run.

## Deploy Live (Free Resume Link)

### Option 1: Render (Recommended — Auto-deploys from GitHub)

This repo includes `render.yaml`, `Procfile`, and `runtime.txt` preconfigured for Render.

1. Push this repo to GitHub.
2. Go to [render.com](https://render.com) → **New +** → **Blueprint** (or **Web Service**).
3. Connect `krrishcodes7/Store-Inventory-System`.
4. Render automatically reads `render.yaml`, generates a secure `SECRET_KEY`, sets `SESSION_COOKIE_SECURE=true`, and starts Gunicorn with a `/health` check.
5. Copy your live HTTPS URL (e.g., `https://store-inventory-system.onrender.com`) onto your resume!

> **Note:** Render's free tier sleeps after ~15 minutes of inactivity and wakes in ~30–60 seconds. Local SQLite resets on redeploy and automatically re-seeds sample data; to persist user edits across deploys, attach a free PostgreSQL database and set `DATABASE_URL` in Render's Environment tab.

### Option 2: PythonAnywhere (No cold start + persistent SQLite)

1. Create a free account at [pythonanywhere.com](https://www.pythonanywhere.com).
2. Clone the repo in a Bash console and install requirements in a virtualenv.
3. Add a **Web App** (Manual config, Python 3.12), point the WSGI file to `from app import app as application`, and reload.

## Project Structure

```text
Store-Inventory-System/
├── app.py                  # Flask application, models, routes, auto-seeding
├── requirements.txt        # Clean production dependencies
├── render.yaml             # Render Blueprint deployment config
├── Procfile                # Gunicorn startup command
├── runtime.txt             # Python version pin for PaaS hosts
├── .env.example            # Sample environment variables
├── static/
│   └── css/style.css       # Custom responsive SaaS theme
└── templates/
    ├── base.html           # Shared sidebar layout & top bar
    ├── login.html          # Split-panel login with demo autofill
    ├── dashboard.html      # KPI cards, charts & assignment overview
    ├── store.html          # Inventory CRUD, search & filters
    ├── student_details.html # Student CRUD, assign & return modals
    ├── reports.html        # Analytics charts & CSV exports
    ├── notifications.html  # Low-stock & overdue alerts
    ├── settings.html       # Account security & system stats
    ├── activity_logs.html  # Paginated audit log
    ├── 404.html            # Custom 404 error page
    └── 500.html            # Custom 500 error page
```

## Environment Variables

See `.env.example` for all supported variables:

| Variable | Default | Description |
| --- | --- | --- |
| `SECRET_KEY` | dev key | Flask session signing key (auto-generated on Render) |
| `DATABASE_URL` | `sqlite:///inventory.db` | SQLAlchemy URI (`postgres://` auto-normalized) |
| `SESSION_COOKIE_SECURE` | `false` | Set `true` on HTTPS hosts |
| `DEMO_MODE` | `true` | Shows demo credentials on login & locks password changes |
| `SEED_SAMPLE_DATA` | `true` | Seeds realistic sample records when DB is empty |
| `ADMIN_USERNAME` | `admin` | Default admin username |
| `ADMIN_PASSWORD` | `admin` | Default admin password |
