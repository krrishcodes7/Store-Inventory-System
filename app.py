from collections import Counter
from datetime import datetime, timedelta
from functools import wraps
from urllib.parse import urlparse
import csv
import io
import json
import logging
import os
import sys

from dotenv import load_dotenv
from flask import (
    Flask,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash
from wtforms import (
    IntegerField,
    PasswordField,
    SelectField,
    StringField,
    SubmitField,
    TextAreaField,
)
from wtforms.validators import (
    DataRequired,
    Email,
    InputRequired,
    Length,
    NumberRange,
    Optional,
)

load_dotenv()


def _normalize_database_url(raw_url: str) -> str:
    """Ensure Postgres URLs from hosts like Render/Heroku work with SQLAlchemy 2.x."""
    if raw_url.startswith("postgres://"):
        return raw_url.replace("postgres://", "postgresql://", 1)
    return raw_url


def _is_safe_redirect_target(target: str) -> bool:
    if not target:
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc and target.startswith("/") and not target.startswith("//")


# Initialize Flask app
app = Flask(__name__)

# Handle reverse-proxy headers (Render, Railway, PythonAnywhere, etc.)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

# Configuration
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or "dev-key-change-this-in-production"
database_url = os.environ.get("DATABASE_URL") or "sqlite:///inventory.db"
app.config["SQLALCHEMY_DATABASE_URI"] = _normalize_database_url(database_url)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=60)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
app.config["UPLOAD_FOLDER"] = os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads")
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16MB max upload size
app.config["DEMO_MODE"] = os.environ.get("DEMO_MODE", "true").lower() == "true"
app.config["DEMO_ADMIN_USERNAME"] = os.environ.get("ADMIN_USERNAME", "admin")
app.config["DEMO_ADMIN_PASSWORD"] = os.environ.get("ADMIN_PASSWORD", "admin")

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

# Initialize extensions
db = SQLAlchemy(app)
csrf = CSRFProtect(app)

# Configure logging (stdout by default for cloud hosts)
log_level = getattr(logging, os.environ.get("LOG_LEVEL", "INFO").upper(), logging.INFO)
stream_handler = logging.StreamHandler(sys.stdout)
stream_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s: %(message)s"))
stream_handler.setLevel(log_level)
if not app.logger.handlers:
    app.logger.addHandler(stream_handler)
app.logger.setLevel(log_level)


# Database Models
class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    last_login = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)


class ActivityLog(db.Model):
    __tablename__ = "activity_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    action = db.Column(db.String(100), nullable=False)
    details = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    ip_address = db.Column(db.String(45), nullable=True)

    user = db.relationship("User", backref=db.backref("activity_logs", lazy=True))


class Product(db.Model):
    __tablename__ = "products"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=True)
    quantity = db.Column(db.Integer, default=0, nullable=False)
    min_stock_level = db.Column(db.Integer, default=5, nullable=False)
    category = db.Column(db.String(50), nullable=True)
    date_of_issue = db.Column(db.Date, nullable=True)
    is_assigned = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    assignments = db.relationship(
        "ProductAssignment",
        backref="product",
        lazy=True,
        cascade="all, delete-orphan",
    )

    @property
    def is_low_stock(self) -> bool:
        return self.quantity <= self.min_stock_level

    @property
    def active_assignment_count(self) -> int:
        return sum(1 for a in self.assignments if a.status == "assigned")


class ProductAssignment(db.Model):
    __tablename__ = "product_assignments"

    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey("products.id"), nullable=False)
    student_id = db.Column(db.Integer, db.ForeignKey("students.id"), nullable=False)
    assigned_date = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    returned_date = db.Column(db.DateTime, nullable=True)
    status = db.Column(db.String(20), nullable=False, default="assigned")
    notes = db.Column(db.Text, nullable=True)

    student = db.relationship("Student", backref=db.backref("assignments", lazy=True, cascade="all, delete-orphan"))


class Student(db.Model):
    __tablename__ = "students"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    roll_number = db.Column(db.String(20), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=True)
    phone = db.Column(db.String(20), nullable=True)
    department = db.Column(db.String(50), nullable=True)
    product_id = db.Column(db.Integer, db.ForeignKey("products.id"), nullable=True)
    assignment_date = db.Column(db.Date, nullable=True)
    return_date = db.Column(db.Date, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    current_product = db.relationship("Product", foreign_keys=[product_id], backref="current_holders", lazy=True)


# Forms
class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired()])
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Login")


class ProductForm(FlaskForm):
    name = StringField("Item Name", validators=[DataRequired(), Length(min=2, max=100)])
    category = SelectField(
        "Category",
        choices=[
            ("Electronics", "Electronics"),
            ("Stationery", "Stationery"),
            ("Furniture", "Furniture"),
            ("Lab Equipment", "Lab Equipment"),
            ("Sports", "Sports"),
            ("Other", "Other"),
        ],
        validators=[DataRequired()],
    )
    quantity = IntegerField(
        "Quantity",
        validators=[
            InputRequired(message="Quantity is required"),
            NumberRange(min=0, message="Quantity cannot be negative"),
        ],
    )
    min_stock_level = IntegerField(
        "Minimum Stock Level",
        validators=[
            InputRequired(message="Minimum stock level is required"),
            NumberRange(min=1, message="Minimum stock level must be at least 1"),
        ],
    )
    description = TextAreaField("Description", validators=[Optional(), Length(max=500)])
    submit = SubmitField("Save")


class StudentForm(FlaskForm):
    full_name = StringField("Full Name", validators=[DataRequired(), Length(min=2, max=100)])
    roll_number = StringField("Roll Number", validators=[DataRequired(), Length(min=3, max=20)])
    email = StringField("Email", validators=[Optional(), Email()])
    phone = StringField("Phone", validators=[Optional(), Length(max=20)])
    department = StringField("Department", validators=[Optional(), Length(max=50)])
    submit = SubmitField("Save")


# Authentication Decorators
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required"}), 401
            flash("Please log in to access this page.", "warning")
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)

    return decorated_function


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("is_admin"):
            flash("You do not have permission to access this page.", "danger")
            return redirect(url_for("index"))
        return f(*args, **kwargs)

    return decorated_function


# Helper Functions
def log_activity(user_id, action: str, details: str | None = None) -> None:
    """Log user activity to the database."""
    try:
        activity = ActivityLog(
            user_id=user_id,
            action=action,
            details=details,
            ip_address=request.remote_addr if request else None,
        )
        db.session.add(activity)
        db.session.commit()
    except Exception as exc:
        app.logger.error("Error logging activity: %s", exc)
        db.session.rollback()


@app.context_processor
def inject_globals():
    """Provide sidebar badge counts and metadata to all templates."""
    low_stock_badge = 0
    overdue_badge = 0
    if "user_id" in session:
        try:
            low_stock_badge = Product.query.filter(Product.quantity <= Product.min_stock_level).count()
            thirty_days_ago = datetime.utcnow() - timedelta(days=30)
            overdue_badge = ProductAssignment.query.filter(
                ProductAssignment.status == "assigned",
                ProductAssignment.assigned_date < thirty_days_ago,
            ).count()
        except Exception:
            db.session.rollback()
    return {
        "low_stock_badge_count": low_stock_badge,
        "overdue_badge_count": overdue_badge,
        "notification_count": low_stock_badge + overdue_badge,
        "current_year": datetime.utcnow().year,
        "demo_mode": app.config["DEMO_MODE"],
        "demo_username": app.config["DEMO_ADMIN_USERNAME"],
        "demo_password": app.config["DEMO_ADMIN_PASSWORD"],
    }


# Health Check (used by Render / uptime monitors)
@app.route("/health")
def health():
    return jsonify({"status": "ok"}), 200


# Routes
@app.route("/")
@login_required
def index():
    total_products = Product.query.count()
    total_students = Student.query.count()
    total_quantity = db.session.query(db.func.sum(Product.quantity)).scalar() or 0
    active_assignments = ProductAssignment.query.filter_by(status="assigned").count()
    low_stock_count = Product.query.filter(Product.quantity <= Product.min_stock_level).count()

    recent_assignments = (
        ProductAssignment.query.order_by(ProductAssignment.assigned_date.desc()).limit(5).all()
    )
    active_assignments_list = (
        ProductAssignment.query.filter_by(status="assigned")
        .order_by(ProductAssignment.assigned_date.desc())
        .all()
    )
    low_stock_products = (
        Product.query.filter(Product.quantity <= Product.min_stock_level)
        .order_by(Product.quantity.asc())
        .limit(5)
        .all()
    )
    products_by_category = (
        db.session.query(Product.category, db.func.count(Product.id).label("count"))
        .group_by(Product.category)
        .all()
    )

    category_chart_data = {cat or "Other": count for cat, count in products_by_category}

    return render_template(
        "dashboard.html",
        total_products=total_products,
        total_students=total_students,
        total_quantity=total_quantity,
        active_assignments=active_assignments,
        low_stock_count=low_stock_count,
        recent_assignments=recent_assignments,
        active_assignments_list=active_assignments_list,
        low_stock_products=low_stock_products,
        products_by_category=products_by_category,
        category_chart_data=json.dumps(category_chart_data),
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("index"))

    form = LoginForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        password = form.password.data

        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            user.last_login = datetime.utcnow()
            db.session.commit()

            session.clear()
            session["user_id"] = user.id
            session["username"] = user.username
            session["is_admin"] = bool(user.is_admin)
            session.permanent = True

            log_activity(user.id, "login", f"User {user.username} logged in")
            flash("Welcome back! Logged in successfully.", "success")

            next_page = request.args.get("next") or request.form.get("next")
            if _is_safe_redirect_target(next_page):
                return redirect(next_page)
            return redirect(url_for("index"))

        flash("Invalid username or password.", "danger")

    return render_template("login.html", form=form)


@app.route("/logout")
@login_required
def logout():
    log_activity(session.get("user_id"), "logout", f'User {session.get("username")} logged out')
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/store")
@login_required
def store():
    products = Product.query.order_by(Product.id.desc()).all()
    total_items = sum(p.quantity for p in products)
    low_stock_count = len([p for p in products if p.is_low_stock])
    assigned_items_count = ProductAssignment.query.filter_by(status="assigned").count()
    categories = sorted({p.category for p in products if p.category})

    return render_template(
        "store.html",
        products=products,
        total_items=total_items,
        low_stock_count=low_stock_count,
        assigned_items_count=assigned_items_count,
        categories=categories,
        form=ProductForm(),
    )


@app.route("/add_product", methods=["POST"])
@login_required
def add_product():
    form = ProductForm()
    if form.validate_on_submit():
        try:
            product = Product(
                name=form.name.data.strip(),
                category=form.category.data,
                quantity=form.quantity.data,
                min_stock_level=form.min_stock_level.data,
                description=(form.description.data or "").strip() or None,
                date_of_issue=datetime.utcnow().date(),
                is_assigned=(form.quantity.data == 0),
            )
            db.session.add(product)
            db.session.commit()

            log_activity(session["user_id"], "add_product", f"Added product: {product.name} (qty: {product.quantity})")
            flash(f'Product "{product.name}" added successfully!', "success")
        except Exception as exc:
            db.session.rollback()
            app.logger.error("Error adding product: %s", exc)
            flash("Error adding product. Please try again.", "danger")
    else:
        for field, errors in form.errors.items():
            for error in errors:
                flash(f"{form[field].label.text}: {error}", "danger")

    return redirect(url_for("store"))


@app.route("/update_product", methods=["POST"])
@login_required
def update_product():
    form = ProductForm()
    if form.validate_on_submit():
        try:
            product_id = request.form.get("product_id", type=int)
            if not product_id:
                flash("Product ID is missing.", "danger")
                return redirect(url_for("store"))

            product = db.session.get(Product, product_id)
            if not product:
                flash("Product not found.", "danger")
                return redirect(url_for("store"))

            old_quantity = product.quantity

            product.name = form.name.data.strip()
            product.category = form.category.data
            product.quantity = form.quantity.data
            product.min_stock_level = form.min_stock_level.data
            product.description = (form.description.data or "").strip() or None
            product.is_assigned = product.quantity == 0 and product.active_assignment_count > 0

            db.session.commit()

            if old_quantity != product.quantity:
                log_activity(
                    session["user_id"],
                    "update_quantity",
                    f"Updated quantity for {product.name} from {old_quantity} to {product.quantity}",
                )

            log_activity(session["user_id"], "update_product", f"Updated product: {product.name}")
            flash(f'Product "{product.name}" updated successfully!', "success")
        except Exception as exc:
            db.session.rollback()
            app.logger.error("Error updating product: %s", exc)
            flash("Error updating product. Please try again.", "danger")
    else:
        for field, errors in form.errors.items():
            for error in errors:
                flash(f"{form[field].label.text}: {error}", "danger")

    return redirect(url_for("store"))


@app.route("/delete_product/<int:product_id>", methods=["POST"])
@login_required
@admin_required
def delete_product(product_id):
    try:
        product = db.session.get(Product, product_id)
        if not product:
            flash("Product not found.", "danger")
            return redirect(url_for("store"))

        product_name = product.name
        active_assignments = ProductAssignment.query.filter_by(
            product_id=product_id, status="assigned"
        ).count()

        if active_assignments > 0:
            flash(
                f'Cannot delete "{product_name}" because it is currently assigned to {active_assignments} student(s).',
                "danger",
            )
            return redirect(url_for("store"))

        # Clear any historical foreign-key reference on students
        Student.query.filter_by(product_id=product_id).update({"product_id": None})
        db.session.delete(product)
        db.session.commit()

        log_activity(session["user_id"], "delete_product", f"Deleted product: {product_name}")
        flash(f'Product "{product_name}" has been deleted.', "success")
    except Exception as exc:
        db.session.rollback()
        app.logger.error("Error deleting product: %s", exc)
        flash("Error deleting product. Please try again.", "danger")

    return redirect(url_for("store"))


@app.route("/students")
@login_required
def students():
    students_list = Student.query.order_by(Student.id.desc()).all()
    available_products = Product.query.filter(Product.quantity > 0).order_by(Product.name.asc()).all()
    departments = sorted({s.department for s in students_list if s.department})
    return render_template(
        "student_details.html",
        students=students_list,
        products=available_products,
        departments=departments,
    )


@app.route("/add_student", methods=["POST"])
@login_required
def add_student():
    try:
        full_name = (request.form.get("fullName") or request.form.get("full_name") or "").strip()
        roll_number = (request.form.get("rollNumber") or request.form.get("roll_number") or "").strip()
        department = (request.form.get("department") or "").strip()
        email = (request.form.get("email") or "").strip() or None
        phone = (request.form.get("phone") or "").strip() or None

        if not full_name or not roll_number or not department:
            flash("Please fill in all required fields (Full Name, Roll Number, Department).", "danger")
            return redirect(url_for("students"))

        if Student.query.filter_by(roll_number=roll_number).first():
            flash(f"A student with roll number {roll_number} already exists!", "danger")
            return redirect(url_for("students"))

        if email and Student.query.filter_by(email=email).first():
            flash(f"A student with email {email} already exists!", "danger")
            return redirect(url_for("students"))

        student = Student(
            full_name=full_name,
            roll_number=roll_number,
            email=email,
            phone=phone,
            department=department,
        )
        db.session.add(student)
        db.session.commit()

        log_activity(session["user_id"], "add_student", f"Added student: {student.full_name} ({student.roll_number})")
        flash(f"Student {full_name} added successfully!", "success")
    except Exception as exc:
        db.session.rollback()
        app.logger.error("Error adding student: %s", exc)
        flash("Error adding student. Please try again.", "danger")

    return redirect(url_for("students"))


@app.route("/delete_student/<int:student_id>", methods=["POST"])
@login_required
@admin_required
def delete_student(student_id):
    try:
        student = db.session.get(Student, student_id)
        if not student:
            flash("Student not found.", "danger")
            return redirect(url_for("students"))

        if student.product_id:
            flash(f"Cannot delete {student.full_name} while a product is assigned. Return the product first.", "danger")
            return redirect(url_for("students"))

        name = student.full_name
        db.session.delete(student)
        db.session.commit()

        log_activity(session["user_id"], "delete_student", f"Deleted student: {name}")
        flash(f'Student "{name}" has been removed.', "success")
    except Exception as exc:
        db.session.rollback()
        app.logger.error("Error deleting student: %s", exc)
        flash("Error deleting student. Please try again.", "danger")

    return redirect(url_for("students"))


@app.route("/assign_product/<int:student_id>", methods=["POST"])
@login_required
def assign_product(student_id):
    is_json = request.is_json
    try:
        if is_json:
            data = request.get_json(silent=True) or {}
            product_id = data.get("product_id")
        else:
            product_id = request.form.get("productId") or request.form.get("product_id")

        if not product_id:
            msg = "Please select a product to assign."
            return (jsonify({"success": False, "message": msg}), 400) if is_json else (flash(msg, "danger") or redirect(url_for("students")))

        student = db.session.get(Student, student_id)
        product = db.session.get(Product, int(product_id))
        if not student or not product:
            msg = "Student or product not found."
            return (jsonify({"success": False, "message": msg}), 404) if is_json else (flash(msg, "danger") or redirect(url_for("students")))

        if student.product_id:
            msg = f"{student.full_name} already has a product assigned. Please return it first."
            return (jsonify({"success": False, "message": msg}), 400) if is_json else (flash(msg, "warning") or redirect(url_for("students")))

        if product.quantity <= 0:
            msg = f"Sorry, {product.name} is out of stock."
            return (jsonify({"success": False, "message": msg}), 400) if is_json else (flash(msg, "danger") or redirect(url_for("students")))

        product.quantity -= 1
        if product.quantity == 0:
            product.is_assigned = True

        assignment = ProductAssignment(
            product_id=product.id,
            student_id=student.id,
            assigned_date=datetime.utcnow(),
            status="assigned",
            notes=(request.form.get("notes") or "").strip() or None if not is_json else (data.get("notes") or None),
        )
        db.session.add(assignment)

        student.product_id = product.id
        student.assignment_date = datetime.utcnow().date()
        student.return_date = None

        db.session.commit()

        log_activity(
            session["user_id"],
            "assign_product",
            f"Assigned {product.name} to {student.full_name} ({student.roll_number})",
        )

        msg = f"{product.name} assigned to {student.full_name} successfully!"
        if is_json:
            return jsonify({"success": True, "message": msg, "remaining_quantity": product.quantity})
        flash(msg, "success")
        return redirect(url_for("students"))

    except Exception as exc:
        db.session.rollback()
        app.logger.error("Error assigning product: %s", exc)
        msg = "An error occurred while assigning the product."
        if is_json:
            return jsonify({"success": False, "message": msg}), 500
        flash(msg, "danger")
        return redirect(url_for("students"))


@app.route("/return_product/<int:student_id>", methods=["POST"])
@login_required
def return_product(student_id):
    is_json = request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest"
    try:
        student = db.session.get(Student, student_id)
        if not student:
            msg = "Student not found."
            return (jsonify({"success": False, "message": msg}), 404) if is_json else (flash(msg, "danger") or redirect(url_for("students")))

        if not student.product_id:
            msg = "This student does not have any product assigned."
            return (jsonify({"success": False, "message": msg}), 400) if is_json else (flash(msg, "warning") or redirect(url_for("students")))

        product = db.session.get(Product, student.product_id)

        assignment = (
            ProductAssignment.query.filter_by(
                product_id=student.product_id, student_id=student.id, status="assigned"
            )
            .order_by(ProductAssignment.assigned_date.desc())
            .first()
        )
        if assignment:
            assignment.returned_date = datetime.utcnow()
            assignment.status = "returned"

        if product:
            product.quantity += 1
            product.is_assigned = False

        returned_name = product.name if product else "item"
        student.product_id = None
        student.assignment_date = None
        student.return_date = datetime.utcnow().date()

        db.session.commit()

        log_activity(
            session["user_id"],
            "return_product",
            f"Returned {returned_name} from {student.full_name} ({student.roll_number})",
        )

        msg = f"{returned_name} returned successfully from {student.full_name}."
        if is_json:
            return jsonify(
                {
                    "success": True,
                    "message": msg,
                    "updated_quantity": product.quantity if product else 0,
                }
            )
        flash(msg, "success")
        return redirect(url_for("students"))

    except Exception as exc:
        db.session.rollback()
        app.logger.error("Error returning product: %s", exc)
        msg = "An error occurred while processing the return."
        if is_json:
            return jsonify({"success": False, "message": msg}), 500
        flash(msg, "danger")
        return redirect(url_for("students"))


# Reports
@app.route("/reports")
@login_required
def reports():
    total_products = Product.query.count()
    total_students = Student.query.count()
    assigned_products = ProductAssignment.query.filter_by(status="assigned").count()
    low_stock_products = Product.query.filter(Product.quantity <= Product.min_stock_level).count()

    category_counts = (
        db.session.query(Product.category, db.func.count(Product.id).label("count"))
        .group_by(Product.category)
        .all()
    )
    category_data = {category or "Other": count for category, count in category_counts}

    department_counts = (
        db.session.query(Student.department, db.func.count(Student.id).label("count"))
        .group_by(Student.department)
        .all()
    )
    department_data = {dept: count for dept, count in department_counts if dept}

    thirty_days_ago = datetime.utcnow() - timedelta(days=30)
    recent_assignments = ProductAssignment.query.filter(
        ProductAssignment.assigned_date >= thirty_days_ago
    ).count()

    recent_assignment_rows = (
        ProductAssignment.query.order_by(ProductAssignment.assigned_date.desc()).limit(10).all()
    )

    return render_template(
        "reports.html",
        total_products=total_products,
        total_students=total_students,
        assigned_products=assigned_products,
        low_stock_products=low_stock_products,
        category_data=json.dumps(category_data),
        department_data=json.dumps(department_data),
        recent_assignments=recent_assignments,
        recent_assignment_rows=recent_assignment_rows,
    )


@app.route("/api/analytics")
@login_required
def api_analytics():
    """Return 30-day stock level trend derived from current stock and assignment history."""
    total_stock = db.session.query(db.func.sum(Product.quantity)).scalar() or 0
    today = datetime.utcnow().date()
    assignments = ProductAssignment.query.all()

    stock_trend = []
    for days_ago in range(29, -1, -1):
        day = today - timedelta(days=days_ago)
        # Estimate stock on that day: add back items assigned after `day` and still not returned by `day`
        delta = 0
        for a in assignments:
            a_date = a.assigned_date.date() if a.assigned_date else None
            r_date = a.returned_date.date() if a.returned_date else None
            if a_date and a_date > day and (r_date is None or r_date > day):
                delta += 1
        stock_trend.append(
            {
                "date": day.strftime("%b %d"),
                "stock": max(total_stock + delta, 0),
            }
        )

    return jsonify({"stock_trend": stock_trend})


@app.route("/export/products")
@login_required
def export_products():
    products = Product.query.order_by(Product.id.asc()).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Name", "Category", "Quantity", "Min Stock Level", "Description", "Date of Issue", "Status"])
    for product in products:
        status = "Low Stock" if product.is_low_stock else "In Stock"
        writer.writerow(
            [
                product.id,
                product.name,
                product.category or "",
                product.quantity,
                product.min_stock_level,
                product.description or "",
                product.date_of_issue.isoformat() if product.date_of_issue else "",
                status,
            ]
        )

    response = make_response(output.getvalue())
    response.headers["Content-Disposition"] = "attachment; filename=products_export.csv"
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    return response


@app.route("/export/students")
@login_required
def export_students():
    students_list = Student.query.order_by(Student.id.asc()).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["ID", "Full Name", "Roll Number", "Email", "Phone", "Department", "Assigned Product", "Assignment Date"]
    )
    for student in students_list:
        product_name = student.current_product.name if student.product_id and student.current_product else "None"
        assignment_date = student.assignment_date.isoformat() if student.assignment_date else "N/A"
        writer.writerow(
            [
                student.id,
                student.full_name,
                student.roll_number,
                student.email or "N/A",
                student.phone or "N/A",
                student.department or "N/A",
                product_name,
                assignment_date,
            ]
        )

    response = make_response(output.getvalue())
    response.headers["Content-Disposition"] = "attachment; filename=students_export.csv"
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    return response


# Notifications
@app.route("/notifications")
@login_required
def notifications():
    low_stock_products = (
        Product.query.filter(Product.quantity <= Product.min_stock_level)
        .order_by(Product.quantity.asc())
        .all()
    )
    thirty_days_ago = datetime.utcnow() - timedelta(days=30)
    overdue_assignments = (
        ProductAssignment.query.filter(
            ProductAssignment.status == "assigned",
            ProductAssignment.assigned_date < thirty_days_ago,
        )
        .order_by(ProductAssignment.assigned_date.asc())
        .all()
    )
    now = datetime.utcnow()
    return render_template(
        "notifications.html",
        low_stock_products=low_stock_products,
        overdue_assignments=overdue_assignments,
        now=now,
    )


# Settings
@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    user = db.session.get(User, session["user_id"])
    if request.method == "POST":
        if app.config["DEMO_MODE"]:
            flash("Password changes are disabled in public demo mode so the demo stays accessible.", "info")
            return redirect(url_for("settings"))

        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not user or not user.check_password(current_password):
            flash("Current password is incorrect.", "danger")
        elif len(new_password) < 6:
            flash("New password must be at least 6 characters.", "danger")
        elif new_password != confirm_password:
            flash("New passwords do not match.", "danger")
        else:
            user.set_password(new_password)
            db.session.commit()
            log_activity(user.id, "change_password", "User updated account password")
            flash("Password updated successfully!", "success")
        return redirect(url_for("settings"))

    db_backend = "PostgreSQL" if app.config["SQLALCHEMY_DATABASE_URI"].startswith("postgresql") else "SQLite"
    stats = {
        "products": Product.query.count(),
        "students": Student.query.count(),
        "assignments": ProductAssignment.query.count(),
        "logs": ActivityLog.query.count(),
        "db_backend": db_backend,
    }
    return render_template("settings.html", user=user, stats=stats)


# Activity Logs
@app.route("/activity_logs")
@login_required
@admin_required
def activity_logs():
    page = request.args.get("page", 1, type=int)
    logs = ActivityLog.query.order_by(ActivityLog.timestamp.desc()).paginate(page=page, per_page=20, error_out=False)
    return render_template("activity_logs.html", logs=logs)


# Error Handlers
@app.errorhandler(404)
def page_not_found(e):
    return render_template("404.html"), 404


@app.errorhandler(500)
def internal_server_error(e):
    db.session.rollback()
    app.logger.error("500 Error: %s", e)
    return render_template("500.html"), 500


# Database initialization & seeding
def _build_institutional_products(today):
    """Build 300+ realistic VPPCOE engineering college store products."""
    items = []

    catalog_specs = {
        "Electronics": (
            [
                ("Dell Latitude 5440 Laptop", 14, 3, "Issued to CSE/IT faculty and project labs"),
                ("HP ProDesk 400 Desktop PC", 22, 5, "Workstation for computer labs"),
                ("HP LaserJet Pro M404dn Printer", 5, 2, "Duplex office laser printer"),
                ("Epson EB-FH06 HD Projector", 6, 2, "1080p classroom & seminar hall projector"),
                ("Canon EOS DSLR Camera", 2, 1, "Event and media cell documentation"),
                ("Casio fx-991EX Scientific Calculator", 3, 6, "Exam-approved engineering calculator"),
                ("Arduino Uno R3 Board", 18, 5, "ATmega328P microcontroller board"),
                ("Arduino Mega 2560 Rev3", 10, 3, "Extended I/O embedded lab board"),
                ("ESP32-WROOM-32 DevKit", 2, 6, "Wi-Fi + BLE IoT development board"),
                ("NodeMCU ESP8266 Board", 16, 5, "IoT prototyping microcontroller"),
                ("Raspberry Pi 5 (8GB) Kit", 8, 2, "AI & edge computing lab kit"),
                ("Raspberry Pi 4 Model B (4GB)", 12, 3, "Mini-project single-board computer"),
                ("TP-Link 24-Port Gigabit Switch", 4, 2, "Lab rack networking switch"),
                ("D-Link Wi-Fi 6 Access Point", 7, 2, "Campus corridor wireless AP"),
                ("Logitech Wired Keyboard K120", 40, 10, "Standard USB lab keyboard"),
                ("Logitech Optical Mouse B100", 38, 10, "Standard USB lab mouse"),
                ("Kingston 512GB NVMe SSD", 11, 3, "Lab workstation storage upgrade"),
                ("Crucial 16GB DDR4 RAM Module", 9, 3, "Workstation memory upgrade"),
                ("APC 600VA UPS Backup Unit", 15, 4, "Desktop power backup unit"),
                ("Samsung 24-inch IPS Monitor", 14, 4, "Full HD lab display"),
            ],
            [
                ("HDMI Cable", ["1.5m", "3m", "5m", "10m"]),
                ("VGA Cable", ["1.5m", "3m", "5m"]),
                ("CAT6 Patch Cord", ["1m", "2m", "5m", "10m"]),
                ("USB-C Hub", ["4-Port", "6-Port", "HDMI Adapter"]),
                ("USB Flash Drive", ["32GB", "64GB", "128GB"]),
                ("Power Strip 6-Socket", ["2m Cord", "5m Cord", "Surge Protected"]),
                ("Bluetooth Speaker", ["Portable", "Seminar"]),
                ("Wireless Presenter Remote", ["Red Laser", "Green Laser"]),
                ("Webcam HD", ["720p", "1080p Autofocus"]),
                ("Headset with Mic", ["USB", "3.5mm Jack"]),
                ("SMPS Power Supply", ["5V 3A", "12V 2A", "12V 5A", "24V 5A"]),
                ("LED Display Module", ["16x2 LCD", "20x4 LCD", "0.96in OLED", "7-Segment"]),
                ("Jumper Wire Set", ["M-M 40pc", "M-F 40pc", "F-F 40pc"]),
                ("Solderless Breadboard", ["400-Point", "830-Point"]),
                ("Laptop Charger Adapter", ["65W USB-C", "65W Barrel", "90W Dell"]),
                ("Ethernet Crimping Tool", ["RJ45 Standard", "Pass-Through"]),
                ("Cable Tester", ["RJ45/RJ11", "HDMI Signal"]),
                ("Buzzer Module", ["Active 5V", "Passive 5V"]),
                ("Battery Pack", ["9V Alkaline", "AA 4-Pack", "AAA 4-Pack", "18650 Li-ion"]),
                ("DC Jack Adapter", ["Female", "Male"]),
            ],
        ),
        "Lab Equipment": (
            [
                ("Tektronix Digital Storage Oscilloscope", 6, 2, "100 MHz dual-channel DSO for EXTC lab"),
                ("Rigol Arbitrary Function Generator", 5, 2, "Waveform generator for electronics lab"),
                ("Fluke 115 Digital Multimeter", 9, 3, "True-RMS multimeter for electrical lab"),
                ("Mitutoyo Vernier Caliper (150mm)", 20, 5, "Mechanical metrology lab instrument"),
                ("Mitutoyo Micrometer Screw Gauge", 18, 5, "Precision measurement tool"),
                ("Olympus Compound Microscope", 10, 2, "Physics/applied science optics lab"),
                ("Hakko FX-888D Soldering Station", 11, 3, "Temperature-controlled soldering unit"),
                ("Saleae Logic Analyzer (8-Ch)", 4, 2, "Digital protocol debugging analyzer"),
                ("LCR Meter Benchtop Unit", 3, 2, "Inductance, capacitance & resistance tester"),
                ("Decade Resistance Box", 14, 4, "4-dial variable resistance standard"),
                ("Wheatstone Bridge Apparatus", 8, 2, "Electrical measurements lab setup"),
                ("Spectrometer Optical Bench", 6, 2, "Physics optics refraction experiment"),
                ("Travelling Microscope", 5, 2, "Physics measurement microscope"),
                ("Van de Graaff Generator", 2, 1, "Electrostatics demonstration apparatus"),
                ("CNC Mini Milling Trainer", 2, 1, "Mechanical workshop trainer unit"),
            ],
            [
                ("Sensor Module", ["Ultrasonic HC-SR04", "DHT22 Temp/Humidity", "PIR Motion", "IR Obstacle", "LDR Light", "MQ-2 Gas", "Soil Moisture", "MPU-6050 IMU", "BMP280 Pressure", "Flex Sensor", "Hall Effect", "Relay 1-Ch", "Relay 4-Ch"]),
                ("Servo / Motor", ["SG90 Micro Servo", "MG996R Metal Servo", "NEMA 17 Stepper", "L298N Motor Driver", "DC Gear Motor 12V"]),
                ("IC Chip Pack", ["7400 NAND", "7402 NOR", "7404 NOT", "7408 AND", "7432 OR", "7486 XOR", "7474 D-FlipFlop", "7490 Counter", "LM358 Op-Amp", "LM741 Op-Amp", "NE555 Timer", "L293D Driver"]),
                ("Glassware Set", ["Beaker 100ml", "Beaker 250ml", "Beaker 500ml", "Conical Flask 250ml", "Measuring Cylinder 100ml", "Volumetric Flask 500ml", "Pipette 10ml", "Burette 50ml", "Test Tube Rack", "Funnel Glass"]),
                ("Lab Probe / Lead", ["CRO BNC Probe", "Banana-to-Clip Lead", "Alligator Clip Pair", "Multimeter Probe Set", "Thermocouple Type-K"]),
                ("Resistor Kit", ["1/4W Carbon Film", "1/2W Assorted", "Potentiometer 10k", "Potentiometer 100k"]),
                ("Capacitor Kit", ["Ceramic Disc", "Electrolytic Assorted", "Supercapacitor 1F"]),
                ("Diode / Transistor Pack", ["1N4007 Diode", "LED 5mm Assorted", "BC547 NPN", "2N2222 NPN", "IRFZ44N MOSFET"]),
                ("Meter Instrument", ["Analog Ammeter 0-5A", "Analog Voltmeter 0-30V", "Galvanometer Center-Zero", "Clamp Meter AC/DC"]),
                ("Workshop Hand Tool", ["Spanner Set", "Allen Key Set", "Hacksaw Frame", "Ball Peen Hammer", "Bench Vice 4in", "File Flat Bastard", "Try Square", "Center Punch", "Wire Stripper", "Nose Plier"]),
            ],
        ),
        "Stationery": (
            [
                ("A4 Copier Paper Ream (500 Sheets)", 60, 15, "75 GSM multipurpose exam & office paper"),
                ("A3 Engineering Drawing Sheet Pack", 35, 10, "Drafting sheets for EG lab"),
                ("University Exam Answer Booklet", 2, 20, "32-page stitched answer sheets"),
                ("Practical Lab Journal (120 Pages)", 85, 20, "Ruled + blank alternating lab manual"),
                ("Attendance Register (Hardbound)", 28, 8, "Semester classroom attendance log"),
                ("Stock Inventory Ledger Book", 12, 3, "Store audit physical ledger"),
            ],
            [
                ("Whiteboard Marker", ["Black", "Blue", "Red", "Green", "Assorted Pack"]),
                ("Permanent Marker", ["Black Fine", "Blue Chisel", "Red Bold"]),
                ("Highlighter Set", ["Yellow", "Green", "Pink", "Assorted 4-Pack"]),
                ("Ballpoint Pen Box", ["Blue 50-Pack", "Black 50-Pack", "Red 20-Pack"]),
                ("Graph Book", ["A4 mm-Grid", "A4 cm-Grid", "Logarithmic Sheet Pad"]),
                ("Notebook", ["A4 200pg Ruled", "A4 200pg Unruled", "Spiral 300pg", "Meeting Register"]),
                ("File Folder", ["Arch Lever File", "Spring Clip File", "Clear Sleeve Pack", "Plastic L-Folder", "Expanding Envelope"]),
                ("Desk Supply", ["Stapler No.10", "Stapler Pins Box", "Heavy-Duty Stapler", "Paper Clips Box", "Binder Clips 19mm", "Binder Clips 32mm", "Glue Stick", "Fevicol 200g", "Cello Tape 1in", "Masking Tape 2in", "Scissors 8in", "Paper Cutter", "Single Hole Punch", "Double Hole Punch"]),
                ("Board Accessory", ["Magnetic Duster", "Chalk Box White", "Chalk Box Colored", "Push Pins Box", "Sticky Notes 3x3"]),
                ("Envelope Pack", ["A4 Kraft", "A5 White", "Window Mailing", "Exam Seal Cover"]),
                ("Drafting Tool", ["Mini Drafter", "T-Square 24in", "Set Square Pair", "Protractor 180deg", "Compass Box", "French Curve Set"]),
                ("Stamp & Ink", ["Blue Stamp Pad", "Red Stamp Pad", "Correction Pen", "Rubber Eraser Pack", "HB Pencil Box"]),
            ],
        ),
        "Furniture": (
            [
                ("Ergonomic Mesh Computer Chair", 42, 8, "Adjustable swivel chair for computer labs"),
                ("Dual-Seater Classroom Bench", 30, 5, "Powder-coated steel & laminated desk"),
                ("Engineering Drawing Table", 16, 4, "Tilting drafting table for EG hall"),
                ("Faculty Office Desk", 12, 3, "Wooden cabin desk with drawers"),
                ("Seminar Hall Podium", 4, 1, "Acoustic wooden lectern with mic mount"),
                ("Steel Storage Almirah", 14, 3, "Lockable 6ft store & department cabinet"),
                ("Metal Lab Stool", 48, 10, "Height-fixed workshop/chemistry stool"),
                ("Library Bookshelf Rack", 10, 2, "6-tier slotted angle steel rack"),
                ("Modular Conference Table", 3, 1, "10-seater HOD meeting table"),
                ("Rolling Whiteboard Stand", 7, 2, "6x4ft double-sided magnetic board"),
                ("Glass-Front Notice Board", 9, 2, "Corridor department announcement board"),
                ("Exam Hall Folding Chair", 50, 10, "Stackable auxiliary seating"),
            ],
            [
                ("Whiteboard Magnetic", ["4x3ft", "6x4ft", "8x4ft"]),
                ("Pin-Up Soft Board", ["3x2ft Green", "4x3ft Blue", "6x4ft Grey"]),
                ("Storage Rack", ["Heavy-Duty 4-Tier", "Parts Bin Cabinet", "Wall-Mount Key Box"]),
                ("Visitor Chair", ["Cushioned", "Plastic Stackable", "Waiting Bench 3-Seater"]),
                ("Equipment Trolley", ["2-Tier Lab Cart", "Projector Stand", "Water Dispenser Stand"]),
                ("Cupboard Unit", ["2-Door Pedestal", "3-Drawer Filing", "Glass Lab Cabinet"]),
            ],
        ),
        "Sports": (
            [
                ("Kashmir Willow Cricket Bat", 10, 3, "Inter-collegiate practice & match bat"),
                ("SG Leather Cricket Ball", 18, 5, "Match-grade red leather ball"),
                ("Wooden Cricket Stumps Set", 6, 2, "Regulation wickets with bails"),
                ("Nivia Football Size 5", 12, 3, "Campus turf football"),
                ("Spalding Basketball Size 7", 10, 3, "Outdoor/indoor court basketball"),
                ("Cosco Volleyball", 10, 3, "Official stitched volleyball"),
                ("Yonex Badminton Racket", 16, 4, "Graphite frame gymkhana racket"),
                ("Yonex Mavis 350 Shuttlecock Tube", 20, 6, "Nylon shuttlecocks (6 per tube)"),
                ("Stag Table Tennis Racket", 12, 3, "Gymkhana indoor TT bat"),
                ("Carrom Board Full Size", 6, 2, "Tournament ply board with coins"),
                ("Chess Board & Coin Set", 14, 4, "Magnetic club chess set"),
                ("Handball Official Size", 6, 2, "College sports department stock"),
            ],
            [
                ("Sports Gear", ["Cricket Batting Gloves", "Cricket Batting Pads", "Wicket-Keeping Gloves", "Football Goal Net", "Basketball Ring Net", "Volleyball Net", "Badminton Net", "TT Net & Clamp", "TT Ball Pack 6pc", "Skipping Rope", "Training Cones Set", "Stopwatch Digital", "Referee Whistle", "Air Pump with Needle", "Shot Put 7.26kg", "Discus 2kg", "Relay Baton Set"]),
            ],
        ),
        "Other": (
            [
                ("First Aid Wall Kit (50-Person)", 8, 2, "Lab & corridor emergency medical box"),
                ("ABC Fire Extinguisher (4kg)", 12, 3, "Annual inspected safety unit"),
                ("CO2 Fire Extinguisher (2kg)", 6, 2, "Server room & electrical lab safety"),
                ("White Cotton Lab Coat (Medium)", 2, 6, "Chemistry & workshop apron"),
                ("White Cotton Lab Coat (Large)", 24, 6, "Chemistry & workshop apron"),
                ("Safety Goggles (Anti-Fog)", 32, 8, "Workshop & chemical splash protection"),
                ("Insulated Electrical Gloves", 8, 2, "High-voltage lab safety gloves"),
                ("Aluminum Step Ladder (6ft)", 5, 1, "Maintenance & projector access"),
                ("Bosch Electric Drill Kit", 3, 1, "Campus maintenance power tool"),
                ("Handheld Megaphone", 3, 1, "Sports day & cultural fest PA"),
            ],
            [
                ("Utility Item", ["ID Card Lanyard Pack", "ID Card Holder Vertical", "Barcode Sticker Roll", "Thermal Receipt Roll", "Microfiber Cleaning Cloth", "Isopropyl Alcohol 500ml", "Hand Sanitizer 500ml", "Sanitary Bin Liner Roll", "Padlock Heavy Brass 50mm", "Padlock Medium 40mm", "Door Closer Hydraulic", "Extension Reel 25m", "Cable Tie Pack 100pc", "Insulation Tape Pack", "WD-40 Spray 420ml", "Dust Mask Pack 50pc"]),
            ],
        ),
    }

    for category, (base_items, variant_groups) in catalog_specs.items():
        for name, qty, min_lvl, desc in base_items:
            days = (len(items) * 3) % 90 + 5
            items.append(
                Product(
                    name=name,
                    category=category,
                    quantity=qty,
                    min_stock_level=min_lvl,
                    description=desc,
                    date_of_issue=today - timedelta(days=days),
                )
            )
        for prefix, variants in variant_groups:
            for idx, variant in enumerate(variants):
                name = f"{prefix} ({variant})" if prefix != "Sports Gear" and prefix != "Utility Item" else variant
                # Create realistic variety, with a few deliberate low-stock items for Alerts
                if (len(items) + idx) % 29 == 0:
                    qty, min_lvl = 2, 6
                elif (len(items) + idx) % 53 == 0:
                    qty, min_lvl = 0, 4
                else:
                    qty = 8 + ((len(items) * 7 + idx * 5) % 45)
                    min_lvl = 3 + ((len(items) + idx) % 6)
                days = (len(items) * 2) % 110 + 3
                items.append(
                    Product(
                        name=name,
                        category=category,
                        quantity=qty,
                        min_stock_level=min_lvl,
                        description=f"VPPCOE store {category.lower()} inventory — {name}",
                        date_of_issue=today - timedelta(days=days),
                    )
                )

    return items


def _build_institutional_students():
    """Build 486 unique, realistic VPPCOE engineering student records across 6 departments."""
    first_names = [
        "Aarav", "Priya", "Rohan", "Ananya", "Kabir", "Sneha", "Siddharth", "Meera",
        "Aditya", "Tanvi", "Omkar", "Ishita", "Harshvardhan", "Nidhi", "Pranav", "Riya",
        "Vivaan", "Diya", "Arjun", "Kavya", "Aryan", "Aditi", "Yash", "Pooja",
        "Shreyas", "Neha", "Tejas", "Sakshi", "Raghav", "Shruti", "Kunal", "Saniya",
        "Saurabh", "Mansi", "Nikhil", "Vaishnavi", "Varun", "Komal", "Dev", "Aishwarya",
        "Harsh", "Rutuja", "Mayur", "Gauri", "Abhishek", "Bhakti", "Akshay", "Divya",
        "Sanket", "Apurva", "Tushar", "Prajakta", "Chinmay", "Manasi", "Parth", "Shreya",
        "Rishi", "Vedika", "Dhruv", "Anjali", "Sahil", "Kritika", "Mihir", "Nandini",
        "atharv", "Palak", "Vedant", "Sanika", "Raj", "Tanaya", "Karan", "Srishti",
    ]
    first_names = [n.capitalize() for n in first_names]
    last_names = [
        "Sharma", "Nair", "Mehta", "Verma", "Joshi", "Kulkarni", "Patil", "Deshmukh",
        "Rao", "Gokhale", "Sawant", "Bane", "More", "Chavan", "Kadam", "Shinde",
        "Pawar", "Jadhav", "Bhosale", "Salunkhe", "Desai", "Kamble", "Gaikwad", "Khatri",
        "Singh", "Gupta", "Patel", "Shah", "Malhotra", "Kapoor", "Menon", "Iyer",
        "Thakur", "Mishra", "Dubey", "Tiwari", "Pandey", "Yadav", "Chaudhary", "Shetty",
        "Bhat", "Kamat", "Naik", "Parab", "Rane", "Gavate", "Mane", "Nikam",
    ]
    dept_plan = [
        ("Computer Engineering", "1F", 110),
        ("Information Technology", "2F", 95),
        ("AI & Data Science", "3F", 80),
        ("Electronics & Telecom", "4F", 78),
        ("Mechanical Engineering", "5F", 68),
        ("Civil Engineering", "6F", 55),
    ]
    years = ["2223", "2324", "2425", "2526"]

    students = []
    used_emails = set()
    global_idx = 0

    for dept_name, dept_code, count in dept_plan:
        for i in range(count):
            fname = first_names[(global_idx * 7 + i * 3) % len(first_names)]
            lname = last_names[(global_idx * 5 + i * 11) % len(last_names)]
            year_tag = years[i % len(years)]
            roll = f"VU{dept_code}{year_tag}{(i + 1):03d}"

            base_email = f"{fname.lower()}.{lname.lower()}"
            email = f"{base_email}@vppcoe.ac.in"
            if email in used_emails:
                email = f"{base_email}.{roll.lower()}@vppcoe.ac.in"
            used_emails.add(email)

            phone_mid = 98200 + (global_idx % 99)
            phone_end = 10000 + ((global_idx * 73) % 89999)
            students.append(
                Student(
                    full_name=f"{fname} {lname}",
                    roll_number=roll,
                    email=email,
                    phone=f"+91 {phone_mid} {phone_end}",
                    department=dept_name,
                )
            )
            global_idx += 1

    return students


def seed_sample_data() -> None:
    """Seed 300+ products and 480+ students for the VPPCOE campus store if DB is empty."""
    if Product.query.count() > 0 or Student.query.count() > 0:
        return

    today = datetime.utcnow().date()
    sample_products = _build_institutional_products(today)
    db.session.add_all(sample_products)
    db.session.flush()

    sample_students = _build_institutional_students()
    db.session.add_all(sample_students)
    db.session.flush()

    by_name = {p.name: p for p in sample_products}
    # Diverse active assignments (first 4 are overdue >30 days so Notifications is active)
    active_specs = [
        (0, "Dell Latitude 5440 Laptop", 38),
        (110, "Arduino Uno R3 Board", 35),
        (205, "Raspberry Pi 5 (8GB) Kit", 33),
        (285, "Fluke 115 Digital Multimeter", 31),
        (363, "Mitutoyo Vernier Caliper (150mm)", 26),
        (431, "Tektronix Digital Storage Oscilloscope", 24),
        (12, "Epson EB-FH06 HD Projector", 21),
        (120, "HP ProDesk 400 Desktop PC", 19),
        (215, "NodeMCU ESP8266 Board", 17),
        (295, "Rigol Arbitrary Function Generator", 15),
        (370, "Mitutoyo Micrometer Screw Gauge", 13),
        (440, "Decade Resistance Box", 11),
        (25, "Arduino Mega 2560 Rev3", 9),
        (135, "Raspberry Pi 4 Model B (4GB)", 8),
        (230, "Hakko FX-888D Soldering Station", 7),
        (310, "Olympus Compound Microscope", 6),
        (385, "Wheatstone Bridge Apparatus", 5),
        (450, "Spectrometer Optical Bench", 5),
        (40, "TP-Link 24-Port Gigabit Switch", 4),
        (150, "D-Link Wi-Fi 6 Access Point", 4),
        (245, "Saleae Logic Analyzer (8-Ch)", 3),
        (325, "LCR Meter Benchtop Unit", 3),
        (400, "Travelling Microscope", 2),
        (460, "Casio fx-991EX Scientific Calculator", 2),
        (55, "Canon EOS DSLR Camera", 1),
        (165, "APC 600VA UPS Backup Unit", 1),
    ]
    for student_idx, product_name, days_ago in active_specs:
        student = sample_students[student_idx]
        product = by_name.get(product_name)
        if not product or product.quantity <= 0:
            continue
        assigned_dt = datetime.utcnow() - timedelta(days=days_ago)
        product.quantity = max(product.quantity - 1, 0)
        if product.quantity == 0:
            product.is_assigned = True
        student.product_id = product.id
        student.assignment_date = assigned_dt.date()
        db.session.add(
            ProductAssignment(
                product_id=product.id,
                student_id=student.id,
                assigned_date=assigned_dt,
                status="assigned",
                notes="Issued for VPPCOE lab / academic project",
            )
        )

    returned_specs = [
        (3, "NodeMCU ESP8266 Board", 29, 20),
        (114, "Spalding Basketball Size 7", 27, 19),
        (210, "Nivia Football Size 5", 25, 18),
        (290, "Yonex Badminton Racket", 23, 16),
        (368, "Kashmir Willow Cricket Bat", 21, 14),
        (435, "Stag Table Tennis Racket", 20, 12),
        (18, "Dell Latitude 5440 Laptop", 18, 11),
        (128, "Epson EB-FH06 HD Projector", 16, 10),
        (222, "Fluke 115 Digital Multimeter", 14, 8),
        (302, "Arduino Uno R3 Board", 12, 7),
        (378, "Mitutoyo Vernier Caliper (150mm)", 10, 5),
        (445, "Olympus Compound Microscope", 8, 4),
    ]
    for student_idx, product_name, assigned_days_ago, returned_days_ago in returned_specs:
        product = by_name.get(product_name)
        if not product:
            continue
        db.session.add(
            ProductAssignment(
                product_id=product.id,
                student_id=sample_students[student_idx].id,
                assigned_date=datetime.utcnow() - timedelta(days=assigned_days_ago),
                returned_date=datetime.utcnow() - timedelta(days=returned_days_ago),
                status="returned",
            )
        )

    admin_user = User.query.filter_by(username=app.config["DEMO_ADMIN_USERNAME"]).first()
    uid = admin_user.id if admin_user else None
    db.session.add_all(
        [
            ActivityLog(user_id=uid, action="seed_data", details=f"Loaded {len(sample_products)} VPPCOE institutional inventory items and {len(sample_students)} student records", timestamp=datetime.utcnow() - timedelta(days=38)),
            ActivityLog(user_id=uid, action="assign_product", details=f"Issued Dell Latitude 5440 Laptop to {sample_students[0].full_name} ({sample_students[0].roll_number})", timestamp=datetime.utcnow() - timedelta(days=38)),
            ActivityLog(user_id=uid, action="assign_product", details=f"Issued Arduino Uno R3 Board to {sample_students[110].full_name} ({sample_students[110].roll_number})", timestamp=datetime.utcnow() - timedelta(days=35)),
            ActivityLog(user_id=uid, action="assign_product", details=f"Issued Raspberry Pi 5 (8GB) Kit to {sample_students[205].full_name} ({sample_students[205].roll_number})", timestamp=datetime.utcnow() - timedelta(days=33)),
            ActivityLog(user_id=uid, action="return_product", details=f"Returned NodeMCU ESP8266 Board from {sample_students[3].full_name} ({sample_students[3].roll_number})", timestamp=datetime.utcnow() - timedelta(days=20)),
            ActivityLog(user_id=uid, action="return_product", details=f"Returned Epson EB-FH06 HD Projector from {sample_students[128].full_name} ({sample_students[128].roll_number})", timestamp=datetime.utcnow() - timedelta(days=10)),
        ]
    )
    db.session.commit()
    app.logger.info("Seeded %d VPPCOE store products and %d students", len(sample_products), len(sample_students))


def init_db() -> None:
    """Create database tables, default admin user, and optional demo data (idempotent)."""
    with app.app_context():
        db.create_all()

        admin_username = app.config["DEMO_ADMIN_USERNAME"]
        admin_password = app.config["DEMO_ADMIN_PASSWORD"]
        admin = User.query.filter_by(username=admin_username).first()
        if not admin:
            admin = User(username=admin_username, is_admin=True)
            admin.set_password(admin_password)
            db.session.add(admin)
            db.session.commit()
            app.logger.info("Created admin user '%s'", admin_username)

        if os.environ.get("SEED_SAMPLE_DATA", "true").lower() == "true":
            seed_sample_data()


# Ensure tables and demo data exist when imported by Gunicorn / WSGI hosts
init_db()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_ENV", "development") == "development"
    app.run(host="0.0.0.0", port=port, debug=debug)
