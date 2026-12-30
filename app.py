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
def seed_sample_data() -> None:
    """Seed realistic sample inventory, students, and assignments if DB is empty."""
    if Product.query.count() > 0 or Student.query.count() > 0:
        return

    today = datetime.utcnow().date()
    sample_products = [
        Product(name="Dell XPS 15 Laptop", category="Electronics", quantity=10, min_stock_level=3, description="High-performance laptop for CS labs and projects", date_of_issue=today - timedelta(days=45)),
        Product(name="HP LaserJet Pro Printer", category="Electronics", quantity=4, min_stock_level=2, description="Networked monochrome office printer", date_of_issue=today - timedelta(days=60)),
        Product(name="Arduino Starter Kit", category="Lab Equipment", quantity=2, min_stock_level=5, description="Microcontroller kit with sensors and breadboards", date_of_issue=today - timedelta(days=25)),
        Product(name="Digital Microscope", category="Lab Equipment", quantity=8, min_stock_level=2, description="USB digital microscope for biology lab", date_of_issue=today - timedelta(days=40)),
        Product(name="Epson HD Projector", category="Electronics", quantity=3, min_stock_level=2, description="1080p seminar hall projector", date_of_issue=today - timedelta(days=35)),
        Product(name="Casio fx-991EX Calculator", category="Electronics", quantity=3, min_stock_level=5, description="Scientific calculator for engineering exams", date_of_issue=today - timedelta(days=15)),
        Product(name="Ergonomic Office Chair", category="Furniture", quantity=14, min_stock_level=5, description="Adjustable mesh office chair", date_of_issue=today - timedelta(days=90)),
        Product(name="Whiteboard Markers (Pack)", category="Stationery", quantity=48, min_stock_level=10, description="Assorted low-odor dry-erase markers", date_of_issue=today - timedelta(days=10)),
        Product(name="A4 Ruled Notebooks", category="Stationery", quantity=95, min_stock_level=20, description="200-page campus stationery notebooks", date_of_issue=today - timedelta(days=12)),
        Product(name="Spalding Basketball", category="Sports", quantity=12, min_stock_level=4, description="Official size 7 indoor/outdoor basketball", date_of_issue=today - timedelta(days=30)),
    ]
    db.session.add_all(sample_products)
    db.session.flush()

    sample_students = [
        Student(full_name="Aarav Sharma", roll_number="CS2024001", email="aarav.sharma@campus.edu", phone="+91 98201 11201", department="Computer Science"),
        Student(full_name="Priya Nair", roll_number="EE2024002", email="priya.nair@campus.edu", phone="+91 98201 11202", department="Electrical Engineering"),
        Student(full_name="Rohan Mehta", roll_number="ME2024003", email="rohan.mehta@campus.edu", phone="+91 98201 11203", department="Mechanical Engineering"),
        Student(full_name="Ananya Verma", roll_number="CS2024004", email="ananya.verma@campus.edu", phone="+91 98201 11204", department="Computer Science"),
        Student(full_name="Kabir Joshi", roll_number="EC2024005", email="kabir.joshi@campus.edu", phone="+91 98201 11205", department="Electronics & Comm"),
        Student(full_name="Sneha Kulkarni", roll_number="CE2024006", email="sneha.kulkarni@campus.edu", phone="+91 98201 11206", department="Civil Engineering"),
    ]
    db.session.add_all(sample_students)
    db.session.flush()

    # Create active assignments (one overdue >30 days so Notifications feels real)
    assignment_specs = [
        (sample_students[0], sample_products[0], 36),  # Overdue laptop
        (sample_students[1], sample_products[2], 14),  # Arduino kit
        (sample_students[2], sample_products[5], 8),   # Calculator
        (sample_students[4], sample_products[4], 5),   # Projector
    ]
    for student, product, days_ago in assignment_specs:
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
            )
        )

    # Historical returned assignment
    db.session.add(
        ProductAssignment(
            product_id=sample_products[3].id,
            student_id=sample_students[3].id,
            assigned_date=datetime.utcnow() - timedelta(days=28),
            returned_date=datetime.utcnow() - timedelta(days=19),
            status="returned",
        )
    )

    admin_user = User.query.filter_by(username=app.config["DEMO_ADMIN_USERNAME"]).first()
    db.session.add_all(
        [
            ActivityLog(user_id=admin_user.id if admin_user else None, action="seed_data", details="Initialized sample inventory and student records", timestamp=datetime.utcnow() - timedelta(days=36)),
            ActivityLog(user_id=admin_user.id if admin_user else None, action="assign_product", details="Assigned Dell XPS 15 Laptop to Aarav Sharma (CS2024001)", timestamp=datetime.utcnow() - timedelta(days=36)),
            ActivityLog(user_id=admin_user.id if admin_user else None, action="assign_product", details="Assigned Arduino Starter Kit to Priya Nair (EE2024002)", timestamp=datetime.utcnow() - timedelta(days=14)),
            ActivityLog(user_id=admin_user.id if admin_user else None, action="return_product", details="Returned Digital Microscope from Ananya Verma (CS2024004)", timestamp=datetime.utcnow() - timedelta(days=19)),
        ]
    )
    db.session.commit()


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
