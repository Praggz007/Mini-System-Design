import os
import sqlite3
import time
from functools import wraps
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
    g,
    send_from_directory,
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename


app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-secret-key-ongc-user-management-2026"
app.config["DATABASE"] = "userbase.db"
app.config["UPLOAD_FOLDER"] = "uploads"
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = getattr(g, "db", None)
    if db is not None:
        db.close()



def init_db():
    conn = sqlite3.connect(app.config["DATABASE"])
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS userdata (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            profile_picture TEXT,
            role TEXT NOT NULL DEFAULT 'Regular User',
            is_verified INTEGER NOT NULL DEFAULT 0
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS uploaddata (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            file_path TEXT NOT NULL,
            uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES userdata(id)
        )
    """)
    conn.commit()
    conn.close()


init_db()


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access this page.", "error")
            return redirect(url_for("login"))
        return f(*args, **kwargs)

    return decorated_function


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/uploads/<filename>")
def uploaded_file(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)


@app.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        is_admin = request.form.get("is_admin")

        role = "Admin" if is_admin else "Regular User"

        if not username or not email or not password:
            flash("All required fields must be filled out.", "error")
            return render_template("register.html", username=username, email=email)

        if len(username) < 3:
            flash("Username must be at least 3 characters long.", "error")
            return render_template("register.html", username=username, email=email)

        if len(password) < 6:
            flash("Password must be at least 6 characters long.", "error")
            return render_template("register.html", username=username, email=email)

        if password != confirm_password:
            flash("Passwords do not match. Please verify your password.", "error")
            return render_template("register.html", username=username, email=email)

        db = get_db()
        existing_user = db.execute(
            "SELECT id FROM userdata WHERE username = ? OR email = ?",
            (username, email),
        ).fetchone()

        if existing_user:
            flash(
                "Username or email address is already registered.",
                "error",
            )
            return render_template("register.html", username=username, email=email)

        profile_pic_filename = None
        if "profile_picture" in request.files:
            file = request.files["profile_picture"]
            if file and file.filename != "":
                filename = secure_filename(file.filename)
                if filename:
                    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
                    unique_filename = f"avatar_{int(time.time())}_{filename}"
                    file_path = os.path.join(app.config["UPLOAD_FOLDER"], unique_filename)
                    file.save(file_path)
                    profile_pic_filename = unique_filename

        hashed_password = generate_password_hash(password)
        db.execute(
            "INSERT INTO userdata (username, email, password, profile_picture, role, is_verified) VALUES (?, ?, ?, ?, ?, ?)",
            (username, email, hashed_password, profile_pic_filename, role, 1),
        )
        db.commit()

        flash(
            f"Registration successful as {role}! You can now log in with your credentials.",
            "success",
        )
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        identity = request.form.get("identity", "").strip()
        password = request.form.get("password", "")

        if not identity or not password:
            flash("Please provide both username/email and password.", "error")
            return render_template("login.html", identity=identity)

        db = get_db()
        user = db.execute(
            "SELECT * FROM userdata WHERE username = ? OR LOWER(email) = ?",
            (identity, identity.lower()),
        ).fetchone()

        if user and check_password_hash(user["password"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["email"] = user["email"]
            session["role"] = user["role"]
            session["profile_picture"] = user["profile_picture"]
            flash(f"Welcome back, {user['username']}!", "success")
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid username/email or password.", "error")
            return render_template("login.html", identity=identity)

    return render_template("login.html")



@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    user = db.execute(
        "SELECT * FROM userdata WHERE id = ?", (session["user_id"],)
    ).fetchone()
    endpoints = [rule.endpoint for rule in app.url_map.iter_rules()]
    return render_template("dashboard.html", user=user, endpoints=endpoints)


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been successfully logged out.", "info")
    return redirect(url_for("login"))


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access the admin area.", "error")
            return redirect(url_for("login"))
        if session.get("role") != "Admin":
            flash("Access denied. Administrator privileges required.", "error")
            return redirect(url_for("dashboard"))
        return f(*args, **kwargs)

    return decorated_function


@app.route("/forgot-password")
def forgot_password():
    return render_template("forgot_password.html")


@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    db = get_db()

    if request.method == "POST":
        if "file" not in request.files:
            flash("No file part in the request.", "error")
            return redirect(url_for("upload"))

        file = request.files["file"]

        if file.filename == "":
            flash("No file selected for upload. Please select a file from your device.", "error")
            return redirect(url_for("upload"))

        if file:
            filename = secure_filename(file.filename)
            if not filename:
                filename = f"file_{int(time.time())}"

            os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
            stored_filename = f"doc_{session['user_id']}_{int(time.time())}_{filename}"
            file_path = os.path.join(app.config["UPLOAD_FOLDER"], stored_filename)

            file.save(file_path)

            db.execute(
                "INSERT INTO uploaddata (user_id, filename, file_path) VALUES (?, ?, ?)",
                (session["user_id"], filename, stored_filename),
            )
            db.commit()

            flash(f"File '{filename}' uploaded successfully!", "success")
            return redirect(url_for("upload"))

    user_uploads = db.execute(
        "SELECT * FROM uploaddata WHERE user_id = ? ORDER BY uploaded_at DESC",
        (session["user_id"],),
    ).fetchall()

    return render_template("upload.html", uploads=user_uploads)


@app.route("/admin/users")
@admin_required
def admin_users():
    db = get_db()

    activities = db.execute("""
        SELECT uploaddata.id, uploaddata.filename, uploaddata.file_path, uploaddata.uploaded_at,
               userdata.username, userdata.email, userdata.role, userdata.profile_picture
        FROM uploaddata
        JOIN userdata ON uploaddata.user_id = userdata.id
        ORDER BY uploaddata.uploaded_at DESC
    """).fetchall()

    all_users = db.execute(
        "SELECT id, username, email, role, profile_picture FROM userdata ORDER BY id DESC"
    ).fetchall()

    total_users = len(all_users)
    total_uploads = len(activities)
    admin_count = sum(1 for u in all_users if u["role"] == "Admin")

    stats = {
        "total_users": total_users,
        "total_uploads": total_uploads,
        "admin_count": admin_count,
    }

    return render_template("admin_users.html", activities=activities, users=all_users, stats=stats)


@app.route("/summary")
def summary():
    return render_template("summary.html")


@app.route("/verify-otp")
def verify_otp():
    return render_template("verify_otp.html")


if __name__ == "__main__":
    app.run(debug=True)



