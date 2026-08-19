import os
import sqlite3
import time
import secrets
import string
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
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


def load_env():
    """Load key-value pairs from .env if present."""
    env_file = os.path.join(os.path.dirname(__file__), ".env")
    if os.path.isfile(env_file):
        with open(env_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, val = line.split("=", 1)
                    key = key.strip()
                    val = val.strip().strip("'\"")
                    if key and key not in os.environ:
                        os.environ[key] = val


load_env()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-key-ongc-user-management-2026")
app.config["DATABASE"] = "userbase.db"
app.config["UPLOAD_FOLDER"] = "uploads"
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

# SMTP / Email Configuration
app.config["SMTP_SERVER"] = os.environ.get("SMTP_SERVER", "smtp.gmail.com")
app.config["SMTP_PORT"] = int(os.environ.get("SMTP_PORT", 587))
app.config["SMTP_USE_TLS"] = os.environ.get("SMTP_USE_TLS", "True").lower() in ("true", "1", "yes")
app.config["SMTP_USE_SSL"] = os.environ.get("SMTP_USE_SSL", "False").lower() in ("true", "1", "yes")
app.config["SMTP_USERNAME"] = os.environ.get("SMTP_USERNAME", "")
app.config["SMTP_PASSWORD"] = os.environ.get("SMTP_PASSWORD", "")
app.config["SMTP_SENDER"] = (
    os.environ.get("SMTP_SENDER")
    or app.config["SMTP_USERNAME"]
    or "noreply@secureplatform.com"
)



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
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS otp_verifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            otp_code TEXT NOT NULL,
            purpose TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            is_used INTEGER NOT NULL DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()


init_db()


# ---------------------------------------------------------------------------
# OTP & SMTP Helpers
# ---------------------------------------------------------------------------

def generate_otp(length=6):
    """Generate a cryptographically secure numeric OTP."""
    return "".join(secrets.choice(string.digits) for _ in range(length))


def create_and_store_otp(email, purpose, expires_in=600):
    """
    Invalidate any active OTPs for (email, purpose),
    generate a fresh 6-digit code, and persist to otp_verifications.
    """
    email = email.strip().lower()
    now = int(time.time())
    expires_at = now + expires_in

    db = get_db()
    # Invalidate previous unused OTPs for this email and purpose
    db.execute(
        "UPDATE otp_verifications SET is_used = 1 WHERE email = ? AND purpose = ? AND is_used = 0",
        (email, purpose),
    )

    otp_code = generate_otp(6)
    db.execute(
        """
        INSERT INTO otp_verifications (email, otp_code, purpose, created_at, expires_at, is_used)
        VALUES (?, ?, ?, ?, ?, 0)
        """,
        (email, otp_code, purpose, now, expires_at),
    )
    db.commit()
    return otp_code


def verify_otp_record(email, otp_code, purpose):
    """
    Verify an OTP code for a given email and purpose.
    Returns (success: bool, message: str).
    """
    if not email or not otp_code:
        return False, "Email and OTP code are required."

    email = email.strip().lower()
    otp_code = otp_code.strip()
    now = int(time.time())

    db = get_db()
    record = db.execute(
        """
        SELECT * FROM otp_verifications
        WHERE email = ? AND purpose = ? AND is_used = 0
        ORDER BY created_at DESC LIMIT 1
        """,
        (email, purpose),
    ).fetchone()

    if not record:
        return False, "No active OTP found. Please request a new verification code."

    if now > record["expires_at"]:
        db.execute(
            "UPDATE otp_verifications SET is_used = 1 WHERE id = ?",
            (record["id"],),
        )
        db.commit()
        return False, "Verification code has expired. Please request a new code."

    if record["otp_code"] != otp_code:
        return False, "Invalid verification code. Please check and try again."

    # Mark OTP as successfully used
    db.execute(
        "UPDATE otp_verifications SET is_used = 1 WHERE id = ?",
        (record["id"],),
    )
    db.commit()
    return True, "Verification successful."


def send_otp_email(email, otp_code, purpose="registration"):
    """
    Send OTP verification email via SMTP.
    Falls back gracefully to console logging if SMTP is not configured or in dev mode.
    """
    subject_map = {
        "registration": "Verify Your Email - OTP Verification Code",
        "password_reset": "Password Reset Request - Your OTP Code",
    }
    action_map = {
        "registration": "verify your email address and activate your account",
        "password_reset": "reset your account password",
    }

    subject = subject_map.get(purpose, "Your OTP Verification Code")
    action_text = action_map.get(purpose, "complete your request")

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <style>
            body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background-color: #f4efe7; margin: 0; padding: 24px; color: #2b2118; }}
            .container {{ max-width: 520px; margin: 0 auto; background: #ffffff; border-radius: 16px; padding: 32px; border: 1px solid #dbcab8; box-shadow: 0 8px 24px rgba(77, 51, 32, 0.08); }}
            .header {{ text-align: center; margin-bottom: 24px; }}
            .header h1 {{ font-family: Georgia, serif; color: #2b2118; font-size: 22px; margin: 8px 0 0; }}
            .badge {{ display: inline-block; padding: 4px 12px; background: #f3e4d5; color: #8b4a2f; border-radius: 999px; font-size: 12px; font-weight: 700; text-transform: uppercase; }}
            .content {{ line-height: 1.6; color: #5f5145; font-size: 15px; }}
            .otp-box {{ text-align: center; margin: 28px 0; padding: 18px; background: #faf4ed; border: 2px dashed #b85c38; border-radius: 12px; }}
            .otp-code {{ font-family: 'Courier New', monospace; font-size: 36px; font-weight: 800; letter-spacing: 8px; color: #b85c38; margin: 0; }}
            .expiry-note {{ font-size: 13px; color: #8c7969; margin-top: 8px; }}
            .footer {{ margin-top: 28px; padding-top: 16px; border-top: 1px solid #eae1d6; font-size: 12px; color: #8c7969; text-align: center; }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <span class="badge">Security Verification</span>
                <h1>Secure User Platform</h1>
            </div>
            <div class="content">
                <p>Hello,</p>
                <p>You requested a one-time verification code to <strong>{action_text}</strong>.</p>
                <div class="otp-box">
                    <div class="otp-code">{otp_code}</div>
                    <div class="expiry-note">⏱️ Code expires in <strong>10 minutes</strong></div>
                </div>
                <p>Please enter this code on the verification page to proceed. If you did not make this request, you can safely disregard this email.</p>
            </div>
            <div class="footer">
                <p>&copy; 2026 User Management Platform. All rights reserved.</p>
            </div>
        </div>
    </body>
    </html>
    """

    plain_content = f"""
Secure User Platform - Verification Code

Your OTP code to {action_text} is: {otp_code}

This code is valid for 10 minutes.
If you did not request this code, please ignore this email.
    """

    # Always log OTP in server console for reliable debugging and offline development
    print("=" * 60)
    print(f"[OTP SERVICE] Destination: {email} | Purpose: {purpose} | OTP: {otp_code}")
    print("=" * 60)

    # Attempt SMTP email dispatch if credentials are provided
    smtp_user = app.config["SMTP_USERNAME"]
    smtp_pass = app.config["SMTP_PASSWORD"]

    if smtp_user and smtp_pass:
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = app.config["SMTP_SENDER"]
            msg["To"] = email

            msg.attach(MIMEText(plain_content, "plain"))
            msg.attach(MIMEText(html_content, "html"))

            if app.config["SMTP_USE_SSL"]:
                with smtplib.SMTP_SSL(
                    app.config["SMTP_SERVER"], app.config["SMTP_PORT"], timeout=10
                ) as server:
                    server.login(smtp_user, smtp_pass)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(
                    app.config["SMTP_SERVER"], app.config["SMTP_PORT"], timeout=10
                ) as server:
                    if app.config["SMTP_USE_TLS"]:
                        server.starttls()
                    server.login(smtp_user, smtp_pass)
                    server.send_message(msg)

            return True, "Verification email sent successfully."
        except Exception as e:
            print(f"[SMTP WARNING] Failed to send email via SMTP: {e}")
            return True, f"OTP generated (SMTP send notice: {e})"

    # If no SMTP credentials provided, development mode succeeds gracefully
    return True, "OTP generated (Development mode)."


# ---------------------------------------------------------------------------
# Authentication & Access Decorators
# ---------------------------------------------------------------------------

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access this page.", "error")
            return redirect(url_for("login"))
        return f(*args, **kwargs)

    return decorated_function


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


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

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
            "SELECT id, is_verified FROM userdata WHERE username = ? OR email = ?",
            (username, email),
        ).fetchone()

        if existing_user:
            # If the user already registered but is unverified, offer OTP verification
            if existing_user["is_verified"] == 0:
                otp_code = create_and_store_otp(email, "registration")
                send_otp_email(email, otp_code, "registration")
                session["pending_verification_email"] = email
                flash(
                    f"This account is pending verification. A 6-digit OTP has been sent to {email}.",
                    "info",
                )
                return redirect(url_for("verify_otp", email=email))

            flash("Username or email address is already registered.", "error")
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
            """
            INSERT INTO userdata (username, email, password, profile_picture, role, is_verified)
            VALUES (?, ?, ?, ?, ?, 0)
            """,
            (username, email, hashed_password, profile_pic_filename, role),
        )
        db.commit()

        # Generate and send OTP for registration
        otp_code = create_and_store_otp(email, "registration")
        send_otp_email(email, otp_code, "registration")
        session["pending_verification_email"] = email

        flash(
            f"Account registered! We've sent a 6-digit verification code to {email}. Please enter it below to verify your email.",
            "success",
        )
        return redirect(url_for("verify_otp", email=email))

    return render_template("register.html")


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    email = request.args.get("email") or session.get("pending_verification_email") or ""
    email = email.strip().lower()

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        otp_code = request.form.get("otp", "").strip()

        if not email or not otp_code:
            flash("Please provide your email and the 6-digit verification code.", "error")
            return render_template("verify_otp.html", email=email)

        success, message = verify_otp_record(email, otp_code, "registration")

        if success:
            db = get_db()
            db.execute("UPDATE userdata SET is_verified = 1 WHERE email = ?", (email,))
            db.commit()

            user = db.execute("SELECT * FROM userdata WHERE email = ?", (email,)).fetchone()
            session.pop("pending_verification_email", None)

            if user:
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["email"] = user["email"]
                session["role"] = user["role"]
                session["profile_picture"] = user["profile_picture"]
                flash(
                    f"Email verified successfully! Welcome to your dashboard, {user['username']}.",
                    "success",
                )
                return redirect(url_for("dashboard"))

            flash("Email verified successfully! Please log in.", "success")
            return redirect(url_for("login"))
        else:
            flash(message, "error")
            return render_template("verify_otp.html", email=email)

    return render_template("verify_otp.html", email=email)


@app.route("/resend-otp", methods=["POST"])
def resend_otp():
    email = request.form.get("email", "").strip().lower()
    purpose = request.form.get("purpose", "registration").strip()

    if not email:
        flash("Email address is required to resend verification code.", "error")
        return redirect(url_for("login"))

    db = get_db()
    user = db.execute("SELECT id, email FROM userdata WHERE email = ?", (email,)).fetchone()

    if not user:
        flash("No account registered with that email address.", "error")
        return redirect(url_for("register"))

    otp_code = create_and_store_otp(email, purpose)
    send_otp_email(email, otp_code, purpose)

    flash(
        f"A fresh verification code has been dispatched to {email}. Please check your inbox.",
        "info",
    )

    if purpose == "password_reset":
        return redirect(url_for("reset_password", email=email))
    return redirect(url_for("verify_otp", email=email))


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        identity = request.form.get("identity", "").strip()

        if not identity:
            flash("Please enter your registered email address or username.", "error")
            return render_template("forgot_password.html")

        db = get_db()
        user = db.execute(
            "SELECT * FROM userdata WHERE username = ? OR LOWER(email) = ?",
            (identity, identity.lower()),
        ).fetchone()

        if not user:
            flash("No registered account found with that username or email address.", "error")
            return render_template("forgot_password.html", identity=identity)

        user_email = user["email"]
        otp_code = create_and_store_otp(user_email, "password_reset")
        send_otp_email(user_email, otp_code, "password_reset")

        session["reset_email"] = user_email
        flash(
            f"A 6-digit password reset code has been sent to {user_email}. Enter the code below to set a new password.",
            "success",
        )
        return redirect(url_for("reset_password", email=user_email))

    return render_template("forgot_password.html")


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    email = request.args.get("email") or session.get("reset_email") or ""
    email = email.strip().lower()

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        otp_code = request.form.get("otp", "").strip()
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not email or not otp_code or not new_password:
            flash("Please fill in all required fields.", "error")
            return render_template("reset_password.html", email=email)

        if len(new_password) < 6:
            flash("New password must be at least 6 characters long.", "error")
            return render_template("reset_password.html", email=email)

        if new_password != confirm_password:
            flash("Passwords do not match. Please verify your new password.", "error")
            return render_template("reset_password.html", email=email)

        success, message = verify_otp_record(email, otp_code, "password_reset")

        if success:
            db = get_db()
            hashed_password = generate_password_hash(new_password)
            db.execute(
                "UPDATE userdata SET password = ? WHERE email = ?",
                (hashed_password, email),
            )
            db.commit()
            session.pop("reset_email", None)

            flash(
                "Your password has been successfully reset! You can now log in with your new password.",
                "success",
            )
            return redirect(url_for("login"))
        else:
            flash(message, "error")
            return render_template("reset_password.html", email=email)

    return render_template("reset_password.html", email=email)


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
            # Check if user email has been verified
            if user["is_verified"] == 0:
                otp_code = create_and_store_otp(user["email"], "registration")
                send_otp_email(user["email"], otp_code, "registration")
                session["pending_verification_email"] = user["email"]
                flash(
                    f"Your email address is not verified yet. We have sent a 6-digit verification code to {user['email']}.",
                    "info",
                )
                return redirect(url_for("verify_otp", email=user["email"]))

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
               userdata.username, userdata.email, userdata.role, userdata.profile_picture, userdata.is_verified
        FROM uploaddata
        JOIN userdata ON uploaddata.user_id = userdata.id
        ORDER BY uploaddata.uploaded_at DESC
    """).fetchall()

    all_users = db.execute(
        "SELECT id, username, email, role, profile_picture, is_verified FROM userdata ORDER BY id DESC"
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
    db = get_db()
    user = None
    uploads_count = 0
    total_users = 0
    total_uploads = 0

    if "user_id" in session:
        user = db.execute(
            "SELECT * FROM userdata WHERE id = ?", (session["user_id"],)
        ).fetchone()
        uploads_count = db.execute(
            "SELECT COUNT(*) as count FROM uploaddata WHERE user_id = ?",
            (session["user_id"],),
        ).fetchone()["count"]

    total_users = db.execute("SELECT COUNT(*) as count FROM userdata").fetchone()["count"]
    total_uploads = db.execute("SELECT COUNT(*) as count FROM uploaddata").fetchone()["count"]

    stats = {
        "total_users": total_users,
        "total_uploads": total_uploads,
        "user_uploads": uploads_count,
    }

    return render_template("summary.html", user=user, stats=stats)


if __name__ == "__main__":
    app.run(debug=True)




