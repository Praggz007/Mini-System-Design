# 🛡️ Secure Flask User Management & File Sharing Platform

A modern, full-stack Flask web application for secure user authentication, email OTP verification, password recovery, role-based access control, file storage, and real-time administrative upload activity monitoring.

---

## ✨ Features

- **🔐 Secure User Authentication & Email OTP Verification**
  - Register with **Username** and **Email Address**.
  - **Email OTP Verification**: 6-digit cryptographic verification code sent via SMTP upon registration.
  - Verification codes expire automatically after 10 minutes.
  - Integrated **Resend OTP** functionality with expiration protection.
  - Login using either **Username or Email**.
  - Automatic redirect to OTP verification if an unverified user attempts to log in.
  - Password hashing powered by `werkzeug.security` (`generate_password_hash` & `check_password_hash`).
  - Session-based session management with protected routes (`@login_required`).

- **🔑 Password Reset via Email OTP**
  - **Forgot Password Flow**: Request a 6-digit reset code by entering registered username or email.
  - **Reset Password Form**: Securely verify OTP and set a new password with client-side confirmation and eye-toggle visibility.
  - Instant hash update and automatic invalidation of used OTPs.

- **📧 SMTP Email Delivery & Development Mode**
  - Full SMTP support (TLS/SSL, custom ports, SMTP credentials).
  - Graceful fallback in development/offline mode: OTPs are clearly logged to the server console for immediate local testing without requiring external mail servers.

- **👤 Profile Management & Avatar Uploads**
  - Upload a profile picture during registration with instant client-side thumbnail preview.
  - Custom avatar header displayed on user dashboards with fallback initial badges.
  - Verified account status badges across dashboard and admin panel.

- **👑 Role-Based Access Control (RBAC)**
  - Dual roles: `Regular User` and `Admin`.
  - Admin registration option allowing instant promotion to Administrator status.
  - Role-restricted routes and admin controls protected by `@admin_required`.

- **📁 File Upload Center**
  - Drag-and-drop or file browser upload interface.
  - Accepts **all file formats** (`.pdf`, `.csv`, `.docx`, `.png`, `.jpg`, `.zip`, etc.) up to 16 MB.
  - Secure filename handling with timestamp prefixes to prevent file collisions.
  - Personal upload history table with download access and timestamps.

- **📊 Admin Activity Monitoring Dashboard**
  - **Live Overview Metrics**: Real-time counter cards for Total Users, Total Uploads, and Active Admins.
  - **Upload Activity Logs Table**: Complete system-wide upload log displaying user details (Avatar, Username, Email), role, verification status, uploaded filename, exact timestamp, and download links.
  - **User Accounts Directory**: Complete list of registered user accounts with role and verification badges.

- **🎨 Modern & Responsive UI**
  - Warm cream and terracotta aesthetic built with Vanilla CSS.
  - Responsive design optimized for mobile, tablet, and desktop screens.
  - SVG iconography, smooth micro-interactions, and color-coded flash alert banners.

---

## 🛠️ Technology Stack

- **Backend**: Python 3, Flask 3.1.0, Standard Library `smtplib` & `email.mime`
- **Database**: SQLite 3 (`userbase.db`)
- **Security & Utilities**: Werkzeug Security & Utils, Secrets module
- **Frontend**: HTML5, Vanilla CSS3 (Custom Design System), JavaScript (ES6)

---

## 📂 Project Structure

```text
pop/
├── app.py                  # Main Flask application, SMTP/OTP helpers, and routes
├── requirements.txt        # Python package dependencies
├── userbase.db             # SQLite database storing userdata, uploaddata, and OTPs
├── static/
│   └── style.css           # Global custom CSS design system
├── templates/
│   ├── index.html          # Hero homepage
│   ├── login.html          # User login page with password toggle & alerts
│   ├── register.html       # Registration page with profile pic upload & admin toggle
│   ├── verify_otp.html     # 6-digit email OTP verification page with resend action
│   ├── forgot_password.html# Forgot password email/username lookup
│   ├── reset_password.html # Password reset form with OTP verification
│   ├── dashboard.html      # User dashboard with avatar header, role, & status badges
│   ├── upload.html         # File upload center with drag-drop and user history
│   ├── admin_users.html    # Admin activity logs & user directory dashboard
│   └── summary.html        # Comprehensive system & account summary page
└── uploads/                # Directory storing uploaded profile pictures & user files
```

---

## 🗄️ Database Schema

### `userdata` Table
| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | `PRIMARY KEY AUTOINCREMENT` | Unique user identifier |
| `username` | `TEXT` | `NOT NULL UNIQUE` | Account username |
| `email` | `TEXT` | `NOT NULL UNIQUE` | Account email address |
| `password` | `TEXT` | `NOT NULL` | Werkzeug hashed password |
| `profile_picture` | `TEXT` | `NULL` | Stored avatar filename in `uploads/` |
| `role` | `TEXT` | `NOT NULL DEFAULT 'Regular User'` | `Regular User` or `Admin` |
| `is_verified` | `INTEGER` | `NOT NULL DEFAULT 0` | 1 if email verified, 0 if pending |

### `otp_verifications` Table
| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | `PRIMARY KEY AUTOINCREMENT` | Unique OTP record identifier |
| `email` | `TEXT` | `NOT NULL` | Target email address |
| `otp_code` | `TEXT` | `NOT NULL` | 6-digit numeric verification code |
| `purpose` | `TEXT` | `NOT NULL` | `'registration'` or `'password_reset'` |
| `created_at` | `INTEGER` | `NOT NULL` | Unix timestamp of OTP creation |
| `expires_at` | `INTEGER` | `NOT NULL` | Unix timestamp of expiration (10 min) |
| `is_used` | `INTEGER` | `NOT NULL DEFAULT 0` | 1 if used/invalidated, 0 if active |

### `uploaddata` Table
| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | `PRIMARY KEY AUTOINCREMENT` | Unique upload identifier |
| `user_id` | `INTEGER` | `NOT NULL, FOREIGN KEY` | References `userdata(id)` |
| `filename` | `TEXT` | `NOT NULL` | Original file name |
| `file_path` | `TEXT` | `NOT NULL` | Stored file name in `uploads/` |
| `uploaded_at` | `DATETIME` | `DEFAULT CURRENT_TIMESTAMP` | Upload timestamp |

---

## ⚙️ SMTP Environment Configuration

Configure your email provider by setting environment variables (optional for local development, fallback prints OTP directly to the terminal):

```bash
# Optional SMTP Configuration (e.g., Gmail)
export SMTP_SERVER="smtp.gmail.com"
export SMTP_PORT="587"
export SMTP_USE_TLS="True"
export SMTP_USERNAME="your-email@gmail.com"
export SMTP_PASSWORD="your-app-password"
export SMTP_SENDER="your-email@gmail.com"
```

---

## 🚀 Quick Start Guide

### Prerequisites
- Python 3.8+ installed on your system.
- `pip` (Python package manager).

### Installation Steps

1. **Clone the Repository**
   ```bash
   git clone https://github.com/your-username/flask-user-file-management.git
   cd flask-user-file-management
   ```

2. **Install Dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the Application**
   ```bash
   python app.py
   ```

4. **Open in Browser**
   Navigate to `http://127.0.0.1:5000` in your web browser.

---

## 💡 How to Use

1. **Sign Up with OTP Verification**:
   - Go to `http://127.0.0.1:5000/register`.
   - Fill in username, email, and password.
   - Enter the 6-digit OTP code received via email (or displayed in the server terminal during local testing) to verify and activate the account.

2. **Forgot Password Recovery**:
   - Go to `http://127.0.0.1:5000/forgot-password`.
   - Enter your email address or username.
   - Enter the 6-digit reset code and your new password at `/reset-password`.

3. **Log In & Dashboard**:
   - Log in using your verified credentials.
   - Manage uploads, view role badges, and access system summary.

4. **Admin Dashboard (Admin Accounts Only)**:
   - Inspect all user activities, download files, and monitor user verification statuses.

---

## 📄 License

This project is licensed under the MIT License.

