# 🛡️ Secure Flask User Management & File Sharing Platform

A modern, full-stack Flask web application for secure user authentication, role-based access control, file storage, and real-time administrative upload activity monitoring.

---

## ✨ Features

- **🔐 Secure User Authentication**
  - Register with **Username** and **Email Address**.
  - Login using either **Username or Email**.
  - Password hashing powered by `werkzeug.security` (`generate_password_hash` & `check_password_hash`).
  - Session-based session management with protected routes (`@login_required`).

- **👤 Profile Management & Avatar Uploads**
  - Upload a profile picture during registration with instant client-side thumbnail preview.
  - Custom avatar header displayed on user dashboards with fallback initial badges.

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
  - **Upload Activity Logs Table**: Complete system-wide upload log displaying user details (Avatar, Username, Email), role, uploaded filename, exact timestamp, and download links.
  - **User Accounts Directory**: Complete list of registered user accounts and assigned roles.

- **🎨 Modern & Responsive UI**
  - Warm cream and terracotta aesthetic built with Vanilla CSS.
  - Responsive design optimized for mobile, tablet, and desktop screens.
  - SVG iconography, smooth micro-interactions, and color-coded flash alert banners.

---

## 🛠️ Technology Stack

- **Backend**: Python 3, Flask 3.1.0
- **Database**: SQLite 3 (`userbase.db`)
- **Security & Utilities**: Werkzeug Security & Utils
- **Frontend**: HTML5, Vanilla CSS3 (Custom Design System), JavaScript (ES6)

---

## 📂 Project Structure

```text
pop/
├── app.py                  # Main Flask application, routes, and DB helper functions
├── requirements.txt        # Python package dependencies
├── userbase.db             # SQLite database storing userdata and uploaddata
├── static/
│   └── style.css           # Global custom CSS design system
├── templates/
│   ├── index.html          # Hero homepage
│   ├── login.html          # User login page with password toggle & alerts
│   ├── register.html       # Registration page with profile pic upload & admin toggle
│   ├── dashboard.html      # User dashboard with avatar header & role badges
│   ├── upload.html         # File upload center with drag-drop and user history
│   ├── admin_users.html    # Admin activity logs & user directory dashboard
│   ├── forgot_password.html# Forgot password placeholder
│   ├── summary.html        # Summary page placeholder
│   └── verify_otp.html     # OTP verification placeholder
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
| `is_verified` | `INTEGER` | `NOT NULL DEFAULT 0` | Account verification status |

### `uploaddata` Table
| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | `PRIMARY KEY AUTOINCREMENT` | Unique upload identifier |
| `user_id` | `INTEGER` | `NOT NULL, FOREIGN KEY` | References `userdata(id)` |
| `filename` | `TEXT` | `NOT NULL` | Original file name |
| `file_path` | `TEXT` | `NOT NULL` | Stored file name in `uploads/` |
| `uploaded_at` | `DATETIME` | `DEFAULT CURRENT_TIMESTAMP` | Upload timestamp |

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

2. **Create a Virtual Environment (Optional but Recommended)**
   ```bash
   # Windows
   python -m venv venv
   venv\Scripts\activate

   # macOS/Linux
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Install Dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Run the Application**
   ```bash
   python app.py
   ```

5. **Open in Browser**
   Navigate to `http://127.0.0.1:5000` in your web browser.

---

## 💡 How to Use

1. **Create an Account**:
   - Go to `http://127.0.0.1:5000/register`.
   - Enter your Username, Email, and Password.
   - *(Optional)* Choose a profile picture to display on your dashboard.
   - *(Optional)* Check **Register as Admin** if you want Administrator privileges.

2. **Log In**:
   - Go to `http://127.0.0.1:5000/login`.
   - Enter your Username or Email address and Password.

3. **Upload Files**:
   - Navigate to **Upload Files** from your dashboard.
   - Drag and drop or browse for any file on your computer and click **Start Upload**.

4. **Admin Dashboard (Admin Accounts Only)**:
   - Log in with an Admin account and click **Admin Panel**.
   - View live stats, inspect all user upload activities with exact timestamps, and download uploaded files.

---

## 📄 License

This project is licensed under the MIT License - feel free to use and customize for your own projects!
