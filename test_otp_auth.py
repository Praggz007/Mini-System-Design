import unittest
import os
import sqlite3
import time
from werkzeug.security import check_password_hash
from app import app, init_db, get_db, create_and_store_otp, verify_otp_record


class TestOTPAndAuth(unittest.TestCase):
    def setUp(self):
        self.test_db = "test_userbase.db"
        app.config["DATABASE"] = self.test_db
        app.config["TESTING"] = True
        app.config["SECRET_KEY"] = "test-secret-key"
        self.client = app.test_client()

        with app.app_context():
            init_db()

    def tearDown(self):
        if os.path.exists(self.test_db):
            os.remove(self.test_db)

    def test_otp_generation_and_verification(self):
        with app.app_context():
            email = "user1@test.com"
            otp = create_and_store_otp(email, "registration", expires_in=300)
            self.assertEqual(len(otp), 6)
            self.assertTrue(otp.isdigit())

            # Test invalid code
            success, msg = verify_otp_record(email, "000000", "registration")
            self.assertFalse(success)

            # Test valid code
            success, msg = verify_otp_record(email, otp, "registration")
            self.assertTrue(success)

            # Test replay / already used code
            success, msg = verify_otp_record(email, otp, "registration")
            self.assertFalse(success)

    def test_registration_with_otp_flow(self):
        # 1. Register new user
        res = self.client.post("/register", data={
            "username": "tester1",
            "email": "tester1@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Verify Your Account", res.data)

        # 2. Check DB: user exists but is unverified (is_verified = 0)
        with app.app_context():
            db = get_db()
            user = db.execute("SELECT * FROM userdata WHERE email = ?", ("tester1@example.com",)).fetchone()
            self.assertIsNotNone(user)
            self.assertEqual(user["is_verified"], 0)

            # Retrieve generated OTP
            otp_record = db.execute(
                "SELECT otp_code FROM otp_verifications WHERE email = ? AND purpose = 'registration'",
                ("tester1@example.com",)
            ).fetchone()
            self.assertIsNotNone(otp_record)
            otp_code = otp_record["otp_code"]

        # 3. Submit OTP to verify
        res_otp = self.client.post("/verify-otp", data={
            "email": "tester1@example.com",
            "otp": otp_code,
        }, follow_redirects=True)
        self.assertEqual(res_otp.status_code, 200)
        self.assertIn(b"Welcome back, tester1", res_otp.data)

        # 4. Check DB: user is now verified (is_verified = 1)
        with app.app_context():
            db = get_db()
            user = db.execute("SELECT * FROM userdata WHERE email = ?", ("tester1@example.com",)).fetchone()
            self.assertEqual(user["is_verified"], 1)

    def test_forgot_password_and_reset_flow(self):
        # Create a verified user
        with app.app_context():
            db = get_db()
            from werkzeug.security import generate_password_hash
            db.execute(
                "INSERT INTO userdata (username, email, password, role, is_verified) VALUES (?, ?, ?, ?, ?)",
                ("tester2", "tester2@example.com", generate_password_hash("OldPassword123"), "Regular User", 1)
            )
            db.commit()

        # 1. Request forgot password OTP
        res_forgot = self.client.post("/forgot-password", data={
            "identity": "tester2@example.com"
        }, follow_redirects=True)
        self.assertEqual(res_forgot.status_code, 200)
        self.assertIn(b"Reset Password", res_forgot.data)

        # 2. Fetch reset OTP from DB
        with app.app_context():
            db = get_db()
            otp_record = db.execute(
                "SELECT otp_code FROM otp_verifications WHERE email = ? AND purpose = 'password_reset'",
                ("tester2@example.com",)
            ).fetchone()
            self.assertIsNotNone(otp_record)
            reset_otp = otp_record["otp_code"]

        # 3. Submit new password with reset OTP
        res_reset = self.client.post("/reset-password", data={
            "email": "tester2@example.com",
            "otp": reset_otp,
            "new_password": "NewSecretPassword2026",
            "confirm_password": "NewSecretPassword2026",
        }, follow_redirects=True)
        self.assertEqual(res_reset.status_code, 200)
        self.assertIn(b"Log In", res_reset.data)

        # 4. Verify user can log in with new password
        res_login = self.client.post("/login", data={
            "identity": "tester2@example.com",
            "password": "NewSecretPassword2026",
        }, follow_redirects=True)
        self.assertEqual(res_login.status_code, 200)
        self.assertIn(b"Welcome back, tester2", res_login.data)

    def test_unverified_user_login_intercept(self):
        # Create unverified user
        with app.app_context():
            db = get_db()
            from werkzeug.security import generate_password_hash
            db.execute(
                "INSERT INTO userdata (username, email, password, role, is_verified) VALUES (?, ?, ?, ?, ?)",
                ("unverified_user", "unverified@example.com", generate_password_hash("SecretPass123"), "Regular User", 0)
            )
            db.commit()

        # Attempt to login
        res = self.client.post("/login", data={
            "identity": "unverified@example.com",
            "password": "SecretPass123",
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        # Should be redirected to verify-otp
        self.assertIn(b"Verify Your Account", res.data)
        self.assertIn(b"Your email address is not verified yet", res.data)


if __name__ == "__main__":
    unittest.main()
