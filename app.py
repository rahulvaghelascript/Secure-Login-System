"""
Secure Login System - Production-Ready Flask Application
Features: Argon2 Password Hashing, SQL Injection Protection, Session Management, 2FA
"""

import os
import secrets
import re
import sqlite3
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, abort
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import pyotp
import qrcode
import qrcode.image.svg
from io import BytesIO
import base64

# ───────────────────────────────────────────────
# APPLICATION CONFIGURATION
# ───────────────────────────────────────────────
app = Flask(__name__)

# Security Configuration (Production-ready defaults)
app.config.update(
    SECRET_KEY=os.environ.get('SECRET_KEY') or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=False,  # Set to True when using HTTPS
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
    MAX_CONTENT_LENGTH=16 * 1024 * 1024,  # 16MB max upload
)

# Rate Limiting - Prevents brute force attacks
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

# Argon2 Password Hasher (Winner of Password Hashing Competition)
ph = PasswordHasher(
    time_cost=3,      # Number of iterations
    memory_cost=65536,  # 64MB memory usage
    parallelism=4,     # Number of parallel threads
    hash_len=32,
    salt_len=16
)

# ───────────────────────────────────────────────
# DATABASE SETUP (SQLite with parameterized queries)
# ───────────────────────────────────────────────
DATABASE = 'secure_auth.db'

def get_db():
    """Get database connection with row factory"""
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initialize database with secure schema"""
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            failed_attempts INTEGER DEFAULT 0,
            locked_until TIMESTAMP,
            is_active INTEGER DEFAULT 1,
            role TEXT DEFAULT 'user',
            twofa_secret TEXT,
            twofa_enabled INTEGER DEFAULT 0
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            ip_address TEXT,
            user_agent TEXT,
            status TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            session_token TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP NOT NULL,
            ip_address TEXT,
            user_agent TEXT,
            is_active INTEGER DEFAULT 1,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    conn.commit()
    conn.close()
    print("[+] Database initialized successfully")

# Initialize database on startup
init_db()

# ───────────────────────────────────────────────
# INPUT VALIDATION
# ───────────────────────────────────────────────
class Validator:
    """Input validation to prevent injection and malformed data"""

    USERNAME_PATTERN = re.compile(r'^[a-zA-Z0-9_]{3,30}$')
    EMAIL_PATTERN = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
    PASSWORD_MIN_LENGTH = 8

    @staticmethod
    def validate_username(username):
        if not username or not isinstance(username, str):
            return False, "Username is required"
        if not Validator.USERNAME_PATTERN.match(username):
            return False, "Username must be 3-30 characters, alphanumeric and underscores only"
        return True, None

    @staticmethod
    def validate_email(email):
        if not email or not isinstance(email, str):
            return False, "Email is required"
        if len(email) > 254:
            return False, "Email too long"
        if not Validator.EMAIL_PATTERN.match(email):
            return False, "Invalid email format"
        return True, None

    @staticmethod
    def validate_password(password):
        if not password or not isinstance(password, str):
            return False, "Password is required"
        if len(password) < Validator.PASSWORD_MIN_LENGTH:
            return False, f"Password must be at least {Validator.PASSWORD_MIN_LENGTH} characters"
        if not re.search(r'[A-Z]', password):
            return False, "Password must contain at least one uppercase letter"
        if not re.search(r'[a-z]', password):
            return False, "Password must contain at least one lowercase letter"
        if not re.search(r'\d', password):
            return False, "Password must contain at least one digit"
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            return False, "Password must contain at least one special character"
        return True, None

# ───────────────────────────────────────────────
# SECURITY HELPERS
# ───────────────────────────────────────────────
def generate_session_token():
    """Generate cryptographically secure session token"""
    return secrets.token_urlsafe(32)

def log_login_attempt(user_id, ip, user_agent, status):
    """Log authentication attempts for security auditing"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO login_logs (user_id, ip_address, user_agent, status)
        VALUES (?, ?, ?, ?)
    """, (user_id, ip, user_agent, status))
    conn.commit()
    conn.close()

def is_account_locked(user):
    """Check if account is temporarily locked due to failed attempts"""
    if user['locked_until'] and datetime.now() < datetime.fromisoformat(user['locked_until']):
        return True
    return False

def increment_failed_attempts(user_id):
    """Track failed login attempts and lock account if threshold reached"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ?', (user_id,))
    cursor.execute('SELECT failed_attempts FROM users WHERE id = ?', (user_id,))
    attempts = cursor.fetchone()['failed_attempts']

    if attempts >= 5:
        lock_time = datetime.now() + timedelta(minutes=30)
        cursor.execute('UPDATE users SET locked_until = ? WHERE id = ?', (lock_time.isoformat(), user_id))

    conn.commit()
    conn.close()

def reset_failed_attempts(user_id):
    """Reset failed attempts on successful login"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        UPDATE users SET failed_attempts = 0, locked_until = NULL 
        WHERE id = ?
    """, (user_id,))
    conn.commit()
    conn.close()

def require_auth(f):
    """Decorator to require authentication"""
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def require_2fa(f):
    """Decorator to require 2FA verification"""
    @wraps(f)
    def decorated(*args, **kwargs):
        if '2fa_verified' not in session or not session['2fa_verified']:
            flash('Please complete 2FA verification', 'warning')
            return redirect(url_for('verify_2fa'))
        return f(*args, **kwargs)
    return decorated

# ───────────────────────────────────────────────
# ROUTES
# ───────────────────────────────────────────────

@app.route('/')
def index():
    """Home page"""
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def register():
    """User registration with validation and Argon2 hashing"""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        # Validate inputs
        valid, error = Validator.validate_username(username)
        if not valid:
            flash(error, 'danger')
            return redirect(url_for('register'))

        valid, error = Validator.validate_email(email)
        if not valid:
            flash(error, 'danger')
            return redirect(url_for('register'))

        valid, error = Validator.validate_password(password)
        if not valid:
            flash(error, 'danger')
            return redirect(url_for('register'))

        if password != confirm_password:
            flash('Passwords do not match', 'danger')
            return redirect(url_for('register'))

        # Check if user exists (SQL Injection protected via parameterized query)
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('SELECT id FROM users WHERE username = ? OR email = ?', (username, email))
        if cursor.fetchone():
            flash('Username or email already exists', 'danger')
            conn.close()
            return redirect(url_for('register'))

        # Hash password with Argon2
        password_hash = ph.hash(password)

        # Generate 2FA secret (optional - can be enabled later)
        twofa_secret = pyotp.random_base32()

        # Insert new user (SQL Injection protected)
        try:
            cursor.execute("""
                INSERT INTO users (username, email, password_hash, twofa_secret)
                VALUES (?, ?, ?, ?)
            """, (username, email, password_hash, twofa_secret))
            conn.commit()
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('login'))
        except sqlite3.Error as e:
            flash('Registration failed. Please try again.', 'danger')
            app.logger.error(f"Registration error: {e}")
        finally:
            conn.close()

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def login():
    """User login with brute force protection and session management"""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        remember = request.form.get('remember', False)

        if not username or not password:
            flash('Please provide both username and password', 'danger')
            return redirect(url_for('login'))

        # Fetch user (SQL Injection protected)
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM users WHERE username = ? OR email = ?', (username, username))
        user = cursor.fetchone()
        conn.close()

        if not user:
            flash('Invalid credentials', 'danger')
            return redirect(url_for('login'))

        # Check account lockout
        if is_account_locked(user):
            flash('Account temporarily locked due to too many failed attempts. Try again in 30 minutes.', 'danger')
            log_login_attempt(user['id'], request.remote_addr, request.user_agent.string, 'locked')
            return redirect(url_for('login'))

        # Verify password with Argon2
        try:
            ph.verify(user['password_hash'], password)
        except VerifyMismatchError:
            increment_failed_attempts(user['id'])
            log_login_attempt(user['id'], request.remote_addr, request.user_agent.string, 'failed')
            flash('Invalid credentials', 'danger')
            return redirect(url_for('login'))

        # Check if rehash needed (Argon2 parameter updates)
        if ph.check_needs_rehash(user['password_hash']):
            new_hash = ph.hash(password)
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET password_hash = ? WHERE id = ?', (new_hash, user['id']))
            conn.commit()
            conn.close()

        # Reset failed attempts
        reset_failed_attempts(user['id'])

        # Create session
        session_token = generate_session_token()
        expires_at = datetime.now() + (timedelta(days=7) if remember else timedelta(hours=1))

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO sessions (user_id, session_token, expires_at, ip_address, user_agent)
            VALUES (?, ?, ?, ?, ?)
        """, (user['id'], session_token, expires_at, request.remote_addr, request.user_agent.string))
        conn.commit()
        conn.close()

        # Set session data
        session['user_id'] = user['id']
        session['username'] = user['username']
        session['role'] = user['role']
        session['session_token'] = session_token
        session.permanent = bool(remember)

        # Update last login
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('UPDATE users SET last_login = ? WHERE id = ?', (datetime.now().isoformat(), user['id']))
        conn.commit()
        conn.close()

        log_login_attempt(user['id'], request.remote_addr, request.user_agent.string, 'success')

        # Check if 2FA is enabled
        if user['twofa_enabled']:
            session['2fa_pending'] = True
            session['2fa_verified'] = False
            flash('Please enter your 2FA code', 'info')
            return redirect(url_for('verify_2fa'))

        flash('Login successful!', 'success')
        return redirect(url_for('dashboard'))

    return render_template('login.html')

@app.route('/verify-2fa', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def verify_2fa():
    """Two-Factor Authentication verification"""
    if 'user_id' not in session or not session.get('2fa_pending'):
        return redirect(url_for('login'))

    if request.method == 'POST':
        code = request.form.get('code', '').strip()

        if not code or not code.isdigit() or len(code) != 6:
            flash('Please enter a valid 6-digit code', 'danger')
            return redirect(url_for('verify_2fa'))

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('SELECT twofa_secret FROM users WHERE id = ?', (session['user_id'],))
        user = cursor.fetchone()
        conn.close()

        if not user:
            flash('User not found', 'danger')
            return redirect(url_for('login'))

        totp = pyotp.TOTP(user['twofa_secret'])

        if totp.verify(code, valid_window=1):  # Allow 30-second window
            session['2fa_verified'] = True
            session.pop('2fa_pending', None)
            flash('2FA verification successful!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid 2FA code. Please try again.', 'danger')
            log_login_attempt(session['user_id'], request.remote_addr, request.user_agent.string, '2fa_failed')

    return render_template('verify_2fa.html')

@app.route('/setup-2fa', methods=['GET', 'POST'])
@require_auth
def setup_2fa():
    """Enable Two-Factor Authentication"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT twofa_secret, twofa_enabled FROM users WHERE id = ?', (session['user_id'],))
    user = cursor.fetchone()
    conn.close()

    if request.method == 'POST':
        code = request.form.get('code', '').strip()

        if not code or not code.isdigit() or len(code) != 6:
            flash('Please enter a valid 6-digit code', 'danger')
            return redirect(url_for('setup_2fa'))

        totp = pyotp.TOTP(user['twofa_secret'])

        if totp.verify(code, valid_window=1):
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET twofa_enabled = 1 WHERE id = ?', (session['user_id'],))
            conn.commit()
            conn.close()

            flash('2FA enabled successfully!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid verification code', 'danger')

    # Generate QR code for authenticator apps
    totp = pyotp.TOTP(user['twofa_secret'])
    provisioning_uri = totp.provisioning_uri(
        name=session['username'],
        issuer_name='SecureLoginApp'
    )

    # Create QR code
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(provisioning_uri)
    qr.make(fit=True)

    img = qr.make_image(fill_color="black", back_color="white")
    buffered = BytesIO()
    img.save(buffered, format="PNG")
    qr_base64 = base64.b64encode(buffered.getvalue()).decode()

    return render_template('setup_2fa.html', qr_code=qr_base64, secret=user['twofa_secret'])

@app.route('/disable-2fa', methods=['POST'])
@require_auth
def disable_2fa():
    """Disable Two-Factor Authentication"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('UPDATE users SET twofa_enabled = 0 WHERE id = ?', (session['user_id'],))
    conn.commit()
    conn.close()

    flash('2FA has been disabled', 'info')
    return redirect(url_for('dashboard'))

@app.route('/dashboard')
@require_auth
@require_2fa
def dashboard():
    """Protected dashboard"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],))
    user = cursor.fetchone()

    # Get recent login logs
    cursor.execute("""
        SELECT * FROM login_logs 
        WHERE user_id = ? 
        ORDER BY timestamp DESC 
        LIMIT 10
    """, (session['user_id'],))
    logs = cursor.fetchall()
    conn.close()

    return render_template('dashboard.html', user=user, logs=logs)

@app.route('/logout')
def logout():
    """Secure logout with session invalidation"""
    if 'session_token' in session:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('UPDATE sessions SET is_active = 0 WHERE session_token = ?', (session['session_token'],))
        conn.commit()
        conn.close()

    session.clear()
    flash('You have been logged out successfully', 'info')
    return redirect(url_for('login'))

@app.route('/profile', methods=['GET', 'POST'])
@require_auth
@require_2fa
def profile():
    """User profile management"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],))
    user = cursor.fetchone()

    if request.method == 'POST':
        current_password = request.form.get('current_password', '')
        new_password = request.form.get('new_password', '')

        if not current_password or not new_password:
            flash('Please fill in all fields', 'danger')
            return redirect(url_for('profile'))

        # Verify current password
        try:
            ph.verify(user['password_hash'], current_password)
        except VerifyMismatchError:
            flash('Current password is incorrect', 'danger')
            conn.close()
            return redirect(url_for('profile'))

        # Validate new password
        valid, error = Validator.validate_password(new_password)
        if not valid:
            flash(error, 'danger')
            conn.close()
            return redirect(url_for('profile'))

        # Hash and update password
        new_hash = ph.hash(new_password)
        cursor.execute('UPDATE users SET password_hash = ? WHERE id = ?', (new_hash, session['user_id']))
        conn.commit()
        flash('Password updated successfully', 'success')

    conn.close()
    return render_template('profile.html', user=user)

@app.route('/security-logs')
@require_auth
@require_2fa
def security_logs():
    """View security audit logs"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM login_logs 
        WHERE user_id = ? 
        ORDER BY timestamp DESC 
        LIMIT 50
    """, (session['user_id'],))
    logs = cursor.fetchall()
    conn.close()

    return render_template('security_logs.html', logs=logs)

# ───────────────────────────────────────────────
# ERROR HANDLERS
# ───────────────────────────────────────────────
@app.errorhandler(429)
def ratelimit_handler(e):
    flash('Too many requests. Please try again later.', 'warning')
    return redirect(url_for('login'))

@app.errorhandler(404)
def not_found(e):
    return render_template('error.html', code=404, message="Page not found"), 404

@app.errorhandler(500)
def server_error(e):
    return render_template('error.html', code=500, message="Internal server error"), 500

# ───────────────────────────────────────────────
# CONTEXT PROCESSORS
# ───────────────────────────────────────────────
@app.context_processor
def inject_globals():
    return {
        'now': datetime.now(),
        'app_name': 'SecureLogin'
    }

# ───────────────────────────────────────────────
# MAIN
# ───────────────────────────────────────────────
if __name__ == '__main__':
    # Development only - use WSGI server in production
    app.run(host='0.0.0.0', port=5000, debug=False)
