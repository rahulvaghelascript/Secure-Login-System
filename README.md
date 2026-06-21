# Secure Login System

> **Educational/Demonstration Project** — This is a learning implementation of secure authentication patterns. Review and harden before production use.

A production-ready authentication system built with Flask, featuring industry-standard security practices.

## Security Features

### Password Security
- **Argon2id** hashing (Winner of Password Hashing Competition)
- Memory-hard algorithm resistant to GPU/ASIC attacks
- Automatic rehashing when parameters update
- Strong password policy enforcement

### SQL Injection Protection
- All database queries use **parameterized statements**
- Input validation on all user inputs
- Pattern matching for usernames and emails

### Session Management
- Cryptographically secure session tokens
- HttpOnly, SameSite cookies
- Session expiration and invalidation on logout
- IP and User-Agent tracking

### Brute Force Protection
- Rate limiting on login (10/min) and registration (5/min)
- Account lockout after 5 failed attempts (30 min)
- Login attempt logging and monitoring

### Two-Factor Authentication (2FA)
- TOTP (Time-based One-Time Password) support
- Compatible with Google Authenticator, Authy, etc.
- QR code generation for easy setup
- Optional but recommended

## Quick Start

```bash
# 1. Clone and navigate
cd secure-login-system

# 2. Create virtual environment
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment
cp .env.example .env
# Edit .env and set a strong SECRET_KEY

# 5. Run the application
python app.py
```

The app will be available at `http://localhost:5000`

## Project Structure

```
secure-login-system/
├── app.py              # Main Flask application
├── requirements.txt    # Python dependencies
├── .env.example        # Environment template
├── .gitignore          # Git ignore rules
├── README.md           # This file
├── CONTRIBUTING.md     # Development guide
├── templates/          # HTML templates
│   ├── base.html
│   ├── index.html
│   ├── register.html
│   ├── login.html
│   ├── verify_2fa.html
│   ├── setup_2fa.html
│   ├── dashboard.html
│   ├── profile.html
│   ├── security_logs.html
│   └── error.html
└── security-architecture.png
```

## Security Configuration

### For Production Deployment

**Critical:** Before deploying to production, ensure:

1. **HTTPS Only:** Set `SESSION_COOKIE_SECURE = True` in `app.py`
2. **Strong Secret Key:** Use `secrets.token_hex(32)` and store in environment
3. **Production WSGI Server:** Use Gunicorn or uWSGI instead of Flask dev server
4. **Database:** Migrate from SQLite to PostgreSQL/MySQL for concurrent access
5. **Environment Variables:** Never hardcode secrets

```python
# Production config additions
app.config.update(
    SECRET_KEY=os.environ.get('SECRET_KEY'),  # Required, no fallback
    SESSION_COOKIE_SECURE=True,               # HTTPS only
    SESSION_COOKIE_SAMESITE='Strict',         # Maximum CSRF protection
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)
```

### Environment Variables

| Variable | Description | Required |
|----------|-------------|----------|
| `SECRET_KEY` | Flask secret key for session signing | Yes |
| `FLASK_ENV` | `development` or `production` | No |

## Usage Flow

1. **Register** with a strong password (enforced policy)
2. **Login** with username/email and password
3. **Enable 2FA** from dashboard (scan QR with authenticator app)
4. **Verify 2FA** on subsequent logins
5. **Monitor** login activity in Security Logs
6. **Logout** to invalidate server-side session

## Security Checklist

- [x] Argon2 password hashing
- [x] Parameterized SQL queries
- [x] Input validation (regex, length, type)
- [x] Rate limiting (Flask-Limiter)
- [x] Account lockout mechanism
- [x] Secure session cookies (HttpOnly, SameSite)
- [x] Session invalidation on logout
- [x] 2FA/TOTP support
- [x] Security audit logging
- [x] Password strength requirements
- [x] Automatic hash rehashing

## Threats Mitigated

| Threat | Mitigation |
|--------|-----------|
| SQL Injection | Parameterized queries |
| Brute Force | Rate limiting + account lockout |
| Session Hijacking | HttpOnly cookies + secure tokens |
| Credential Stuffing | Strong password policy + 2FA |
| XSS | Jinja2 auto-escaping |
| CSRF | SameSite cookies |

## License

MIT License — Use responsibly and ethically. This code is for educational purposes.
