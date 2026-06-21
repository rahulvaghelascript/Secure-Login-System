"""
Basic tests for Secure Login System
Run with: python -m pytest tests/ -v
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app, Validator, ph
import pytest

@pytest.fixture
def client():
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False
    with app.test_client() as client:
        yield client

class TestInputValidation:
    """Test input validation functions"""

    def test_valid_username(self):
        assert Validator.validate_username("john_doe")[0] == True
        assert Validator.validate_username("user123")[0] == True

    def test_invalid_username_too_short(self):
        assert Validator.validate_username("ab")[0] == False

    def test_invalid_username_special_chars(self):
        assert Validator.validate_username("user@name")[0] == False

    def test_valid_email(self):
        assert Validator.validate_email("test@example.com")[0] == True

    def test_invalid_email(self):
        assert Validator.validate_email("not-an-email")[0] == False

    def test_valid_password(self):
        assert Validator.validate_password("SecureP@ss123")[0] == True

    def test_invalid_password_too_short(self):
        assert Validator.validate_password("Short1!")[0] == False

    def test_invalid_password_no_uppercase(self):
        assert Validator.validate_password("securep@ss123")[0] == False

    def test_invalid_password_no_special(self):
        assert Validator.validate_password("SecurePass123")[0] == False

class TestPasswordHashing:
    """Test Argon2 password hashing"""

    def test_hash_verification(self):
        password = "TestP@ssw0rd!"
        hash_value = ph.hash(password)
        assert ph.verify(hash_value, password) == True

    def test_hash_mismatch(self):
        from argon2.exceptions import VerifyMismatchError
        password = "TestP@ssw0rd!"
        hash_value = ph.hash(password)
        with pytest.raises(VerifyMismatchError):
            ph.verify(hash_value, "WrongPassword")

class TestRoutes:
    """Test basic route responses"""

    def test_index_page(self, client):
        response = client.get('/')
        assert response.status_code == 200
        assert b"Secure Login System" in response.data

    def test_login_page(self, client):
        response = client.get('/login')
        assert response.status_code == 200
        assert b"Sign In" in response.data

    def test_register_page(self, client):
        response = client.get('/register')
        assert response.status_code == 200
        assert b"Create Account" in response.data

    def test_dashboard_redirects_when_not_logged_in(self, client):
        response = client.get('/dashboard', follow_redirects=False)
        assert response.status_code == 302  # Redirect to login

if __name__ == '__main__':
    pytest.main([__file__, '-v'])
