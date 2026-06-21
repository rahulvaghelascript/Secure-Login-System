# Contributing to Secure Login System

## Development Setup

```bash
# Clone the repository
git clone <repo-url>
cd secure-login-system

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Copy environment template
cp .env.example .env
# Edit .env with your SECRET_KEY

# Run the application
python app.py
```

## Security Considerations

- Never commit `.env` or database files
- Always use parameterized queries
- Test password validation edge cases
- Verify rate limiting works correctly

## Testing

```bash
# Run basic tests (when added)
python -m pytest tests/
```

## Code Style

- Follow PEP 8
- Use type hints where practical
- Document security-critical functions
