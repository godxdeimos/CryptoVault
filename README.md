
# CryptoVault

A security-focused file encryption, decryption,
integrity verification and monitoring platform
built using Python and Flask.

## Project Overview

CryptoVault demonstrates applied cryptography,
secure authentication, application security,
database integration and DevSecOps practices.

## Key Features

- AES-256-GCM authenticated file encryption
- Secure file decryption
- PBKDF2-HMAC-SHA256 key derivation
- Random salt and nonce generation
- Password hashing using scrypt
- User registration and authentication
- User-specific operation history
- SQLite database integration
- Cryptographically secure password generator
- SHA-256 file integrity verification
- Login rate limiting
- Session inactivity timeout
- Security audit logging
- Security monitoring dashboard
- CSV report export
- Dark and light themes
- Responsive interface
- Automated security testing
- Docker containerization

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite, SQLAlchemy |
| Encryption | AES-256-GCM |
| Key Derivation | PBKDF2-HMAC-SHA256 |
| Authentication | Flask-Login |
| CSRF Protection | Flask-WTF |
| Application Server | Waitress |
| Testing | Pytest |
| SAST | Bandit |
| DAST | ZAP |
| SCA | pip-audit |
| CI | GitHub Actions |
| Containerization | Docker |

## Architecture

User Browser
    |
Flask Web Application
    |
Authentication and Security Controls
    |
Cryptographic Engine and Database
    |
Security Monitoring Dashboard

## Installation

Clone this repository and open its directory.

Create a virtual environment:

    python -m venv venv

Activate on Windows PowerShell:

    .\venv\Scripts\Activate.ps1

Activate on Linux or macOS:

    source venv/bin/activate

Install dependencies:

    python -m pip install -r requirements.txt

Generate a local secret key:

    python -c "import secrets; from dotenv import set_key, dotenv_values; p='.env'; set_key(p, 'SECRET_KEY', secrets.token_hex(32)) if not dotenv_values(p).get('SECRET_KEY') else None"

Start the application:

    python app.py

Open:

    http://127.0.0.1:5000

## Application Pages

| Page | Route |
|---|---|
| Dashboard | / |
| Login | /login |
| Registration | /register |
| Encryption | /encrypt |
| Decryption | /decrypt |
| Activity History | /history |
| Security Tools | /tools |
| Security Monitoring | /security |

## Security Testing

Install development dependencies:

    python -m pip install -r requirements-dev.txt

Run cryptography tests:

    python -m pytest tests/test_encryption.py -v

Run application security tests:

    python -m pytest tests/test_security.py -v

Static analysis:

    bandit -r app.py auth.py security_features.py encryption database

Dependency audit:

    python -m pip_audit

## Docker Deployment

Create the local .env file using the setup instructions.

Build and start:

    docker compose up --build -d

Stop:

    docker compose down

## Security Assessment

See docs/security-summary.md for the initial ZAP
assessment and remediation status.

Raw security reports, authentication tokens,
private files and database records are not
included in this repository.

## Security Limitations

CryptoVault is an educational cybersecurity
portfolio project.

Production deployment requires HTTPS, stronger
session management, atomic distributed rate
limiting, protected audit storage and additional
security verification.

A successful vulnerability scan does not establish
that an application is free from vulnerabilities.

## Future Improvements

- Multi-factor authentication
- Role-based access control
- Centralized audit logging
- Server-side session revocation
- Large-file streaming encryption
- Production HTTPS deployment

## Author

Developed as a cybersecurity and software
engineering portfolio project.

## Application Screenshots

### Dashboard — Dark Mode

![Dashboard](screenshots/01_dashboard_dark.png)

### Dashboard — Light Mode

![Light Mode](screenshots/02_dashboard_light.png)

### File Encryption

![Encryption](screenshots/05_encryption.png)

### Security Tools

![Security Tools](screenshots/08_security_tools.png)

### Security Operations Center

![Security Center](screenshots/09_security_center.png)

# Security Policy

## Supported Versions

The main branch represents the current
development version of CryptoVault.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately.

Do not publish sensitive vulnerability details,
credentials, session cookies, private file data
or exploit evidence in public GitHub issues.

Use GitHub private vulnerability reporting
if enabled by the repository owner.

Include:

- Affected component
- Vulnerability description
- Reproduction steps
- Potential security impact
- Suggested remediation
- Sanitized supporting evidence

## Responsible Testing

Security testing must be performed only against
systems that you own or are authorized to assess.

## Security Scope

CryptoVault is an educational project and has
not undergone independent production security
certification.

## Sensitive Information

Never commit:

- Secret keys
- Environment files
- User databases
- Authentication tokens
- Unredacted vulnerability reports
- Private or confidential files
