
# CryptoVault Security Policy

## Supported Versions

The main branch represents the current development
version of CryptoVault.

## Security Features

- AES-256-GCM authenticated encryption
- PBKDF2-HMAC-SHA256 key derivation
- Secure password hashing using scrypt
- CSRF protection
- Login rate limiting
- Session inactivity timeout
- Security audit logging
- Content Security Policy
- User-specific access control

## Reporting Vulnerabilities

Please report security vulnerabilities privately.

Include the following details:

- Vulnerability description
- Affected component
- Steps to reproduce
- Security impact
- Suggested remediation

Use GitHub private vulnerability reporting
when available.

## Responsible Disclosure

Do not publicly disclose sensitive information,
authentication tokens, passwords or private files.

## Security Testing

CryptoVault uses the following security tools:

- OWASP ZAP
- Bandit
- pip-audit
- Pytest

## Sensitive Information

Never commit:

- Environment variables and secret keys
- SQLite databases
- Session cookies
- Raw vulnerability reports
- Confidential files

## Disclaimer

CryptoVault is an educational cybersecurity
portfolio project.

Production deployment requires additional
security verification and HTTPS configuration.

## Maintainer

GitHub: https://github.com/godxdeimos
