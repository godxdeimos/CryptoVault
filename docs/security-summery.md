
# CryptoVault Security Assessment

## Assessment Details

- Assessment date: 7 December 2026
- Scanner: ZAP by Checkmarx
- ZAP version: 2.17.1
- Target: http://127.0.0.1:5000
- Environment: Local development

## Initial Application-Specific Results

| Risk | Alert Types |
|---|---:|
| High | 0 |
| Medium | 1 |
| Low | 1 |
| Informational | 1 |

## Finding CV-001

Title: Content Security Policy Header Not Set

Severity: Medium

CWE: CWE-693

Affected component: Login page

Recommended remediation:
Implement a restrictive Content Security Policy.

Status: Retest pending.

## Finding CV-002

Title: Server Version Information Disclosure

Severity: Low

CWE: CWE-497

Affected component: HTTP response headers

Recommended remediation:
Use a WSGI server with a generic server identity.

Status: Retest pending.

## Finding CV-003

Title: Session Management Response Identified

Severity: Informational

Description:
The scanner identified the application session
management cookie.

Status: Informational observation.

## Scope and Limitations

External Google service alerts are excluded from
the application-specific assessment.

The initial report recorded five local endpoints
using GET requests.

Full authenticated and POST endpoint coverage
has not yet been established.

## Remediation Verification

Final rescan date: Pending

Remaining findings: Pending verification

No claim of complete application security
is made based on this assessment.
