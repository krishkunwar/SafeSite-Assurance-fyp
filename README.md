# SafeSite Assurance

A web-based security assessment tool that analyses a website's public security posture and gives it a grade out of 100.

Built as my final year project for the BSc (Hons) Computer Networking and IT Security (Islington College / London Metropolitan University, 2024).

## Screenshots

**A site with strong security: github.com scores 87.5%**

![SafeSite Assurance scan of github.com scoring 87.5%](docs/screenshots/strong-site-github.png)

**A deliberately insecure test site: demo.testfire.net scores 0%**

![SafeSite Assurance scan of demo.testfire.net scoring 0%](docs/screenshots/weak-site-testfire.png)

## What it checks

| Check | What it looks at | Points |
|---|---|---|
| **HTTP security headers** | Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, Feature-Policy, X-XSS-Protection | 50 (6.25 each) |
| **SSL/TLS certificate** | Issuer, subject, validity dates, days until expiry, serial number, signature and public key algorithms, key usage, and whether the hostname matches the certificate | 30 |
| **robots.txt** | Fetches the file and explains each directive | 10 |
| **security.txt** | Checks `/.well-known/security.txt` and `/security.txt`, and explains fields such as Contact and Expires | 10 |

For each site, the report shows which headers are present or missing with a short explanation of each, the resolved IP address, the certificate details, and the overall score.

## Features

- Simple web interface: enter a URL and get a full report
- Recent scan history (the last 10 searches) stored in SQLite
- Rate limiting with Flask-Limiter (5 scans per minute on the main page) to prevent abuse
- Automatic HTTPS-first URL handling with an HTTP fallback

## Tech stack

- **Python** with **Flask**
- **Flask-SQLAlchemy** (SQLite) for scan history
- **Flask-Limiter** for rate limiting
- **requests** for HTTP checks
- **ssl**, **socket** and **cryptography** for certificate analysis
- HTML, CSS and JavaScript front end

## Getting started

```bash
git clone https://github.com/krishkunwar/SafeSite-Assurance-fyp.git
cd SafeSite-Assurance-fyp
python -m venv venv
source venv/bin/activate        # On Windows: venv\Scripts\activate
pip install -r requirements.txt
flask --app main init-db        # creates the local database
python main.py
```

Then open http://127.0.0.1:5000 in your browser.

## Project structure

```
main.py        Flask app: routes, rate limiting and scan history
scanner.py     Security checks: headers, SSL/TLS, robots.txt, security.txt and grading
templates/     HTML pages
static/        CSS, JavaScript and images
```

## Responsible use

SafeSite Assurance only reads information that any browser can see: response headers, the public certificate and public text files. It does not attack or probe sites. Even so, only scan sites you own or have permission to assess.

## Known limitations and future improvements

- Wildcard certificates (for example `*.example.com`) are not matched in the hostname check yet
- Feature-Policy and X-XSS-Protection are deprecated and should be replaced in the scoring by current recommendations
- Show a letter grade (A to F) alongside the percentage
- The app runs in Flask debug mode for local development and should not be deployed as is

## Author

**Krish Kunwar**, Master of IT in Cyber Security student, Macquarie University
[LinkedIn](https://www.linkedin.com/in/krish-kunwar)
