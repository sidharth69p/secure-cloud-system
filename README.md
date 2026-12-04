# Secure Cloud Data System

A lightweight Flask API designed to protect sensitive user data and reduce the risk of SQL injection and unauthorized data access. The application uses encrypted fields, password hashing, short-lived signed capability tokens, fixed parameterized SQL statements, and a read-only database connection for read operations.

## Features

- **AES-256-GCM encryption:** Encrypts sensitive fields such as email addresses and user secrets. Each value uses a unique nonce and associated data (AAD) tied to its table, column, and row.
- **Secure password storage:** Passwords are hashed with `scrypt`; plaintext passwords are never stored.
- **Capability-based authorization:** Clients request named capabilities instead of submitting SQL. Signed tokens define which capabilities a user may access.
- **Two-layer SQL injection protection:**
  - **Layer 1 — Request screening:** Allow-list validation and SQL injection signature screening, with suspicious requests logged.
  - **Layer 2 — Query safety:** Fixed server-owned SQL statements and bound parameters. Read capabilities use a physically read-only SQLite connection.
- **User identity from the token:** The user ID used by profile queries is taken from the verified token, not from client-supplied parameters.
- **Login rate limiting:** Repeated failed login attempts are limited per IP address and username.
- **Security-focused HTTP headers:** Adds no-store caching, MIME-sniffing protection, HSTS, and a restrictive Content Security Policy.
- **Built-in self-test:** Includes checks for encryption, authorization, SQL injection resistance, read-only access, and rate limiting.

## Tech Stack

- Python
- Flask
- SQLite
- `cryptography` (AES-GCM)
- Python standard library (`hashlib.scrypt`, `hmac`, `secrets`, etc.)

## Project Structure

```text
.
├── secure_cloud_system.py
└── README.md
```

## Requirements

- Python 3.10 or newer (the code uses modern type annotations)
- `flask`
- `cryptography`

Install dependencies:

```bash
python -m pip install Flask cryptography
```

For production deployment with Gunicorn:

```bash
python -m pip install gunicorn
```

## Setup

### 1. Clone the repository

```bash
git clone https://github.com/<your-username>/<your-repository>.git
cd <your-repository>
```

### 2. Install dependencies

```bash
python -m pip install Flask cryptography
```

### 3. Generate a master key

Generate a 256-bit key and store it securely:

```bash
python secure_cloud_system.py genkey
```

Set the generated Base64 value as an environment variable.

**Linux / macOS**
```bash
export APP_MASTER_KEY="<generated-base64-key>"
```

**Windows PowerShell**
```powershell
$env:APP_MASTER_KEY = "<generated-base64-key>"
```

Optionally, choose the SQLite database path:

**Linux / macOS**
```bash
export DB_PATH="secure.db"
```

**Windows PowerShell**
```powershell
$env:DB_PATH = "secure.db"
```

> **Important:** Keep `APP_MASTER_KEY` secret and back it up securely. The same key is required to decrypt existing encrypted values after a restart. If the key is missing, the application generates an ephemeral key; encrypted data will not remain decryptable after the process restarts. Never commit the key or database secrets to GitHub.

### 4. Run the application

```bash
python secure_cloud_system.py
```

The API listens on:

```text
http://127.0.0.1:8080
```

The default port is `8080`; set the `PORT` environment variable to change it.

## API Endpoints

All request bodies are JSON.

### `GET /health`

Health check.

Example response:

```json
{
  "ok": true
}
```

### `POST /register`

Creates a user account. Usernames must contain 3–32 letters, numbers, or underscores. Passwords must be 10–128 characters.

Request:

```json
{
  "username": "asha",
  "email": "asha@example.com",
  "password": "correct-horse-battery"
}
```

Success response (`201 Created`):

```json
{
  "id": 1
}
```

Possible errors include `400` for invalid input and `409` when the username is already taken.

### `POST /login`

Authenticates a user and returns a signed capability token.

Request:

```json
{
  "username": "asha",
  "password": "correct-horse-battery"
}
```

Success response:

```json
{
  "token": "<signed-token>"
}
```

The token expires after 15 minutes (900 seconds).

### `POST /query`

Runs a server-defined capability. Include the token in the `Authorization` header:

```text
Authorization: Bearer <signed-token>
```

Request format:

```json
{
  "capability": "profile.read",
  "params": {}
}
```

Available capabilities:

| Capability | Default role | Purpose | Parameters |
|---|---|---|---|
| `profile.read` | `user`, `admin` | Reads the authenticated user's profile and decrypts the email and secret fields in the response | None |
| `profile.update_secret` | `user`, `admin` | Updates the authenticated user's encrypted secret | `secret` |
| `users.search` | `admin` | Searches usernames using a restricted search string | `q` |

Example: update a user's secret:

```json
{
  "capability": "profile.update_secret",
  "params": {
    "secret": "my private note"
  }
}
```

Example: search users (admin capability):

```json
{
  "capability": "users.search",
  "params": {
    "q": "ash"
  }
}
```

The server obtains the user ID from the token. Clients cannot supply or override it.

## Roles and Capabilities

The application defines two roles:

- **user:** `profile.read`, `profile.update_secret`
- **admin:** `profile.read`, `profile.update_secret`, `users.search`

New accounts receive the `user` role by default. The current implementation does not expose an API for promoting users to admin; role changes must be handled through a trusted administrative process.

## Running the Security Tests

Run the built-in self-test:

```bash
python secure_cloud_system.py test
```

The test suite exercises:

- User registration and login
- Encryption of sensitive values at rest
- AES-256 key length
- SQL injection screening
- Layer 2 protection when the Layer 1 screen is bypassed
- Read-only database connection enforcement
- Tampered and expired-token handling
- Capability authorization and rejection of raw SQL
- Rejection of extra parameters, including user-ID overrides
- Login rate limiting
- Logging of suspected SQL injection attempts

The script prints a PASS/FAIL result for each check and exits with a non-zero status if any check fails.

## Production Deployment

Deploy behind a properly configured HTTPS reverse proxy or managed HTTPS platform. For example, with Gunicorn:

```bash
gunicorn -w 2 -b 0.0.0.0:8080 "secure_cloud_system:create_app()"
```

Configure `APP_MASTER_KEY`, `DB_PATH`, and `PORT` in the deployment environment. Do not place secrets directly in source code or commit them to version control.

Before production use, review operational requirements such as persistent database storage, secure key management and rotation, backups, monitoring, and deployment-specific rate limiting. The included login limiter is in-memory and is not shared across multiple worker processes.

## Security Notes and Limitations

- The SQL signature screen is a detection and logging layer, not the primary SQL injection defense. The primary defense is the fixed SQL capability registry with parameter binding.
- Capability tokens are signed and expire, but the current implementation does not provide token refresh or revocation.
- The SQLite database and master key must be backed up and protected separately.
- The application should only be exposed through HTTPS in production.
- The built-in login rate limiter is process-local; a shared rate-limiting store is preferable for multi-worker or multi-instance deployments.
- Review and harden deployment settings, logging, database permissions, and secret-management practices before handling real user data.

## License

No license is specified in the source project. Add a `LICENSE` file and update this section if you intend to distribute the project as open source.
