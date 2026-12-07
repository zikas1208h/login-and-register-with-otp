# OTP Authentication Service v2.0 (Node.js + MongoDB)

[![CI](https://github.com/zikas1208h/login-and-register-with-otp/actions/workflows/ci.yml/badge.svg)](https://github.com/zikas1208h/login-and-register-with-otp/actions/workflows/ci.yml)
![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-339933?style=flat-square&logo=nodedotjs&logoColor=white)
![Express](https://img.shields.io/badge/Express-4.x-000000?style=flat-square&logo=express&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-Mongoose%208-47A248?style=flat-square&logo=mongodb&logoColor=white)
![Auth](https://img.shields.io/badge/Auth-JWT%20%2B%20Refresh%20Rotation%20%2B%20OTP-000000?style=flat-square)
![License](https://img.shields.io/badge/License-ISC-2EA44F?style=flat-square)

Hardened, modular Node.js & Express authentication API (**v2.0.0**) implementing email-verified registration, login, rotating refresh sessions, and password recovery with **CSPRNG 6-digit OTPs**, **HMAC-SHA256 OTP hashing**, **brute-force lockouts**, and an automated **`node:test`** suite.

---

## v2.0.0 Security & Architecture Upgrades

- **Cryptographic OTPs (`utils/otp.js`):** Generated via `crypto.randomInt`, stored as salted `HMAC-SHA256` hashes, and compared with `crypto.timingSafeEqual`.
- **Brute-Force & Resend Lockouts:** Tracks failed OTP attempts (invalidating the OTP after `5` wrong tries) and enforces `60s` cooldown + `5`-resend caps across both signup and password-reset endpoints.
- **Separated Pending & Reset State with TTL Cleanup:** Active `PendingUser` and `PasswordReset` collections with MongoDB TTL indexes keep unverified registrations isolated from verified `User` accounts.
- **Refresh Token Rotation & Reuse Detection (`models/RefreshSession.js`):** Issues 256-bit SHA-256-hashed refresh tokens with token-family tracking — replaying a rotated token immediately revokes the entire session family. Password resets revoke all active sessions.
- **Defense in Depth:** Strict input validation (`utils/validation.js`), NoSQL operator sanitization (`middleware/security.js`), defensive HTTP headers, endpoint-scoped rate limiters (`middleware/rateLimit.js`), pooled SMTP delivery with zero production OTP logging (`utils/mailer.js`), and centralized JSON error handling (`middleware/errorHandler.js`).

---

## Authentication & OTP Flows

```mermaid
sequenceDiagram
    participant U as Client
    participant API as Express Auth API
    participant DB as MongoDB (PendingUser / User / RefreshSession)
    participant SMTP as Nodemailer SMTP

    U->>API: POST /api/auth/signup
    API->>DB: Save PendingUser (bcrypt password + salted HMAC OTP, 10m TTL)
    API->>SMTP: Send 6-digit verification OTP
    U->>API: POST /api/auth/verify-signup (email + OTP)
    API->>DB: Verify OTP (max 5 attempts), promote to User, create RefreshSession
    API-->>U: Access JWT + Rotating Refresh Token
    U->>API: POST /api/auth/refresh
    API->>DB: Rotate RefreshSession (revoke entire family on token reuse)
    API-->>U: Fresh Access JWT + New Refresh Token
```

---

## API Endpoints

| Method | Endpoint | Auth | Description |
| :---: | :--- | :---: | :--- |
| `GET` | `/` | Public | Service status & version (`2.0.0`) |
| `GET` | `/health` | Public | Live MongoDB connectivity probe (`200` / `503`) |
| `POST` | `/api/auth/signup` | Public | Validate input, store `PendingUser`, email 6-digit OTP |
| `POST` | `/api/auth/verify-signup` | Public | Verify signup OTP, promote to `User`, issue access & refresh tokens |
| `POST` | `/api/auth/resend-signup-otp` | Public | Resend signup OTP (60s cooldown, max 5 resends) |
| `POST` | `/api/auth/login` | Public | Authenticate by username or email and issue session tokens |
| `POST` | `/api/auth/refresh` | Public | Rotate refresh token with family reuse detection |
| `POST` | `/api/auth/logout` | Optional Bearer | Revoke one refresh token or all user sessions (`all: true`) |
| `GET` | `/api/auth/me` | Bearer JWT | Return authenticated user profile |
| `POST` | `/api/auth/forgot-password` | Public | Issue password-reset OTP (`PasswordReset` TTL record) |
| `POST` | `/api/auth/verify-reset-otp` | Public | Validate password-reset OTP (max 5 attempts) |
| `POST` | `/api/auth/resend-reset-otp` | Public | Resend password-reset OTP (60s cooldown, max 5 resends) |
| `POST` | `/api/auth/reset-password` | Public | Update password, clear reset record, revoke all active sessions |

---

## Project Structure

```text
├── config/
│   └── env.js                      # Centralized env parsing & boot validation
├── controllers/
│   ├── authController.js           # Signup, OTP verification, login, refresh, logout, me
│   └── passwordResetController.js  # Forgot password, OTP verification & reset
├── middleware/
│   ├── authMiddleware.js           # Bearer JWT verification guard
│   ├── errorHandler.js             # 404 & JSON/Mongo/validation error handlers
│   ├── rateLimit.js                # In-memory window rate limiter with headers
│   └── security.js                 # Security headers & recursive NoSQL sanitization
├── models/
│   ├── User.js                     # Verified user schema
│   ├── PendingUser.js              # Unverified signup + TTL index
│   ├── PasswordReset.js            # Password reset OTP + TTL index
│   └── RefreshSession.js           # Rotating refresh sessions + family reuse tracking
├── routes/
│   └── auth.js                     # /api/auth router with scoped rate limiters
├── tests/
│   ├── authFlow.test.js            # Full HTTP auth, security & rotation tests
│   ├── otp.test.js                 # CSPRNG & HMAC-SHA256 OTP unit tests
│   ├── security.test.js            # Sanitizer, headers, rate limiter & JWT tests
│   └── validation.test.js          # Input normalization & password policy tests
├── utils/
│   ├── mailer.js                   # Pooled Nodemailer transporter & TLS config
│   ├── otp.js                      # CSPRNG OTPs, HMAC hashing & opaque tokens
│   ├── token.js                    # JWT access token signing & verification
│   └── validation.js               # Strict input validators
├── app.js                          # Express app factory
├── server.js                       # Boot & graceful shutdown entrypoint
├── test-smtp.js                    # Standalone SMTP verification script
└── .env.example
```

---

## Local Setup & Testing

```bash
git clone https://github.com/zikas1208h/login-and-register-with-otp.git
cd login-and-register-with-otp
npm ci
cp .env.example .env
# Configure MONGO_URI, JWT_SECRET (32+ chars in production), and SMTP credentials

npm test            # Run unit & integration test suite (node --test)
npm run smtp:test   # Verify SMTP configuration
npm run dev         # Start development server with watch mode
npm start           # Start production server
```

*Requires Node.js `>= 20.0.0`.*

---

## License & Author
Released under the [ISC License](LICENSE).  
**Mazen Hossam** — [Zikas1208h@gmail.com](mailto:Zikas1208h@gmail.com)
