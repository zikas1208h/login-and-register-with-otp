# OTP Authentication Service (Node.js + MongoDB)

![Node.js](https://img.shields.io/badge/Node.js-Express-339933?style=flat-square&logo=nodedotjs&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-Mongoose-47A248?style=flat-square&logo=mongodb&logoColor=white)
![JWT](https://img.shields.io/badge/Auth-JWT%20%2B%206--Digit%20OTP-000000?style=flat-square)
![Nodemailer](https://img.shields.io/badge/Email-Nodemailer-0F9DCE?style=flat-square)
![License](https://img.shields.io/badge/License-ISC-2EA44F?style=flat-square)

Lightweight, standalone Node.js & Express authentication API implementing email-verified registration, login, and password recovery using **6-digit time-limited OTPs**, **bcrypt hashing**, **JWT sessions**, and **MongoDB**.

---

## OTP Verification Flow

```mermaid
sequenceDiagram
    participant U as User / Client
    participant API as Express Auth API
    participant DB as MongoDB (PendingUser / User / PasswordReset)
    participant SMTP as Nodemailer SMTP

    U->>API: POST /api/auth/signup
    API->>DB: Store PendingUser + hashed password & 6-digit OTP (10m expiry)
    API->>SMTP: Send 6-digit verification OTP email
    U->>API: POST /api/auth/verify-signup (email + OTP)
    API->>DB: Validate OTP, promote to User, remove PendingUser
    API-->>U: Account verified
    U->>API: POST /api/auth/login
    API->>DB: Verify bcrypt password
    API-->>U: Signed JWT Access Token
```

---

## Security Features

- **6-Digit Expiring OTPs:** 10-minute expiration window for signup verification and password reset codes.
- **Resend Rate Controls:** Enforces resend caps (max `5` resends, `60s` cooldown interval) to prevent email spam and brute-force abuse.
- **Bcrypt Hashing:** Passwords and OTP values are hashed via `bcryptjs` before storage.
- **Separated Pending State:** Unverified registrations live in `PendingUser` until OTP confirmation promotes them into `User`.
- **Startup SMTP Health Check:** Verifies SMTP transporter readiness on boot (`verifyMailTransporter`) plus a dedicated `npm run smtp:test` utility.

---

## API Endpoints

| Method | Endpoint | Description |
| :---: | :--- | :--- |
| `GET` | `/` | Health/status check |
| `POST` | `/api/auth/signup` | Create pending account and email 6-digit verification OTP |
| `POST` | `/api/auth/verify-signup` | Verify signup OTP and activate user account |
| `POST` | `/api/auth/resend-signup-otp` | Resend signup OTP (subject to cooldown & resend limits) |
| `POST` | `/api/auth/login` | Authenticate user and issue JWT token |
| `POST` | `/api/auth/forgot-password` | Initiate password reset and email 6-digit reset OTP |
| `POST` | `/api/auth/verify-reset-otp` | Validate password reset OTP |
| `POST` | `/api/auth/resend-reset-otp` | Resend password reset OTP |
| `POST` | `/api/auth/reset-password` | Complete password update after OTP verification |

---

## Project Structure

```text
├── controllers/
│   ├── authController.js           # Signup, OTP verification, resend & login logic
│   └── passwordResetController.js  # Forgot password & OTP reset workflow
├── middleware/
│   └── authMiddleware.js           # JWT verification guard
├── models/
│   ├── User.js
│   ├── PendingUser.js
│   └── PasswordReset.js
├── routes/
│   └── auth.js                     # /api/auth route definitions
├── utils/
│   ├── mailer.js                   # Nodemailer SMTP transporter & verification
│   └── token.js                    # JWT signing & verification helpers
├── server.js                       # Express entrypoint & MongoDB connection
├── test-smtp.js                    # Standalone SMTP connectivity test
└── .env.example
```

---

## Local Setup

```bash
git clone https://github.com/zikas1208h/login-and-register-with-otp.git
cd login-and-register-with-otp
npm install
cp .env.example .env
# Configure MongoDB URI, JWT secret, and SMTP credentials in .env

npm run smtp:test   # Verify SMTP configuration
npm start           # Start server (default port 5000)
```

---

## License & Author
Released under the [ISC License](LICENSE).  
**Mazen Hossam** — [Zikas1208h@gmail.com](mailto:Zikas1208h@gmail.com)
