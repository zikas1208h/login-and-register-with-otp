const express = require("express");
const { createAuthController } = require("../controllers/authController");
const { createPasswordResetController } = require("../controllers/passwordResetController");
const protect = require("../middleware/authMiddleware");
const { createRateLimiter } = require("../middleware/rateLimit");

function createAuthRouter(deps = {}) {
  const router = express.Router();
  const auth = deps.authController || createAuthController(deps);
  const reset = deps.resetController || createPasswordResetController(deps);

  const strictAuthLimiter =
    deps.strictAuthLimiter ||
    createRateLimiter({
      windowMs: 15 * 60 * 1000,
      max: 25,
      message: "Too many authentication attempts. Please try again later."
    });

  const otpLimiter =
    deps.otpLimiter ||
    createRateLimiter({
      windowMs: 15 * 60 * 1000,
      max: 15,
      message: "Too many OTP requests. Please try again later."
    });

  // Signup & Login
  router.post("/signup", otpLimiter, auth.signup);
  router.post("/verify-signup", strictAuthLimiter, auth.verifySignup);
  router.post("/resend-signup-otp", otpLimiter, auth.resendSignupOtp);
  router.post("/login", strictAuthLimiter, auth.login);

  // Sessions & Profile
  router.post("/refresh", strictAuthLimiter, auth.refresh);
  router.post("/logout", auth.logout);
  router.get("/me", protect, auth.me);

  // Password Reset
  router.post("/forgot-password", otpLimiter, reset.forgotPassword);
  router.post("/verify-reset-otp", strictAuthLimiter, reset.verifyResetOtp);
  router.post("/resend-reset-otp", otpLimiter, reset.resendResetOtp);
  router.post("/reset-password", strictAuthLimiter, reset.resetPassword);

  return router;
}

const defaultRouter = createAuthRouter();

module.exports = defaultRouter;
module.exports.createAuthRouter = createAuthRouter;
