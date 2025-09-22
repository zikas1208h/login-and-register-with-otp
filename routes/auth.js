const express = require("express");
const router = express.Router();

const auth = require("../controllers/authController");
const reset = require("../controllers/passwordResetController");

// Signup/Login
router.post("/signup", auth.signup);
router.post("/verify-signup", auth.verifySignup);
router.post("/resend-signup-otp", auth.resendSignupOtp);
router.post("/login", auth.login);

// Forgot password
router.post("/forgot-password", reset.forgotPassword);
router.post("/verify-reset-otp", reset.verifyResetOtp);
router.post("/resend-reset-otp", reset.resendResetOtp);
router.post("/reset-password", reset.resetPassword);

module.exports = router;