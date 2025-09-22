const mongoose = require("mongoose");

const passwordResetSchema = new mongoose.Schema(
  {
    email: { type: String, required: true, unique: true, index: true },
    otp: { type: String, required: true },
    otpExpires: { type: Date, required: true },
    resendCount: { type: Number, default: 0 },
    lastResendAt: { type: Date, default: null }
  },
  { timestamps: true }
);

// Optional TTL for cleanup if you want:
// passwordResetSchema.index({ otpExpires: 1 }, { expireAfterSeconds: 3600 });

module.exports = mongoose.model("PasswordReset", passwordResetSchema);