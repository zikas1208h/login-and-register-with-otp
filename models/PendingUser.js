const mongoose = require("mongoose");

const pendingUserSchema = new mongoose.Schema(
  {
    email: { type: String, required: true, unique: true, index: true },
    passwordHash: { type: String, required: true },
    otp: { type: String, required: true },
    otpExpires: { type: Date, required: true },
    resendCount: { type: Number, default: 0 },
    lastResendAt: { type: Date, default: null }
  },
  { timestamps: true }
);

// Optional: TTL for cleanup later
// pendingUserSchema.index({ otpExpires: 1 }, { expireAfterSeconds: 3600 });

module.exports = mongoose.model("PendingUser", pendingUserSchema);