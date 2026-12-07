const mongoose = require("mongoose");

const pendingUserSchema = new mongoose.Schema(
  {
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    username: { type: String, required: true, unique: true, trim: true },
    passwordHash: { type: String, required: true },
    otpHash: { type: String, default: null },
    otpExpires: { type: Date, default: null },
    attempts: { type: Number, default: 0 },
    resendCount: { type: Number, default: 0 },
    lastResendAt: { type: Date, default: null },
    expiresAt: {
      type: Date,
      default: () => new Date(Date.now() + 24 * 60 * 60 * 1000)
    }
  },
  { timestamps: true }
);

pendingUserSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports =
  mongoose.models.PendingUser || mongoose.model("PendingUser", pendingUserSchema);
