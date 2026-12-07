const mongoose = require("mongoose");

const passwordResetSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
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

passwordResetSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports =
  mongoose.models.PasswordReset || mongoose.model("PasswordReset", passwordResetSchema);
