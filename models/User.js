const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");

const userSchema = new mongoose.Schema(
  {
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true
    },
    username: {
      type: String,
      required: true,
      unique: true
    },
    // Hide password by default
    password: {
      type: String,
      required: true,
      select: false
    },
    emailVerified: {
      type: Boolean,
      default: false
    },
    role: {
      type: String,
      default: "user"
    },

    // Signup OTP (hidden)
    signupOtp: { type: String, select: false },
    signupOtpExpires: { type: Date, select: false },
    signupResendCount: { type: Number, default: 0, select: false },
    signupLastResendAt: { type: Date, default: null, select: false },

    // Reset password OTP (hashed and hidden)
    resetOtpHash: { type: String, select: false },
    resetOtpExpires: { type: Date, select: false },
    resetResendCount: { type: Number, default: 0, select: false },
    resetLastResendAt: { type: Date, default: null, select: false }
  },
  { timestamps: true }
);

// Auto-hash password on create/change
userSchema.pre("save", async function (next) {
  if (!this.isModified("password")) return next();
  this.password = await bcrypt.hash(this.password, 10);
  next();
});

// Remove sensitive fields when sending JSON
userSchema.set("toJSON", {
  transform: function (_doc, ret) {
    delete ret.password;
    delete ret.signupOtp;
    delete ret.signupOtpExpires;
    delete ret.signupResendCount;
    delete ret.signupLastResendAt;
    delete ret.resetOtpHash;
    delete ret.resetOtpExpires;
    delete ret.resetResendCount;
    delete ret.resetLastResendAt;
    delete ret.__v;
    return ret;
  }
});

// Use cached model if already compiled to avoid OverwriteModelError
module.exports = mongoose.models.User || mongoose.model("User", userSchema);