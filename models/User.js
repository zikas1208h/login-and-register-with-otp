const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const { getConfig } = require("../config/env");

const BCRYPT_HASH_REGEX = /^\$2[aby]\$\d{2}\$/;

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
      unique: true,
      trim: true
    },
    password: {
      type: String,
      required: true,
      select: false
    },
    emailVerified: {
      type: Boolean,
      default: true
    },
    role: {
      type: String,
      enum: ["user", "admin"],
      default: "user"
    },
    lastLoginAt: {
      type: Date,
      default: null
    }
  },
  { timestamps: true }
);

userSchema.pre("save", async function () {
  if (!this.isModified("password")) return;
  if (BCRYPT_HASH_REGEX.test(this.password)) return;
  const { bcryptRounds } = getConfig();
  this.password = await bcrypt.hash(this.password, bcryptRounds);
});

userSchema.set("toJSON", {
  transform: function (_doc, ret) {
    delete ret.password;
    delete ret.__v;
    return ret;
  }
});

module.exports = mongoose.models.User || mongoose.model("User", userSchema);
