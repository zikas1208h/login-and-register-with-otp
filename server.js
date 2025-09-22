const express = require("express");
const mongoose = require("mongoose");
const dotenv = require("dotenv");
dotenv.config();

const { verifyMailTransporter } = require("./utils/mailer");
const authRoutes = require("./routes/auth");

const app = express();

// Optional: trust proxy and CORS if you have a separate frontend
// app.set("trust proxy", 1);
// const cors = require("cors");
// app.use(cors({ origin: process.env.FRONTEND_URL || "http://localhost:3000", credentials: true }));

app.use(express.json());

// Routes
app.use("/api/auth", authRoutes);

app.get("/", (_req, res) => {
  res.send("✅ API running. Use /api/auth endpoints.");
});

const PORT = process.env.PORT || 5000;

if (!process.env.MONGO_URI) {
  console.error("❌ Missing MONGO_URI in .env");
  process.exit(1);
}

// Kick off a mail transporter verification in the background at boot.
// This ensures you see "✅ Mail transporter verified" if SMTP is properly configured.
verifyMailTransporter().catch(() => { /* already logged */ });

mongoose
  .connect(process.env.MONGO_URI)
  .then(() => {
    console.log("✅ MongoDB connected");
    app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
  })
  .catch((err) => {
    console.error("❌ DB connection error:", err.message);
    process.exit(1);
  }); 