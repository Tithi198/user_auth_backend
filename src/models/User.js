const mongoose = require("mongoose");

const BLOOD_GROUPS = ["A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-"];

const userSchema = new mongoose.Schema(
  {
    firstName: { type: String, required: true, trim: true, minlength: 1, maxlength: 60 },
    lastName: { type: String, required: true, trim: true, minlength: 1, maxlength: 60 },

    NIDNumber: { type: String, required: true, unique: true, trim: true, minlength: 6, maxlength: 30 },
    phoneNumber: { type: String, required: true, unique: true, trim: true, minlength: 8, maxlength: 20 },

    password: { type: String, required: true, minlength: 6, select: false },

    bloodGroup: { type: String, required: true, enum: BLOOD_GROUPS },

    role: { type: String, enum: ["user", "admin"], default: "user" },
    


    // store current refresh token hash for rotation (more secure than storing raw token)
    refreshTokenHash: { type: String, default: null, select: false },
    loginAttempts: { type: Number, default: 0, select: false },
    lockUntil: { type: Date, default: null, select: false },
  },
  { timestamps: true }
);

module.exports = mongoose.model("User", userSchema);
