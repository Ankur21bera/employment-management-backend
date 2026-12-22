
import mongoose from "mongoose";

const passwordResetOtpSchema = new mongoose.Schema({
  email: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    trim: true,
  },

  otpHash: {
    type: String,
    required: true,
  },

  expiresAt: {
    type: Date,
    required: true,
  },

  isVerified: {
    type: Boolean,
    default: false,
  },

  attempts: {
    type: Number,
    default: 0,
  },

  lastSentAt: {
    type: Date,
    default: Date.now,
  },
});
passwordResetOtpSchema.index({expiresAt:1},{ expireAfterSeconds:0});

const passwordResetOtpModel = mongoose.models.PasswordResetOtp || mongoose.model("PasswordResetOtp", passwordResetOtpSchema);
export default passwordResetOtpModel;
