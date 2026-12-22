
import mongoose from "mongoose";

const employeePasswordResetOtpSchema = new mongoose.Schema(
  {
    email: {
      type: String,
      required: true,
      lowercase: true,
      trim: true,
      unique: true,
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
  },
  { timestamps: true }
);

const employeePasswordResetOtpModel = mongoose.models.EmployeePasswordResetOtp || mongoose.model("EmployeePasswordResetOtp",employeePasswordResetOtpSchema);
export default employeePasswordResetOtpModel;
