import mongoose from "mongoose";

const leaveBalanceSchema = new mongoose.Schema(
  {
    employee: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Employee",
      required: true,
      unique: true,
    },

    casual: {
      total: { type: Number, default: 0, min: 0 },
      used: { type: Number, default: 0, min: 0 },
    },

    sick: {
      total: { type: Number, default: 0, min: 0 },
      used: { type: Number, default: 0, min: 0 },
    },

    paid: {
      total: { type: Number, default: 0, min: 0 },
      used: { type: Number, default: 0, min: 0 },
    },
  },
  { timestamps: true }
);

const leaveBalanceModel = mongoose.models.LeaveBalance || mongoose.model("LeaveBalance", leaveBalanceSchema);
export default leaveBalanceModel;