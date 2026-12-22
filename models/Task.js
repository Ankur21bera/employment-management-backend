import mongoose from "mongoose";

const taskCommentSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      required: true,
    },

    role: {
      type: String,
      enum: ["admin", "employee"],
      required: true,
    },

    message: {
      type: String,
      required: true,
      trim: true,
    },
  },
  { timestamps: true }
);

const taskSchema = new mongoose.Schema(
  {
    title: {
      type: String,
      required: true,
      trim: true,
    },

    description: {
      type: String,
      required: true,
      trim: true,
    },

    assignedEmployee: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Employee",
      required: true,
    },

    assignedBy: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Manager",
      required: true,
    },

    priority: {
      type: String,
      enum: ["Low", "Medium", "High", "Urgent"],
      default: "Medium",
    },

    assignedDate: {
      type: Date,
      default: Date.now,
    },

    startDate: {
      type: Date,
      required: true,
    },

    deadline: {
      type: Date,
      required: true,
    },

    attachment: {
      url: { type: String, default: "" },
      public_id: { type: String, default: "" },
      originalName: { type: String, default: "" },
    },

    status: {
      type: String,
      enum: ["Pending", "In Progress", "Completed"],
      default: "Pending",
    },

    progress: {
      type: Number,
      min: 0,
      max: 100,
      default: 0,
    },

    startedAt: {
      type: Date,
      default: null,
    },

    completedAt: {
      type: Date,
      default: null,
    },

    workDescription: {
      type: String,
      default: "",
      trim: true,
    },

    workAttachment: {
      url: { type: String, default: "" },
      public_id: { type: String, default: "" },
      originalName: { type: String, default: "" },
      submittedAt: { type: Date, default: null },
    },

    comments: [taskCommentSchema],
  },
  { timestamps: true }
);

taskSchema.index({ assignedEmployee: 1, status: 1 });
taskSchema.index({ deadline: 1 });
const taskModel = mongoose.models.Task || mongoose.model("Task", taskSchema);
export default taskModel;
