
import mongoose from "mongoose";

const announcementReadSchema = new mongoose.Schema(
  {
    announcement: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Announcement",
      required: true,
    },

    employee: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Employee",
      required: true,
    },

    isRead: {
      type: Boolean,
      default: false,
    },

    readAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
  }
);

// One employee can have only one read record per announcement.
announcementReadSchema.index(
  {
    announcement: 1,
    employee: 1,
  },
  {
    unique: true,
  }
);

const announcementReadModel =
  mongoose.models.AnnouncementRead ||
  mongoose.model("AnnouncementRead", announcementReadSchema);

export default announcementReadModel;
