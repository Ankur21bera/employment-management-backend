import nodemailer from "nodemailer";
import notificationModel from "../models/Notification.js";


const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 587),
  secure: process.env.SMTP_SECURE === "true",

  auth: {
    user: process.env.SMTP_EMAIL,
    pass: process.env.SMTP_PASSWORD,
  },

  tls: {
    rejectUnauthorized: false,
  },
});

export const sendAnnouncementNotification = async ({
  employee,
  announcement,
  io,
}) => {
  try {
    const notification = await notificationModel.create({
      recipient: employee._id,
      recipientRole: "employee",
      title: announcement.title,
      message: `New ${announcement.category}: ${announcement.title}`,
      type: "Announcement",
    });

    // Real-time Socket.IO notification
    if (io) {
      io.to(`user:${employee._id}`).emit(
        "notification",
        notification
      );
    }

    // Email notification
    try {
      await transporter.sendMail({
        from: process.env.SMTP_EMAIL,
        to: employee.email,
        subject: `WorkSphere - ${announcement.title}`,

        html: `
          <h2>${announcement.title}</h2>
          <p>${announcement.description}</p>
          <p><b>Category:</b> ${announcement.category}</p>
          <p><b>Priority:</b> ${announcement.priority}</p>
          <p>Login to WorkSphere to read the complete announcement.</p>
        `,
      });
    } catch (emailError) {
      console.error(
        "Announcement email failed:",
        emailError.message
      );
    }

    return notification;
  } catch (error) {
    console.error(
      "Announcement notification failed:",
      error.message
    );
  }
};