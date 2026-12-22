import nodemailer from "nodemailer";
import notificationModel from "../models/Notification.js";


const transporter = nodemailer.createTransport({
  host: "smtp.gmail.com",
  port: 587,
  secure: false,
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },


  tls: {
    rejectUnauthorized: false,
  },
});

export const sendPayrollNotification = async ({
  req,
  recipient,
  email,
  title,
  message,
  type,
}) => {
  try {
    const notification = await notificationModel.create({
      recipient,
      recipientRole: "employee",
      title,
      message,
      type,
    });

    const io = req.app.get("io");

    if (io) {
      io.to(`user:${recipient}`).emit(
        "notification",
        notification
      );
    }

    if (email) {
      try {
        await transporter.sendMail({
          from: process.env.EMAIL_USER,
          to: email,
          subject: title,
          html: `
            <div style="font-family:Arial,sans-serif">
              <h2>${title}</h2>
              <p>${message}</p>
              <p>Regards,<br/>WorkSphere Team</p>
            </div>
          `,
        });
      } catch (emailError) {
        console.log(
          "Payroll Notification Email Error:",
          emailError
        );
      }
    }

    return notification;
  } catch (error) {
    console.log("Payroll Notification Error:", error);
    return null;
  }
};
