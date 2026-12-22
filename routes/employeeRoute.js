import express from 'express';
import { addTaskComment, applyLeave, completeTask, downloadMyPayslip, employeeCheckIn, employeeCheckOut, forgotEmployeePassword, getEmployeeDashboard, getEmployeeProfile, getMyAnnouncementById, getMyAnnouncements, getMyAnnouncementSummary, getMyAttendance, getMyAttendanceSummary, getMyLeaveBalance, getMyLeaves, getMyPayrollById, getMyPayrollHistory, getMySalaryDetails, getMyTaskById, getMyTasks, loginEmployee, markAnnouncementAsRead, markAnnouncementAsUnread, requestLeaveCancellation, resendEmployeeOtp, resetEmployeePassword, startTask, submitTaskWork, updateTaskProgress, verifyEmployeeOtp } from '../controllers/employeeController.js';
import { employeeAuth } from '../middlewares/employeeAuth.js';
import multer from 'multer';


const employeeAuthRouter = express.Router();

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 5 * 1024 * 1024,
  },
  fileFilter: (req, file, cb) => {
    const allowedTypes = [
      "image/jpeg",
      "image/png",
      "image/jpg",
      "application/pdf",
    ];

    if (allowedTypes.includes(file.mimetype)) {
      cb(null, true);
    } else {
      cb(new Error("Only JPG, PNG And PDF Files Are Allowed"));
    }
  },
});

employeeAuthRouter.post("/login", loginEmployee);
employeeAuthRouter.post("/forgot-password",forgotEmployeePassword);
employeeAuthRouter.post("/verify-otp",verifyEmployeeOtp);
employeeAuthRouter.post("/resend-otp",resendEmployeeOtp);
employeeAuthRouter.post("/reset-password",resetEmployeePassword);
employeeAuthRouter.get("/profile",employeeAuth,getEmployeeProfile);
employeeAuthRouter.post("/check-in",employeeAuth,employeeCheckIn);
employeeAuthRouter.patch("/check-out",employeeAuth,employeeCheckOut);
employeeAuthRouter.get("/my-attendance",employeeAuth,getMyAttendance);
employeeAuthRouter.get("/my-summary",employeeAuth,getMyAttendanceSummary);
employeeAuthRouter.post("/apply",employeeAuth,upload.single("attachment"),applyLeave);
employeeAuthRouter.get("/my-leaves",employeeAuth,getMyLeaves);
employeeAuthRouter.get("/my-balance",employeeAuth,getMyLeaveBalance);
employeeAuthRouter.patch("/:leaveId/cancel-request",employeeAuth,requestLeaveCancellation);
employeeAuthRouter.get("/my-tasks",employeeAuth,getMyTasks);
employeeAuthRouter.get("/my-tasks/:taskId",employeeAuth,getMyTaskById);
employeeAuthRouter.patch("/my-tasks/:taskId/start",employeeAuth,startTask);
employeeAuthRouter.patch("/my-tasks/:taskId/progress",employeeAuth,updateTaskProgress);
employeeAuthRouter.post("/my-tasks/:taskId/submit",employeeAuth,upload.single("attachment"),submitTaskWork);
employeeAuthRouter.patch("/my-tasks/:taskId/complete",employeeAuth,completeTask);
employeeAuthRouter.post("/my-tasks/:taskId/comments",employeeAuth,addTaskComment);
employeeAuthRouter.get("/my-salary",employeeAuth,getMySalaryDetails);
employeeAuthRouter.get("/my-history",employeeAuth,getMyPayrollHistory);
employeeAuthRouter.get("/my-history/:payrollId",employeeAuth,getMyPayrollById);
employeeAuthRouter.get("/my-history/:payrollId/download",employeeAuth,downloadMyPayslip);
employeeAuthRouter.get("/all",employeeAuth,getMyAnnouncements);
employeeAuthRouter.get("/summary",employeeAuth,getMyAnnouncementSummary);
employeeAuthRouter.get("/announcement/:id",employeeAuth,getMyAnnouncementById);
employeeAuthRouter.patch("/announcement/:id/read",employeeAuth,markAnnouncementAsRead);
employeeAuthRouter.patch("/announcement/:id/unread",employeeAuth,markAnnouncementAsUnread);
employeeAuthRouter.get("/employee-dashboard",employeeAuth,getEmployeeDashboard);

export default employeeAuthRouter;