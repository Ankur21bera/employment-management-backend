import express from 'express';
import { addEmployee, archiveAnnouncement, createAnnouncement, createManager,createPayroll,createTask,deleteAnnouncement,deleteEmployee,deleteTask,downloadPayrollPayslip,forgotPassword, getAdminDashboard, getAllAnnouncements, getAllEmployees, getAllLeaveRequests, getAllPayrolls, getAllTasks, getAnnouncementById, getAnnouncementReadReport, getEmployeeId, getIndividualEmployeeAttendance, getMonthlyAttendance, getPayrollById, getTaskById, getTodayAttendance, loginAdmin, markEmployeeAbsent, publishAnnouncement, resendOtp, resetPassword, reviewLeaveCancellation, reviewLeaveRequest, unarchiveAnnouncement, updateAnnouncement, updateAttendanceStatus, updateEmployee, updateEmployeeLeaveBalance, updateEmployeeSalary, updateEmployeeStatus, updatePayroll, updateTask, verifyOtp } from '../controllers/adminController.js';
import multer from "multer";
import { adminAuth } from '../middlewares/adminAuth.js';

const adminRouter = express.Router();

const storage = multer.memoryStorage();

const upload = multer({storage,limits:{fileSize: 5 * 1024 * 1024},
  fileFilter: (req, file, cb) => {
    if (file.mimetype.startsWith("image/")) {
      cb(null, true);
    } else {
      cb(new Error("Only Image Files Are Allowed"));
    }
  },
});

adminRouter.post("/create-manager", createManager);
adminRouter.post("/login", loginAdmin);
adminRouter.post("/forgot-password",forgotPassword);
adminRouter.post("/verify-otp",verifyOtp);
adminRouter.post("/resend-otp",resendOtp);
adminRouter.post("/reset-password",resetPassword);
adminRouter.post("/add",adminAuth,upload.single("profilePicture"),addEmployee);
adminRouter.get("/all",adminAuth,getAllEmployees);
adminRouter.get("/search",adminAuth,getAllEmployees);
adminRouter.get("/filter",adminAuth,getAllEmployees);
adminRouter.get("/dashboard",adminAuth,getAdminDashboard);
adminRouter.get("/:id",adminAuth,getEmployeeId);
adminRouter.put("/:id",adminAuth,upload.single("profilePicture"),updateEmployee);
adminRouter.delete("/:id",adminAuth,deleteEmployee);
adminRouter.patch("/:id/status",adminAuth,updateEmployeeStatus);
adminRouter.get("/attendance/today",adminAuth,getTodayAttendance);
adminRouter.get("/attendance/monthly",adminAuth,getMonthlyAttendance);
adminRouter.get("/attendance/employee/:employeeId",adminAuth,getIndividualEmployeeAttendance);
adminRouter.post("/attendance/mark-absent",adminAuth,markEmployeeAbsent);
adminRouter.patch("/attendance/:attendanceId/status",adminAuth,updateAttendanceStatus);
adminRouter.get("/leave/all",adminAuth,getAllLeaveRequests);
adminRouter.patch("/leave/:leaveId/review",adminAuth,reviewLeaveRequest);
adminRouter.patch("/leave/:leaveId/cancellation-review",adminAuth,reviewLeaveCancellation);
adminRouter.put("/leave/balance/:employeeId",adminAuth,updateEmployeeLeaveBalance);
adminRouter.post("/task/create",adminAuth,upload.single("attachment"),createTask);
adminRouter.get("/task/all",adminAuth,getAllTasks);
adminRouter.get("/task/:taskId",adminAuth,getTaskById);
adminRouter.put("/task/:taskId",adminAuth,upload.single("attachment"),updateTask);
adminRouter.delete("/task/:taskId",adminAuth,deleteTask);
adminRouter.put("/salary/:employeeId",adminAuth,updateEmployeeSalary);
adminRouter.post("/salary/create",adminAuth,createPayroll);
adminRouter.get("/salary/all",adminAuth,getAllPayrolls);
adminRouter.get("/salary/:payrollId",adminAuth,getPayrollById);
adminRouter.put("/salary/:payrollId",adminAuth,updatePayroll);
adminRouter.get("/salary/:payrollId/payslip",adminAuth,downloadPayrollPayslip);
adminRouter.post("/announcement/create", adminAuth, createAnnouncement);

adminRouter.get("/announcement/all", adminAuth, getAllAnnouncements);

adminRouter.get(
  "/announcement/:id/read-report",
  adminAuth,
  getAnnouncementReadReport
);
adminRouter.get("/announcement/:id", adminAuth, getAnnouncementById);
adminRouter.put("/announcement/update/:id", adminAuth, updateAnnouncement);
adminRouter.patch(
  "/announcement/:id/publish",
  adminAuth,
  publishAnnouncement
);

adminRouter.patch(
  "/announcement/:id/archive",
  adminAuth,
  archiveAnnouncement
);

adminRouter.patch(
  "/announcement/:id/unarchive",
  adminAuth,
  unarchiveAnnouncement
);

adminRouter.delete(
  "/announcement/delete/:id",
  adminAuth,
  deleteAnnouncement
);
adminRouter.get("/dashboard",adminAuth,getAdminDashboard);

export default adminRouter;