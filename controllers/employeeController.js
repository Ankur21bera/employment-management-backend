import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import validator from "validator";
import crypto from "crypto";
import employeeModel from "../models/Employee.js";
import employeePasswordResetOtpModel from "../models/Employeepasswordresetotp.js";
import { sendOtpEmail } from "../config/sendOtp.js";
import attendanceModel from "../models/Attendance.js";
import leaveBalanceModel from "../models/Leavebalance.js";
import leaveModel from "../models/Leave.js";
import managerModel from "../models/Manager.js";
import { sendLeaveNotification } from "../config/leaveNotification.js";
import { v2 as cloudinary } from "cloudinary";
import mongoose from "mongoose";
import { uploadBufferToCloudinary } from "../config/cloudinary.js";
import taskModel from "../models/Task.js";
import { sendTaskNotification } from "../config/taskNotification.js";
import { generatePayslipPDF } from "../config/generatePayslip.js";
import payrollModel from "../models/Payroll.js";
import announcementReadModel from "../models/Announcementread.js";
import announcementModel from "../models/Announcement.js";
import { getAnnouncementVisibilityFilter } from "../config/announcementHelpers.js";




const generateOtpHash = (otp) => {
    return crypto.createHash("sha256").update(otp).digest("hex")
}

export const loginEmployee = async(req,res) => {
    try {
        const {email,password} = req.body;
        if(!email || !password){
            return res.status({success:false,message:"Please Enter Email And Password"})
        }
        if(!validator.isEmail(email)){
            return res.status(400).json({success:false,message:"Please Enter Valid Email Address"})
        }
        const employee = await employeeModel.findOne({email:email.toLowerCase().trim()}).select("+password");
        if(!employee){
            return res.status(401).json({success:false,message:"Employee Not Found"})
        }
        const isPasswordValid = await bcrypt.compare(password,employee.password);
        if(!isPasswordValid){
            return res.status(401).json({success:false,message:"Password Is Incorrect"})
        }
        if(employee.accountStatus !== "Active"){
            return res.status(403).json({success:false,message:"Your Employee Account Is Inactive"})
        }
        const token = jwt.sign({id:employee._id,role:"employee"},process.env.JWT_SECRET,{expiresIn:"7d"});
        const employeeData = employee.toObject();
        delete employeeData.password;
        return res.status(200).json({success:true,message:"Login Is Successfull",token,employee:employeeData});
    } catch (error) {
        console.log(error);
        return res.status(500).json({success:false,message:"Something Went Wrong"})
    }
}

export const forgotEmployeePassword = async(req,res) => {
    try {
        const {email} = req.body || {};
        if(!email){
            return res.status(400).json({success:false,message:"Email Is Required"})
        }
        if(!validator.isEmail(email)){
            return res.status(400).json({success:false,message:"Please Enter Valid Email Address"})
        }
        const normalizedEmail = email.toLowerCase().trim();
        const employee = await employeeModel.findOne({email:normalizedEmail,accountStatus:"Active"})
        if(!employee){
            return res.status(404).json({success:false,message:"Active Email Account Not Found"})
        }
        const existingOtp = await employeePasswordResetOtpModel.findOne({email:normalizedEmail});
        if(existingOtp && Date.now() - existingOtp.lastSentAt.getTime() < 60000){
            return res.status(429).json({success:false,message:"Please Wait 60 Seconds Before Requesting Another Otp"})
        }
        const otp = crypto.randomInt(100000,1000000).toString();
        const otpHash = generateOtpHash(otp);
        await employeePasswordResetOtpModel.findOneAndUpdate({email:normalizedEmail},{otpHash,expiresAt:new Date(Date.now() + 5 * 60 *1000),isVerified:false,attempts:0,lastSentAt:new Date()},{ upsert: true,returnDocument: "after",setDefaultsOnInsert: true})
        try {
            await sendOtpEmail(normalizedEmail,otp);
        } catch (emailError){
            console.log(emailError)
            await employeePasswordResetOtpModel.deleteOne({email:normalizedEmail});
            return res.status(500).json({success:false,message:"Unable To Send Otp Email"})
        }
        return res.status(200).json({success:true,message:"Otp Sent Successfully To Registered Email"})
    } catch (error) {
        console.log(error);
        return res.status(500).json({success:false,message:"Something Went Wrong"})
    }
}

export const verifyEmployeeOtp = async (req,res) => {
    try {
        const {email,otp} = req.body || {};
        if(!email || !otp){
            return res.status(400).json({success:false,message:"Please Enter Your Otp"})
        }
        const normalizedEmail = email.toLowerCase().trim();
        const otpRecord = await employeePasswordResetOtpModel.findOne({email:normalizedEmail})
        if(!otpRecord){
            return res.status(404).json({success:false,message:"Otp Not Found Please Request New Otp"})
        }
        if(otpRecord.expiresAt < new Date()){
            await employeePasswordResetOtpModel.deleteOne({email:normalizedEmail})
            return res.status(400).json({success:false,message:"Otp Expired Please Request New Otp"})
        }
        if(otpRecord.isVerified){
            return res.status(400).json({success:false,message:"Otp Already Verified"})
        }
        if(otpRecord.attempts >= 5){
            return res.status(429).json({success:false,message:"Maximum Otp Attempts Reached Please Request A New Otp"})
        }
        const enteredOtpHash = generateOtpHash(String(otp));
        if(enteredOtpHash !== otpRecord.otpHash){
            otpRecord.attempts += 1;
            await otpRecord.save();
            return res.status(400).json({success:false,message:"Invalid Otp",remainingAttempts: 5 - otpRecord.attempts})
        }
        otpRecord.isVerified = true;
        await otpRecord.save();
        return res.status(200).json({success:true,message:"Otp Verified Successfully"})
    } catch (error) {
        console.log(error);
        return res.status(500).json({success:false,message:"Something Went Wrong"})
    }
}

export const resendEmployeeOtp = async (req, res) => {
  try {
    const { email } = req.body || {};
    if (!email) {
      return res.status(400).json({
        success: false,
        message: "Email Is Required",
      });
    }
    const normalizedEmail = email.toLowerCase().trim();
    const employee = await employeeModel.findOne({
      email: normalizedEmail,
      accountStatus: "Active",
    });
    if (!employee) {
      return res.status(404).json({
        success: false,
        message: "Active Employee Account Not Found",
      });
    }
    const otpRecord = await employeePasswordResetOtpModel.findOne({email: normalizedEmail});
    if (!otpRecord) {
      return res.status(400).json({
        success: false,
        message: "Please Request OTP First",
      });
    }
    if (otpRecord.isVerified) {
      return res.status(400).json({
        success: false,
        message: "OTP Already Verified. Please Reset Your Password",
      });
    }
    if (Date.now() - otpRecord.lastSentAt.getTime() < 60000) {
      return res.status(429).json({
        success: false,
        message: "Please Wait 60 Seconds Before Resending OTP",
      });
    }
    const otp = crypto.randomInt(100000, 1000000).toString();
    otpRecord.otpHash = generateOtpHash(otp);
    otpRecord.expiresAt = new Date(Date.now() + 5 * 60 * 1000);
    otpRecord.attempts = 0;
    otpRecord.lastSentAt = new Date();
    await otpRecord.save();
    try {
      await sendOtpEmail(normalizedEmail, otp);
    } catch (emailError) {
      console.log("Resend Employee OTP Email Error:", emailError);
      await employeePasswordResetOtpModel.deleteOne({email: normalizedEmail});
      return res.status(500).json({
        success: false,
        message: "Unable To Send OTP Email",
      });
    }
    return res.status(200).json({
      success: true,
      message: "New OTP Sent Successfully",
    });
  } catch (error) {
    console.log("Employee Resend OTP Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const resetEmployeePassword = async (req, res) => {
  try {
    const { email, newPassword, confirmPassword } = req.body || {};
    if (!email || !newPassword || !confirmPassword) {
      return res.status(400).json({
        success: false,
        message: "All Fields Are Required",
      });
    }
    if (newPassword.length < 8) {
      return res.status(400).json({
        success: false,
        message: "Password Must Be At Least 8 Characters",
      });
    }
    if (newPassword !== confirmPassword) {
      return res.status(400).json({
        success: false,
        message: "Passwords Do Not Match",
      });
    }
    const normalizedEmail = email.toLowerCase().trim();
    const otpRecord = await employeePasswordResetOtpModel.findOne({email: normalizedEmail,isVerified:true});
    if (!otpRecord) {
      return res.status(400).json({
        success: false,
        message: "Please Verify OTP First",
      });
    }
    if (otpRecord.expiresAt < new Date()) {
      await employeePasswordResetOtpModel.deleteOne({
        email: normalizedEmail,
      });
      return res.status(400).json({
        success: false,
        message: "OTP Verification Expired. Please Start Again",
      });
    }
    const employee = await employeeModel.findOne({email: normalizedEmail});
    if (!employee) {
      return res.status(404).json({
        success: false,
        message: "Employee Not Found",
      });
    }
    employee.password = await bcrypt.hash(newPassword, 10);
    await employee.save();
    await employeePasswordResetOtpModel.deleteOne({email: normalizedEmail});
    return res.status(200).json({
      success: true,
      message: "Password Reset Successfully. Please Login Again",
    });
  } catch (error) {
    console.log("Employee Reset Password Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const getEmployeeProfile = async (req, res) => {
  try {
    const employee = await employeeModel.findById(req.employeeId).select("-password");
    if (!employee) {
      return res.status(404).json({
        success: false,
        message: "Employee Profile Not Found",
      });
    }
    return res.status(200).json({
      success: true,
      message: "Employee Profile Fetched Successfully",
      employee,
    });
  } catch (error) {
    console.log("Get Employee Profile Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

const OFFICE_START_HOUR = 9;
const OFFICE_START_MINUTE = 30;
const HALF_DAY_HOURS = 4;

const getIndiaDate = () => {
    const parts = new Intl.DateTimeFormat("en-CA",{
        timeZone:"Asia/Kolkata",
        year:"numeric",
        month:"2-digit",
        day:"2-digit"
    }).formatToParts(new Date());
    const values = {};
    parts.forEach((part)=>{
        values[part.type] = part.value;
    });
    return `${values.year}-${values.month}-${values.day}`;
}

const isLateCheckIn = (date) => {
  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone: "Asia/Kolkata",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  }).formatToParts(date);
  const hour = Number(parts.find((p) => p.type === "hour").value);
  const minute = Number(parts.find((p) => p.type === "minute").value);
  return (hour > OFFICE_START_HOUR || (hour === OFFICE_START_HOUR && minute > OFFICE_START_MINUTE));
};

const isValidMonth = (month) => {
  return /^\d{4}-(0[1-9]|1[0-2])$/.test(month);
};

export const employeeCheckIn = async (req, res) => {
  try {
    const employeeId = req.employeeId;

    if (!employeeId) {
      return res.status(401).json({
        success: false,
        message: "Employee authentication required",
      });
    }

    const today = getIndiaDate();
    const now = new Date();

    let attendance = await attendanceModel.findOne({
      employee: employeeId,
      date: today,
    });

    if (attendance?.checkIn) {
      return res.status(400).json({
        success: false,
        message: "You Have Already Checked In Today",
      });
    }

    const status = isLateCheckIn(now) ? "Late" : "Present";

    if (attendance) {
      // Existing attendance record update
      attendance.checkIn = now;
      attendance.status = status;
      await attendance.save();
    } else {
      // New attendance record create
      attendance = await attendanceModel.create({
        employee: employeeId,
        date: today,
        checkIn: now,
        status,
      });
    }

    return res.status(200).json({
      success: true,
      message: "Check In Successful",
      attendance,
    });

  } catch (error) {
    console.error("Employee Check-In Error:", error.message);
    console.error(error.stack);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

export const employeeCheckOut = async(req,res) => {
    try {
        const employeeId = req.employeeId;
        const today = getIndiaDate();
        const now = new Date();
        const attendance = await attendanceModel.findOne({employee:employeeId,date:today});
        if(!attendance || !attendance.checkIn){
            return res.status(400).json({success:false,message:"Please Check In First"})
        }
        if(attendance.checkOut){
            return res.status(400).json({success:false,message:"You Have Already Check Out Today"})
        }
        if(now <= attendance.checkIn){
            return res.status(400).json({success:false,message:"Check Out Time Must Be After Check In"})
        }
        const totalMilliseconds = now.getTime() - attendance.checkIn.getTime();
        const workingHours = Number((totalMilliseconds / (1000 * 60 * 60)).toFixed(2));
        attendance.checkOut = now;
        attendance.workingHours = workingHours;
        if(workingHours < HALF_DAY_HOURS){
            attendance.status = "Half-Day"
        }
        await attendance.save();
        return res.status(200).json({success:true,message:"Check Out Successfully",attendance})
    } catch (error) {
        console.log(error);
        return res.status(500).json({success:false,message:"Something Went Wrong"})
    }
}

export const getMyAttendance = async (req, res) => {
  try {
    const employeeId = req.employeeId;
    const { month } = req.query;
    if (!month || !isValidMonth(month)) {
      return res.status(400).json({
        success: false,
        message: "Please Provide Month In YYYY-MM Format",
      });
    }
    const startDate = `${month}-01`;
    const [year, monthNumber] = month.split("-").map(Number);
    const lastDay = new Date(Date.UTC(year, monthNumber, 0)).getUTCDate();
    const endDate = `${month}-${String(lastDay).padStart(2, "0")}`;
    const attendance = await attendanceModel
      .find({
        employee: employeeId,
        date: {
          $gte: startDate,
          $lte: endDate,
        },
      })
      .sort({ date: 1 });
    return res.status(200).json({
      success: true,
      message: "Attendance History Fetched Successfully",
      attendance,
    });
  } catch (error) {
    console.log("Get My Attendance Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const getMyAttendanceSummary = async (req, res) => {
  try {
    const employeeId = req.employeeId;
    const { month } = req.query;
    if (!month || !isValidMonth(month)) {
      return res.status(400).json({
        success: false,
        message: "Please Provide Month In YYYY-MM Format",
      });
    }
    const employee = await employeeModel.findById(employeeId);
    if (!employee) {
      return res.status(404).json({
        success: false,
        message: "Employee Not Found",
      });
    }
    const [year, monthNumber] = month.split("-").map(Number);
    const lastDay = new Date(Date.UTC(year, monthNumber, 0)).getUTCDate();
    const today = getIndiaDate();
    const monthStart = `${month}-01`;
    const monthEnd = `${month}-${String(lastDay).padStart(2, "0")}`;
    const endDate = monthEnd < today ? monthEnd : today;
    const records = await attendanceModel.find({
      employee: employeeId,
      date: {
        $gte: monthStart,
        $lte: endDate,
      },
    });
    const attendanceMap = new Map(records.map((record) => [record.date, record]));
    let presentDays = 0;
    let absentDays = 0;
    let lateDays = 0;
    let halfDays = 0;
    let totalWorkingHours = 0;
    const calendar = [];
    const joiningDate = new Date(employee.joiningDate);
    for (let day = 1; day <= lastDay; day++) {
      const date = `${month}-${String(day).padStart(2, "0")}`;
      if (date > endDate) break;
      const weekday = new Date(Date.UTC(year, monthNumber - 1, day)).getUTCDay();
      if (weekday === 0) continue;
      const joiningDateKey = new Intl.DateTimeFormat("en-CA", {timeZone: "Asia/Kolkata",}).format(joiningDate);
      if (date < joiningDateKey) continue;
      const record = attendanceMap.get(date);
      let status = "Absent";
      if (record) {
        status = record.status;
        totalWorkingHours += record.workingHours || 0;
        if (status === "Present") presentDays++;
        if (status === "Late") lateDays++;
        if (status === "Half-Day") halfDays++;
      } else {
        absentDays++;
      }
      calendar.push({
        date,
        status,
        checkIn: record?.checkIn || null,
        checkOut: record?.checkOut || null,
        workingHours: record?.workingHours || 0,
      });
    }
    return res.status(200).json({
      success: true,
      message: "Monthly Attendance Summary Fetched Successfully",
      summary: {
        month,
        presentDays,
        absentDays,
        lateDays,
        halfDays,
        totalWorkingHours: Number(totalWorkingHours.toFixed(2)),
      },
      calendar,
    });
  } catch (error) {
    console.log("My Attendance Summary Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

const isValidDate = (date) => {
  return (typeof date === "string" && /^\d{4}-\d{2}-\d{2}$/.test(date) && !Number.isNaN(Date.parse(`${date}T00:00:00.000Z`)) && new Date(`${date}T00:00:00.000Z`).toISOString().slice(0, 10) === date);
};

const toDate = (date) => new Date(`${date}T00:00:00.000Z`);

const calculateDays = (startDate, endDate) => {
  const start = toDate(startDate);
  const end = toDate(endDate);
  return Math.floor((end - start) / 86400000) + 1;
};

const uploadAttachment = (file) => {
  return new Promise((resolve, reject) => {
    const stream = cloudinary.uploader.upload_stream(
      {
        folder: "worksphere/leaves",
        resource_type: "auto",
      },
      (error, result) => {
        if (error) return reject(error);
        resolve(result);
      }
    );
    stream.end(file.buffer);
  });
};

export const applyLeave = async(req,res) => {
  try {
    const {leaveType,startDate,endDate,reason} = req.body;
    if(!leaveType || !startDate || !endDate || !reason){
      return res.status(400).json({success:false,message:"Please Fill All Required Fields"})
    }
    if(!["Casual", "Sick", "Paid", "Unpaid"].includes(leaveType)){
      return res.status(400).json({success:false,message:"Invalid Leave Type"})
    }
    if(!isValidDate(startDate) || !isValidDate(endDate)){
      return res.status(400).json({success:false,message:"Invalid Date Format. Use YYYY-MM-DD"})
    }
    if(startDate > endDate){
      return res.status(400).json({success:false,message:"End Date Must Be After Or Equal To Start Date"})
    }
    const employee = await employeeModel.findById(req.employeeId);
    if(!employee || employee.accountStatus !== "Active"){
      return res.status(404).json({success:false,message:"Active Employee Not Found"})
    }
    const joiningDate = new Date(employee.joiningDate).toISOString().slice(0,10);
    if(startDate < joiningDate){
      return res.status(400).json({success:false,message:"Leave Cannot Start Before Joining Date"})
    }
    const totalDays = calculateDays(startDate,endDate);
    const overlappingLeave = await leaveBalanceModel.findOne({
      employee: req.employeeId,
      status:{$in:["Pending","Approved"]},
      startDate:{$lte:toDate(endDate)},
      endDate:{$gte:toDate(startDate)}
    })
    if(overlappingLeave){
      return res.status(400).json({success:false,message:"You Already Have A Pending Or Approved Leave In This Date Range"});
    }
    let attachment = {url:"",public_id:""};
    if(req.file){
      const uploaded = await uploadAttachment(req.file);
      attachment = {url:uploaded.secure_url,public_id:uploaded.public_id}
    }
    const leave = await leaveModel.create({
      employee: req.employeeId,
      leaveType,
      startDate: toDate(startDate),
      endDate: toDate(endDate),
      totalDays,
      reason,
      attachment,
    });
    const admins = await managerModel.find().select("email");
     await Promise.all(
      admins.map((admin) =>
        sendLeaveNotification({
          req,
          recipient: admin._id,
          recipientRole: "admin",
          email: admin.email,
          title: "New Leave Request",
          message: `${employee.fullName} has submitted a ${leaveType} leave request for ${totalDays} day(s).`,
          type: "LEAVE_REQUEST",
        })
      )
    );
    return res.status(201).json({success:true,message:"Leave Request Submit Successfully",leave})
  } catch (error) {
    console.log(error);
    return res.status(500).json({success:false,message:"Something Went Wrong"})
  }
}

export const getMyLeaves = async (req, res) => {
  try {
    const leaves = await leaveModel.find({ employee: req.employeeId }).sort({ createdAt: -1 });
    return res.status(200).json({
      success: true,
      totalRequests: leaves.length,
      leaves,
    });
  } catch (error) {
    console.log("Get My Leaves Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const getMyLeaveBalance = async (req, res) => {
  try {
    const balance = await leaveBalanceModel.findOne({
      employee: req.employeeId,
    });

    const leaves = await leaveModel.find({
      employee: req.employeeId,
    });

    const summary = {
      totalRequests: leaves.length,
      pendingRequests: leaves.filter(
        (leave) => leave.status === "Pending"
      ).length,
      approvedLeaves: leaves.filter(
        (leave) => leave.status === "Approved"
      ).length,
      rejectedLeaves: leaves.filter(
        (leave) => leave.status === "Rejected"
      ).length,
      cancelledLeaves: leaves.filter(
        (leave) => leave.status === "Cancelled"
      ).length,
    };
    const getBalance = (type) => {
      const total = balance?.[type]?.total || 0;
      const used = balance?.[type]?.used || 0;
      return {
        total,
        used,
        remaining: Math.max(total - used, 0),
      };
    };
    const casual = getBalance("casual");
    const sick = getBalance("sick");
    const paid = getBalance("paid");
    return res.status(200).json({
      success: true,
      summary,
      leaveBalance: {
        casual,
        sick,
        paid,
        unpaid: {
          total: null,
          used: leaves
            .filter(
              (leave) =>
                leave.leaveType === "Unpaid" &&
                leave.status === "Approved"
            )
            .reduce((sum, leave) => sum + leave.totalDays, 0),
          remaining: null,
        },
      },
    });
  } catch (error) {
    console.log("Get Leave Balance Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const requestLeaveCancellation = async (req, res) => {
  try {
    const { reason } = req.body;
    if (!reason || !reason.trim()) {
      return res.status(400).json({
        success: false,
        message: "Cancellation Reason Is Required",
      });
    }
    if (!mongoose.Types.ObjectId.isValid(req.params.leaveId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Leave ID",
      });
    }
    const leave = await leaveModel.findOne({
      _id: req.params.leaveId,
      employee: req.employeeId,
    });
    if (!leave) {
      return res.status(404).json({
        success: false,
        message: "Leave Request Not Found",
      });
    }
    if (leave.status !== "Approved") {
      return res.status(400).json({
        success: false,
        message: "Only Approved Leave Can Be Cancelled",
      });
    }
    if (leave.cancellationStatus === "Pending") {
      return res.status(400).json({
        success: false,
        message: "Cancellation Request Is Already Pending",
      });
    }
    leave.cancellationStatus = "Pending";
    leave.cancellationReason = reason.trim();
    leave.cancellationRemarks = "";
    leave.cancellationReviewedBy = null;
    leave.cancellationReviewedAt = null;
    await leave.save();
    const employee = await employeeModel.findById(req.employeeId);
    const admins = await managerModel.find().select("email");
    await Promise.all(
      admins.map((admin) =>
        sendLeaveNotification({
          req,
          recipient: admin._id,
          recipientRole: "admin",
          email: admin.email,
          title: "Leave Cancellation Request",
          message: `${employee.fullName} has requested cancellation of an approved leave.`,
          type: "LEAVE_CANCELLATION_REQUEST",
        })
      )
    );
    return res.status(200).json({
      success: true,
      message: "Leave Cancellation Request Submitted",
      leave,
    });
  } catch (error) {
    console.log("Request Leave Cancellation Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

const notifyAdmins = async (req, title, message, type) => {
  const admins = await managerModel.find().select("email");

  for (const admin of admins) {
    await sendTaskNotification({
      req,
      recipient: admin._id,
      recipientRole: "admin",
      email: admin.email,
      title,
      message,
      type,
    });
  }
};

export const getMyTasks = async (req, res) => {
  try {
    const filter = {
      assignedEmployee: req.employeeId,
    };

    if (req.query.status) {
      filter.status = req.query.status;
    }

    if (req.query.priority) {
      filter.priority = req.query.priority;
    }

    const tasks = await taskModel
      .find(filter)
      .populate("assignedBy", "email")
      .sort({ createdAt: -1 });

    return res.status(200).json({
      success: true,
      totalTasks: tasks.length,
      tasks,
    });
  } catch (error) {
    console.log("Get My Tasks Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const getMyTaskById = async (req, res) => {
  try {
    const { taskId } = req.params;

    if (!mongoose.isValidObjectId(taskId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Task ID",
      });
    }

    const task = await taskModel
      .findOne({
        _id: taskId,
        assignedEmployee: req.employeeId,
      })
      .populate("assignedBy", "email");

    if (!task) {
      return res.status(404).json({
        success: false,
        message: "Task not found or access denied",
      });
    }

    return res.status(200).json({
      success: true,
      task,
    });
  } catch (error) {
    console.log("Get My Task Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const startTask = async (req, res) => {
  try {
    const { taskId } = req.params;

    if (!mongoose.isValidObjectId(taskId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Task ID",
      });
    }

    const task = await taskModel.findOne({
      _id: taskId,
      assignedEmployee: req.employeeId,
    });

    if (!task) {
      return res.status(404).json({
        success: false,
        message: "Task not found or access denied",
      });
    }

    if (task.status !== "Pending") {
      return res.status(400).json({
        success: false,
        message: "Only Pending tasks can be started",
      });
    }

    task.status = "In Progress";
    task.progress = Math.max(task.progress, 1);
    task.startedAt = new Date();

    await task.save();

    await notifyAdmins(
      req,
      "Task Started",
      `Employee has started the task "${task.title}".`,
      "task_started"
    );

    return res.status(200).json({
      success: true,
      message: "Task started successfully",
      task,
    });
  } catch (error) {
    console.log("Start Task Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const updateTaskProgress = async (req, res) => {
  try {
    const { taskId } = req.params;
    const { progress } = req.body;

    if (!mongoose.isValidObjectId(taskId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Task ID",
      });
    }

    if (
      progress === undefined ||
      !Number.isInteger(Number(progress)) ||
      Number(progress) < 0 ||
      Number(progress) > 99
    ) {
      return res.status(400).json({
        success: false,
        message: "Progress must be an integer between 0 and 99",
      });
    }

    const task = await taskModel.findOne({
      _id: taskId,
      assignedEmployee: req.employeeId,
    });

    if (!task) {
      return res.status(404).json({
        success: false,
        message: "Task not found or access denied",
      });
    }

    if (task.status === "Completed") {
      return res.status(400).json({
        success: false,
        message: "Completed task progress cannot be changed",
      });
    }

    task.progress = Number(progress);
    task.status = "In Progress";

    if (!task.startedAt) {
      task.startedAt = new Date();
    }

    await task.save();

    await notifyAdmins(
      req,
      "Task Progress Updated",
      `Progress of "${task.title}" is now ${task.progress}%.`,
      "task_progress_updated"
    );

    return res.status(200).json({
      success: true,
      message: "Task progress updated successfully",
      task,
    });
  } catch (error) {
    console.log("Update Task Progress Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const submitTaskWork = async (req, res) => {
  try {
    const { taskId } = req.params;
    const { workDescription } = req.body;

    if (!mongoose.isValidObjectId(taskId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Task ID",
      });
    }

    const task = await taskModel.findOne({
      _id: taskId,
      assignedEmployee: req.employeeId,
    });

    if (!task) {
      return res.status(404).json({
        success: false,
        message: "Task not found or access denied",
      });
    }

    if (task.status === "Completed") {
      return res.status(400).json({
        success: false,
        message: "Task is already completed",
      });
    }

    if (!workDescription?.trim() && !req.file) {
      return res.status(400).json({
        success: false,
        message: "Please provide work description or attachment",
      });
    }

    if (workDescription !== undefined) {
      task.workDescription = workDescription.trim();
    }

    if (req.file) {
      const uploadedFile = await uploadBufferToCloudinary(
        req.file.buffer,
        "worksphere/task-submissions"
      );

      task.workAttachment = {
        url: uploadedFile.secure_url,
        public_id: uploadedFile.public_id,
        originalName: req.file.originalname,
        submittedAt: new Date(),
      };
    }

    task.status = "In Progress";

    if (!task.startedAt) {
      task.startedAt = new Date();
    }

    await task.save();

    await notifyAdmins(
      req,
      "Task Work Submitted",
      `Employee submitted work for "${task.title}".`,
      "task_work_submitted"
    );

    return res.status(200).json({
      success: true,
      message: "Work submitted successfully",
      task,
    });
  } catch (error) {
    console.log("Submit Task Work Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const completeTask = async (req, res) => {
  try {
    const { taskId } = req.params;

    if (!mongoose.isValidObjectId(taskId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Task ID",
      });
    }

    const task = await taskModel.findOne({
      _id: taskId,
      assignedEmployee: req.employeeId,
    });

    if (!task) {
      return res.status(404).json({
        success: false,
        message: "Task not found or access denied",
      });
    }

    if (task.status === "Completed") {
      return res.status(400).json({
        success: false,
        message: "Task is already completed",
      });
    }

    if (
      !task.workDescription?.trim() &&
      !task.workAttachment?.url
    ) {
      return res.status(400).json({
        success: false,
        message: "Submit work description or attachment first",
      });
    }
    task.status = "Completed";
    task.progress = 100;
    task.completedAt = new Date();
    if (!task.startedAt) {
      task.startedAt = new Date();
    }
    await task.save();
    await notifyAdmins(
      req,
      "Task Completed",
      `Employee has completed the task "${task.title}".`,
      "task_completed"
    );

    return res.status(200).json({
      success: true,
      message: "Task marked as completed successfully",
      task,
    });
  } catch (error) {
    console.log("Complete Task Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

export const addTaskComment = async (req, res) => {
  try {
    const { taskId } = req.params;
    const { message } = req.body;

    if (!mongoose.isValidObjectId(taskId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Task ID",
      });
    }

    if (!message?.trim()) {
      return res.status(400).json({
        success: false,
        message: "Comment message is required",
      });
    }
    const task = await taskModel.findOne({
      _id: taskId,
      assignedEmployee: req.employeeId,
    });
    if (!task) {
      return res.status(404).json({
        success: false,
        message: "Task not found or access denied",
      });
    }
    task.comments.push({
      user: req.employeeId,
      role: "employee",
      message: message.trim(),
    });
    await task.save();
    await notifyAdmins(
      req,
      "New Task Comment",
      `Employee added a comment on "${task.title}".`,
      "task_comment"
    );
    return res.status(201).json({
      success: true,
      message: "Comment added successfully",
      comments: task.comments,
    });
  } catch (error) {
    console.log("Add Task Comment Error:", error);
    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

export const getMySalaryDetails = async (req, res) => {
  try {
    const employee = await employeeModel
      .findById(req.employeeId)
      .select("fullName employeeId email department designation basicSalary");

    if (!employee) {
      return res.status(404).json({
        success: false,
        message: "Employee not found",
      });
    }

    const latestPayroll = await payrollModel
      .findOne({ employee: req.employeeId })
      .sort({ year: -1, month: -1 });

    return res.status(200).json({
      success: true,
      employee,
      salary: latestPayroll
        ? {
            basicSalary: latestPayroll.basicSalary,
            allowances: latestPayroll.allowances,
            bonus: latestPayroll.bonus,
            deductions: latestPayroll.deductions,
            netSalary: latestPayroll.netSalary,
            month: latestPayroll.month,
            year: latestPayroll.year,
          }
        : {
            basicSalary: employee.basicSalary || 0,
            allowances: 0,
            bonus: 0,
            deductions: 0,
            netSalary: employee.basicSalary || 0,
            month: null,
            year: null,
          },
    });
  } catch (error) {
    console.log("Get My Salary Details Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const getMyPayrollHistory = async (req, res) => {
  try {
    const payrolls = await payrollModel
      .find({ employee: req.employeeId })
      .sort({ year: -1, month: -1 })
      .select(
        "month year basicSalary allowances bonus deductions netSalary payslipGenerated generatedAt createdAt"
      );

    return res.status(200).json({
      success: true,
      totalRecords: payrolls.length,
      payrolls,
    });
  } catch (error) {
    console.log("Get My Payroll History Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const getMyPayrollById = async (req, res) => {
  try {
    const { payrollId } = req.params;

    if (!mongoose.isValidObjectId(payrollId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Payroll ID",
      });
    }

    const payroll = await payrollModel.findOne({
      _id: payrollId,
      employee: req.employeeId,
    });

    if (!payroll) {
      return res.status(404).json({
        success: false,
        message: "Payroll record not found or access denied",
      });
    }

    return res.status(200).json({
      success: true,
      payroll,
    });
  } catch (error) {
    console.log("Get My Payroll Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const downloadMyPayslip = async (req, res) => {
  try {
    const { payrollId } = req.params;
    if (!mongoose.isValidObjectId(payrollId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Payroll ID",
      });
    }
    const payroll = await payrollModel.findOne({
      _id: payrollId,
      employee: req.employeeId,
    });
    if (!payroll) {
      return res.status(404).json({
        success: false,
        message: "Payroll record not found or access denied",
      });
    }
    const employee = await employeeModel.findById(req.employeeId);
    if (!employee) {
      return res.status(404).json({
        success: false,
        message: "Employee not found",
      });
    }
    const pdfBuffer = await generatePayslipPDF(payroll, employee);
    payroll.payslipGenerated = true;
    payroll.generatedAt = new Date();
    await payroll.save();
    const monthName = new Date(
      payroll.year,
      payroll.month - 1
    ).toLocaleString("en-IN", { month: "long" });
    const fileName = `Payslip_${employee.employeeId}_${monthName}_${payroll.year}.pdf`;
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader(
      "Content-Disposition",
      `attachment; filename="${fileName}"`
    );
    res.setHeader("Content-Length", pdfBuffer.length);
    return res.status(200).send(pdfBuffer);
  } catch (error) {
    console.log("Download My Payslip Error:", error);
    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

export const getMyAnnouncements = async (req, res) => {
  try {
    const { category, search, readStatus } = req.query;

    if (!req.employeeId) {
      return res.status(401).json({
        success: false,
        message: "Employee authentication failed",
      });
    }

    const filter = getAnnouncementVisibilityFilter();

    if (category) {
      filter.category = category;
    }

    if (search?.trim()) {
      filter.$and.push({
        $or: [
          {
            title: {
              $regex: search.trim(),
              $options: "i",
            },
          },
          {
            description: {
              $regex: search.trim(),
              $options: "i",
            },
          },
        ],
      });
    }

    const announcements = await announcementModel
      .find(filter)
      .sort({
        publishedAt: -1,
        createdAt: -1,
      });

    const announcementIds = announcements.map(
      (item) => item._id
    );

    const readRecords = await announcementReadModel.find({
      employee: req.employeeId,
      announcement: {
        $in: announcementIds,
      },
    });

    const readMap = new Map(
      readRecords.map((record) => [
        record.announcement.toString(),
        record,
      ])
    );

    let result = announcements.map((announcement) => {
      const record = readMap.get(
        announcement._id.toString()
      );

      return {
        ...announcement.toObject(),
        isRead: record?.isRead || false,
        readAt: record?.readAt || null,
      };
    });

    if (readStatus === "read") {
      result = result.filter((item) => item.isRead);
    }

    if (readStatus === "unread") {
      result = result.filter((item) => !item.isRead);
    }

    return res.status(200).json({
      success: true,
      total: result.length,
      announcements: result,
    });

  } catch (error) {
    console.error(
      "Get My Announcements Error:",
      error
    );

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};
// --------------------------------------------------
// GET SINGLE ANNOUNCEMENT
// --------------------------------------------------

export const getMyAnnouncementById = async (req, res) => {
  try {
    const announcement = await announcementModel.findOne({
      _id: req.params.id,
      ...getAnnouncementVisibilityFilter(),
    });

    if (!announcement) {
      return res.status(404).json({
        success: false,
        message: "Announcement not found or not available",
      });
    }

    const readRecord = await announcementReadModel.findOne({
      announcement: announcement._id,
      employee: req.employeeId,
    });

    return res.status(200).json({
      success: true,
      announcement: {
        ...announcement.toObject(),
        isRead: readRecord?.isRead || false,
        readAt: readRecord?.readAt || null,
      },
    });
  } catch (error) {
    console.error("Get My Announcement Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

// --------------------------------------------------
// MARK ANNOUNCEMENT AS READ
// --------------------------------------------------

export const markAnnouncementAsRead = async (req, res) => {
  try {
    const announcement = await announcementModel.findOne({
      _id: req.params.id,
      ...getAnnouncementVisibilityFilter(),
    });

    if (!announcement) {
      return res.status(404).json({
        success: false,
        message: "Announcement not found or not available",
      });
    }

    const readRecord = await announcementReadModel.findOneAndUpdate(
      {
        announcement: announcement._id,
        employee: req.employeeId,
      },
      {
        $set: {
          isRead: true,
          readAt: new Date(),
        },
      },
      {
        upsert: true,
        new: true,
        runValidators: true,
        setDefaultsOnInsert: true,
      }
    );

    return res.status(200).json({
      success: true,
      message: "Announcement marked as read",
      readRecord,
    });
  } catch (error) {
    console.error("Mark Announcement Read Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

// --------------------------------------------------
// MARK ANNOUNCEMENT AS UNREAD
// --------------------------------------------------

export const markAnnouncementAsUnread = async (req, res) => {
  try {
    const announcement = await announcementModel.findOne({
      _id: req.params.id,
      ...getAnnouncementVisibilityFilter(),
    });

    if (!announcement) {
      return res.status(404).json({
        success: false,
        message: "Announcement not found or not available",
      });
    }

    const readRecord = await announcementReadModel.findOneAndUpdate(
      {
        announcement: announcement._id,
        employee: req.employeeId,
      },
      {
        $set: {
          isRead: false,
          readAt: null,
        },
      },
      {
        upsert: true,
        new: true,
        runValidators: true,
        setDefaultsOnInsert: true,
      }
    );

    return res.status(200).json({
      success: true,
      message: "Announcement marked as unread",
      readRecord,
    });
  } catch (error) {
    console.error("Mark Announcement Unread Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

// --------------------------------------------------
// GET MY ANNOUNCEMENT SUMMARY
// --------------------------------------------------

export const getMyAnnouncementSummary = async (req, res) => {
  try {
    const announcements = await announcementModel
      .find(getAnnouncementVisibilityFilter())
      .select("_id");

    const announcementIds = announcements.map(
      (item) => item._id
    );

    const [total, read] = await Promise.all([
      Promise.resolve(announcementIds.length),

      announcementReadModel.countDocuments({
        employee: req.employeeId,
        announcement: { $in: announcementIds },
        isRead: true,
      }),
    ]);

    return res.status(200).json({
      success: true,
      total,
      read,
      unread: total - read,
    });
  } catch (error) {
    console.error("Get Announcement Summary Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

export const getEmployeeDashboard = async (req, res) => {
  try {
    const employeeId = req.employeeId;

    const today = getIndiaDate();

    const currentDate = new Date();

    const currentMonth = currentDate.getMonth() + 1;
    const currentYear = currentDate.getFullYear();

    const [
      todayAttendance,
      monthlyAttendance,

      myLeaves,
      leaveBalance,

      myTasks,

      latestPayroll,
      payrollHistory,

      announcements,
    ] = await Promise.all([

   
      attendanceModel.findOne({
        employee: employeeId,
        date: today,
      }),

      attendanceModel.find({
        employee: employeeId,
        date: {
          $regex: `^${currentYear}-${String(currentMonth).padStart(2, "0")}`,
        },
      }),

      leaveModel.find({
        employee: employeeId,
      }).sort({ createdAt: -1 }).limit(5),

  
      leaveBalanceModel.findOne({
        employee: employeeId,
      }),


      taskModel.find({
        employee: employeeId,
      }).sort({ createdAt: -1 }).limit(5),


      payrollModel.findOne({
        employee: employeeId,
      }).sort({
        year: -1,
        month: -1,
      }),

      payrollModel.find({
        employee: employeeId,
      }).sort({
        year: -1,
        month: -1,
      }).limit(5),
      announcementModel.find({
        status: "Published",
        $and: [
          {
            $or: [
              { publishAt: null },
              { publishAt: { $lte: currentDate } },
            ],
          },
          {
            $or: [
              { expiresAt: null },
              { expiresAt: { $gte: currentDate } },
            ],
          },
        ],
      }).sort({
        publishedAt: -1,
      }).limit(10),
    ]);

    const attendanceSummary = {
      present: monthlyAttendance.filter(
        (item) => item.status === "Present"
      ).length,

      late: monthlyAttendance.filter(
        (item) => item.status === "Late"
      ).length,

      halfDay: monthlyAttendance.filter(
        (item) => item.status === "Half-Day"
      ).length,

      absent: monthlyAttendance.filter(
        (item) => item.status === "Absent"
      ).length,
    };

    const leaveSummary = {
      pending: myLeaves.filter(
        (item) => item.status === "Pending"
      ).length,

      approved: myLeaves.filter(
        (item) => item.status === "Approved"
      ).length,

      rejected: myLeaves.filter(
        (item) => item.status === "Rejected"
      ).length,
    };
    const allTaskCounts = await taskModel.aggregate([
      {
        $match: {
          employee: req.employee._id,
        },
      },
      {
        $group: {
          _id: "$status",
          count: { $sum: 1 },
        },
      },
    ]);

    const taskSummary = {
      pending: 0,
      inProgress: 0,
      completed: 0,
    };

    allTaskCounts.forEach((item) => {
      if (item._id === "Pending") {
        taskSummary.pending = item.count;
      }

      if (item._id === "In Progress") {
        taskSummary.inProgress = item.count;
      }

      if (item._id === "Completed") {
        taskSummary.completed = item.count;
      }
    });
    const announcementIds = announcements.map(
      (item) => item._id
    );

    const readRecords = await announcementReadModel.find({
      employee: employeeId,
      announcement: { $in: announcementIds },
      isRead: true,
    }).select("announcement");

    const readIds = new Set(
      readRecords.map(
        (item) => item.announcement.toString()
      )
    );
    const announcementList = announcements.map((item) => ({
      ...item.toObject(),
      isRead: readIds.has(item._id.toString()),
    }));

    const readCount = readRecords.length;
    const unreadCount = announcements.length - readCount;
    return res.status(200).json({
      success: true,
      message: "Employee dashboard data fetched successfully",

      dashboard: {
        attendance: {
          today: todayAttendance,
          monthly: attendanceSummary,
        },

        leaves: {
          summary: leaveSummary,
          balance: leaveBalance,
          recent: myLeaves,
        },

        tasks: {
          summary: taskSummary,
          recent: myTasks,
        },

        payroll: {
          latest: latestPayroll,
          history: payrollHistory,
        },

        announcements: {
          total: announcements.length,
          read: readCount,
          unread: unreadCount,
          recent: announcementList,
        },
      },
    });

  } catch (error) {
    console.error("Employee Dashboard Error:", error);
    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};