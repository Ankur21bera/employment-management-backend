import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import crypto from "crypto";
import validator from "validator";
import managerModel from "../models/Manager.js";
import passwordResetOtpModel from "../models/passwordResetOtp.js";
import { sendOtpEmail } from "../config/Sendemail.js";
import counterModel from "../models/Counter.js";
import { v2 as cloudinary } from "cloudinary";
import mongoose from "mongoose";
import employeeModel from "../models/Employee.js";
import attendanceModel from "../models/Attendance.js";
import leaveBalanceModel from "../models/Leavebalance.js";
import leaveModel from "../models/Leave.js";
import { sendLeaveNotification } from "../config/leaveNotification.js";
import { uploadBufferToCloudinary } from "../config/cloudinary.js";
import taskModel from "../models/Task.js";
import { sendTaskNotification } from "../config/taskNotification.js";
import { generatePayslipPDF } from "../config/generatePayslip.js";
import payrollModel from "../models/Payroll.js";
import { sendPayrollNotification } from "../config/Payrollnotification.js";
import announcementReadModel from "../models/Announcementread.js";
import announcementModel from "../models/Announcement.js";
import { getPublishedAt, isAnnouncementVisible } from "../config/announcementHelpers.js";

export const createManager = async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        success: false,
        message: "Email And Password Are Required",
      });
    }

    if (!validator.isEmail(email)) {
      return res.status(400).json({
        success: false,
        message: "Please Enter Valid Email",
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        success: false,
        message: "Password Must Be At Least 8 Characters",
      });
    }

    const existingAdmin = await managerModel.findOne({
      email: email.toLowerCase().trim(),
    });

    if (existingAdmin) {
      return res.status(409).json({
        success: false,
        message: "Admin Account Already Exists",
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const admin = await managerModel.create({
      email: email.toLowerCase().trim(),
      password: hashedPassword,
    });

    return res.status(201).json({
      success: true,
      message: "Admin Account Created Successfully",
      admin: {
        _id: admin._id,
        email: admin.email,
      },
    });

  } catch (error) {
    console.log("Create Manager Error:", error);

    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};


export const loginAdmin = async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({
        success: false,
        message: "Email And Password Are Required",
      });
    }
    const normalizedEmail = email.trim().toLowerCase();
    const admin = await managerModel.findOne({email: normalizedEmail}).select("+password");
    if (!admin) {
      return res.status(401).json({
        success: false,
        message: "Invalid Email Or Password",
      });
    }
    const isPasswordMatch = await bcrypt.compare(
      password,
      admin.password
    );
    if (!isPasswordMatch) {
      return res.status(401).json({
        success: false,
        message: "Invalid Email Or Password",
      });
    }
    const token = jwt.sign({id:admin._id,role: "admin"},process.env.JWT_SECRET,{expiresIn: "7d"});
    return res.status(200).json({
      success: true,
      message: "Admin Login Successfully",
      token,
      admin: {
        _id: admin._id,
        email: admin.email,
      },
    });

  } catch (error) {
    console.log("Admin Login Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};


export const forgotPassword = async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) {
      return res.status(400).json({
        success: false,
        message: "Email Is Required",
      });
    }
    if (!validator.isEmail(email)) {
      return res.status(400).json({
        success: false,
        message: "Please Enter Valid Email",
      });
    }
    const normalizedEmail = email.trim().toLowerCase();
    const admin = await managerModel.findOne({
      email: normalizedEmail,
    });
    if (!admin) {
      return res.status(200).json({
        success: true,
        message: "If Account Exists, OTP Will Be Sent",
      });
    }
    const otp = crypto.randomInt(100000, 1000000).toString();
    const otpHash = await bcrypt.hash(otp, 10);
    const expiresAt = new Date(Date.now() + 60 * 1000);
    await passwordResetOtpModel.findOneAndUpdate({ email: normalizedEmail },{
        email: normalizedEmail,
        otpHash,
        expiresAt,
        isVerified: false,
        attempts: 0,
        lastSentAt: new Date(),
      },
      {
        upsert: true,
        new: true,
        runValidators: true,
      }
    );

    await sendOtpEmail(normalizedEmail, otp);
    return res.status(200).json({
      success: true,
      message: "OTP Sent Successfully To Your Email",
    });

  } catch (error) {
    console.log("Forgot Password Error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed To Send OTP",
    });
  }
};

export const verifyOtp = async (req, res) => {
  try {
    const { email, otp } = req.body;

    if (!email || !otp) {
      return res.status(400).json({
        success: false,
        message: "Email And OTP Are Required",
      });
    }

    if (!/^\d{6}$/.test(String(otp))) {
      return res.status(400).json({
        success: false,
        message: "OTP Must Be 6 Digits",
      });
    }

    const normalizedEmail = email.trim().toLowerCase();

    const otpRecord = await passwordResetOtpModel.findOne({
      email: normalizedEmail,
    });

    if (!otpRecord) {
      return res.status(400).json({
        success: false,
        message: "OTP Not Found. Please Request New OTP",
      });
    }

    if (otpRecord.expiresAt.getTime() <= Date.now()) {
      await passwordResetOtpModel.deleteOne({
        _id: otpRecord._id,
      });

      return res.status(400).json({
        success: false,
        message: "OTP Expired. Please Request New OTP",
      });
    }

    if (otpRecord.isVerified) {
      return res.status(400).json({
        success: false,
        message: "OTP Already Verified",
      });
    }

    if (otpRecord.attempts >= 5) {
      await passwordResetOtpModel.deleteOne({
        _id: otpRecord._id,
      });

      return res.status(429).json({
        success: false,
        message: "Too Many Attempts. Request New OTP",
      });
    }

    const isOtpMatch = await bcrypt.compare(
      String(otp),
      otpRecord.otpHash
    );

    if (!isOtpMatch) {
      otpRecord.attempts += 1;
      await otpRecord.save();

      return res.status(400).json({
        success: false,
        message: "Incorrect OTP",
        remainingAttempts: 5 - otpRecord.attempts,
      });
    }

    otpRecord.isVerified = true;
    await otpRecord.save();

    return res.status(200).json({
      success: true,
      message: "OTP Verified Successfully",
    });

  } catch (error) {
    console.log("Verify OTP Error:", error);

    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const resendOtp = async (req, res) => {
  try {
    const { email } = req.body;

    if (!email) {
      return res.status(400).json({
        success: false,
        message: "Email Is Required",
      });
    }

    if (!validator.isEmail(email)) {
      return res.status(400).json({
        success: false,
        message: "Please Enter Valid Email",
      });
    }

    const normalizedEmail = email.trim().toLowerCase();

    const admin = await managerModel.findOne({
      email: normalizedEmail,
    });

    if (!admin) {
      return res.status(200).json({
        success: true,
        message: "If Account Exists, OTP Will Be Sent",
      });
    }

    const existingOtp = await passwordResetOtpModel.findOne({
      email: normalizedEmail,
    });

    if (
      existingOtp &&
      Date.now() - existingOtp.lastSentAt.getTime() < 30000
    ) {
      return res.status(429).json({
        success: false,
        message: "Please Wait 30 Seconds Before Resending OTP",
      });
    }

    const otp = crypto.randomInt(100000, 1000000).toString();

    const otpHash = await bcrypt.hash(otp, 10);

    const expiresAt = new Date(Date.now() + 60 * 1000);

    await passwordResetOtpModel.findOneAndUpdate(
      { email: normalizedEmail },
      {
        email: normalizedEmail,
        otpHash,
        expiresAt,
        isVerified: false,
        attempts: 0,
        lastSentAt: new Date(),
      },
      {
        upsert: true,
        new: true,
        runValidators: true,
      }
    );

    await sendOtpEmail(normalizedEmail, otp);

    return res.status(200).json({
      success: true,
      message: "New OTP Sent Successfully",
    });

  } catch (error) {
    console.log("Resend OTP Error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed To Resend OTP",
    });
  }
};

export const resetPassword = async (req, res) => {
  try {
    const { email, newPassword, confirmPassword } = req.body;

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

    const normalizedEmail = email.trim().toLowerCase();

    const otpRecord = await passwordResetOtpModel.findOne({
      email: normalizedEmail,
    });

    if (!otpRecord || !otpRecord.isVerified) {
      return res.status(400).json({
        success: false,
        message: "Please Verify OTP First",
      });
    }

    if (otpRecord.expiresAt.getTime() <= Date.now()) {
      await passwordResetOtpModel.deleteOne({
        _id: otpRecord._id,
      });

      return res.status(400).json({
        success: false,
        message: "OTP Verification Expired. Please Start Again",
      });
    }

    const admin = await managerModel.findOne({
      email: normalizedEmail,
    });

    if (!admin) {
      return res.status(404).json({
        success: false,
        message: "Admin Not Found",
      });
    }

    const hashedPassword = await bcrypt.hash(newPassword, 12);

    admin.password = hashedPassword;

    await admin.save();

    await passwordResetOtpModel.deleteOne({
      _id: otpRecord._id,
    });

    return res.status(200).json({
      success: true,
      message: "Password Reset Successfully",
    });

  } catch (error) {
    console.log("Reset Password Error:", error);

    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

const generateEmployeeId = async () => {
  const counter = await counterModel.findOneAndUpdate({name:"employeeId"},{$inc:{sequence:1}},{new: true,upsert: true,setDefaultsOnInsert: true});
  return `WS-EMP-${String(counter.sequence).padStart(4, "0")}`;
};

const uploadToCloudinary = (fileBuffer) => {
    return new Promise((resolve,reject)=>{
        const uploadStream = cloudinary.uploader.upload_stream({folder:"worksphere/employees",resource_type:"image"},(error,result)=>{
            if(error){
                return reject(error)
            }
            resolve(result)
        })
        uploadStream.end(fileBuffer)
    })
}

export const addEmployee = async(req,res) => {
    try {
        const {fullName,email,password,phoneNumber,gender,dateOfBirth,address,department,designation,joiningDate,employmentType,basicSalary,accountStatus} = req.body;
        if(!fullName || !email || !password || !phoneNumber || !gender || !dateOfBirth || !address || !department || !designation || !joiningDate || !employmentType || !basicSalary || !accountStatus){
            return res.status(400).json({success:false,message:"Please Fill All Required Fields"})
        }
        if(!validator.isEmail(email)){
            return res.status(400).json({success:false,message:"Please Enter Valid Email Address"})
        }
        if(password.length < 8){
            return res.status(400).json({success:false,message:"Password Must Be Atleast 8 Characters"})
        }
        if(!mongoose.isValidObjectId(req.adminId)){
            return res.status(401).json({success:false,message:"Invalid Admin"})
        }
        const normalizedEmail = email.toLowerCase().trim();
        const existingEmployee = await employeeModel.findOne({email:normalizedEmail});
        if(existingEmployee){
            return res.status(409).json({success:false,message:"This Employee Is Already Exist"})
        }
        if(!Number.isFinite(Number(basicSalary)) || Number(basicSalary) < 0){
            return res.status(400).json({success:false,message:"Please Enter Employee Basic Salary"})
        }
        let uploadedImage = {url:"",public_id:""};
        if(req.file){
            const result = await uploadToCloudinary(req.file.buffer);
            uploadedImage = {url:result.secure_url,public_id:result.public_id}
        }
        const hashedPassword = await bcrypt.hash(password,10);
        const employeeId = await generateEmployeeId();
        const employee = await employeeModel.create({
            fullName:fullName.trim(),
            email:normalizedEmail,
            password:hashedPassword,
            phoneNumber,
            profilePicture:uploadedImage,
            gender,
            dateOfBirth,
            address,employeeId,department,designation,joiningDate,employmentType,
            basicSalary:Number(basicSalary),
            accountStatus:accountStatus || "Active"
        });
        return res.status(201).json({success:true,message:"Employee Added Successfully",employee:{
        _id: employee._id,
        fullName: employee.fullName,
        email: employee.email,
        phoneNumber: employee.phoneNumber,
        profilePicture: employee.profilePicture,
        gender: employee.gender,
        dateOfBirth: employee.dateOfBirth,
        address: employee.address,
        employeeId: employee.employeeId,
        department: employee.department,
        designation: employee.designation,
        joiningDate: employee.joiningDate,
        employmentType: employee.employmentType,
        basicSalary: employee.basicSalary,
        accountStatus: employee.accountStatus
    }})
    } catch (error) {
        console.log(error);
        return res.status(500).json({success:false,message:"Something Went Wrong"})
    }
}

export const getAllEmployees = async (req, res) => {
  try {
    const {search,department,designation,status} = req.query;
    const query = {};
    if (search) {
      const searchRegex = new RegExp(search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),"i");
      query.$or = [
        { fullName: searchRegex },
        { email: searchRegex },
        { employeeId: searchRegex },
        { phoneNumber: searchRegex },
      ];
    }
    if (department) {
      query.department = department;
    }
    if (designation) {
      query.designation = designation;
    }
    if (status) {
      query.accountStatus = status;
    }
    const employees = await employeeModel.find(query).select("-password").sort({ createdAt: -1 });
    return res.status(200).json({
      success: true,
      totalEmployees: employees.length,
      employees,
    });
  } catch (error) {
    console.log("Get All Employees Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const getEmployeeId = async(req,res) => {
    try {
        const {id} = req.params;
        if(!mongoose.isValidObjectId(id)){
            return res.status(400).json({success:false,message:"Invalid Employee Id"})
        }
        const employee = await employeeModel.findById(id).select("-password");
        if(!employee){
            return res.status(404).json({success:false,message:"Employment Not Found"})
        }
        return res.status(200).json({success:true,employee});
    } catch (error) {
        console.log(error);
        return res.status(500).json({success:false,message:"Something Went Wrong"})
    }
}


export const updateEmployee = async (req, res) => {
  try {
    const { id } = req.params;

    const employee = await employeeModel.findById(id).select("+password");

    if (!employee) {
      return res.status(404).json({
        success: false,
        message: "Employee Not Found",
      });
    }

    const {
      fullName,
      email,
      password,
      phoneNumber,
      gender,
      dateOfBirth,
      address,
      department,
      designation,
      joiningDate,
      employmentType,
      basicSalary,
      accountStatus,
    } = req.body || {};

    // Update all fields when provided
    if (fullName !== undefined) employee.fullName = fullName;
    
    if (email !== undefined) {
      if (!validator.isEmail(email)) {
        return res.status(400).json({
          success: false,
          message: "Please Enter Valid Email",
        });
      }

      const existingEmployee = await employeeModel.findOne({
        email: email.toLowerCase().trim(),
        _id: { $ne: id },
      });

      if (existingEmployee) {
        return res.status(409).json({
          success: false,
          message: "Email Already Exists",
        });
      }

      employee.email = email;
    }

    if (password !== undefined && password.trim() !== "") {
      if (password.length < 8) {
        return res.status(400).json({
          success: false,
          message: "Password Must Be At Least 8 Characters",
        });
      }

      employee.password = await bcrypt.hash(password, 10);
    }

    if (phoneNumber !== undefined) employee.phoneNumber = phoneNumber;
    if (gender !== undefined) employee.gender = gender;
    if (dateOfBirth !== undefined) employee.dateOfBirth = dateOfBirth;
    if (address !== undefined) employee.address = address;
    if (department !== undefined) employee.department = department;
    if (designation !== undefined) employee.designation = designation;
    if (joiningDate !== undefined) employee.joiningDate = joiningDate;
    if (employmentType !== undefined) employee.employmentType = employmentType;

    if (basicSalary !== undefined) {
      if (basicSalary === "" || !Number.isFinite(Number(basicSalary)) || Number(basicSalary) < 0) {
        return res.status(400).json({
          success: false,
          message: "Please Enter Valid Basic Salary",
        });
      }

      employee.basicSalary = Number(basicSalary);
    }

    if (accountStatus !== undefined) {
      if (!["Active", "Inactive"].includes(accountStatus)) {
        return res.status(400).json({
          success: false,
          message: "Invalid Account Status",
        });
      }

      employee.accountStatus = accountStatus;
    }

    // Update profile picture if a new image is uploaded
    if (req.file) {
      const uploadedImage = await uploadToCloudinary(req.file.buffer);

      if (employee.profilePicture?.public_id) {
        await cloudinary.uploader.destroy(
          employee.profilePicture.public_id
        );
      }

      employee.profilePicture = {
        url: uploadedImage.secure_url,
        public_id: uploadedImage.public_id,
      };
    }

    await employee.save();

    const updatedEmployee = employee.toObject();
    delete updatedEmployee.password;

    return res.status(200).json({
      success: true,
      message: "Employee Updated Successfully",
      employee: updatedEmployee,
    });
  } catch (error) {
    console.log("Update Employee Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message || "Internal Server Error",
    });
  }
};


export const deleteEmployee = async(req,res) => {
    try {
        const {id} = req.params;
        if(!mongoose.isValidObjectId(id)){
            return res.status(400).json({success:false,message:"Invalid Employee Id"})
        }
        const employee = await employeeModel.findById(id);
        if(!employee){
            return res.status(404).json({success:false,message:"Employee Not Found"})
        }
        const publicId = employee.profilePicture?.public_id;
        await employeeModel.findByIdAndDelete(id);
        if(publicId){
            try {
                await cloudinary.uploader.destroy(publicId)
            } catch (imageError) {
                console.log("Failed To Destroy")
            }
        }
        return res.status(200).json({success:true,message:"Employee Deleted Successfully"})
    } catch (error) {
       console.log(error);
       return res.status(500).json({success:false,message:"Something Went Wrong"})
    }
}

export const updateEmployeeStatus = async (req, res) => {
  try {
    const { id } = req.params;
    const { accountStatus } = req.body;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Employee ID",
      });
    }
    if (!["Active", "Inactive"].includes(accountStatus)) {
      return res.status(400).json({
        success: false,
        message: "Status Must Be Active Or Inactive",
      });
   }
    const employee = await employeeModel.findByIdAndUpdate(id,{ accountStatus },{ new: true, runValidators: true }).select("-password");
    if (!employee) {
      return res.status(404).json({
        success: false,
        message: "Employee Not Found",
      });
    }
    return res.status(200).json({
      success: true,
      message: `Employee ${accountStatus} Successfully`,
      employee,
    });
  } catch (error) {
    console.log("Update Employee Status Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

const getIndiaDate = () => {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).formatToParts(new Date());
  const values = {};
  parts.forEach((part) => {values[part.type] = part.value});
  return `${values.year}-${values.month}-${values.day}`;
};

const isValidMonth = (month) => {
  return /^\d{4}-(0[1-9]|1[0-2])$/.test(month);
};

export const getTodayAttendance = async (req, res) => {
  try {
    const today = getIndiaDate();

    const employees = await employeeModel
      .find({ accountStatus: "Active" })
      .select("-password");

    const attendanceRecords = await attendanceModel
      .find({ date: today })
      .populate("employee", "fullName email employeeId department designation profilePicture");

    const attendanceMap = new Map(
      attendanceRecords.map((record) => [
        String(record.employee?._id),
        record,
      ])
    );

    const presentEmployees = [];
    const lateEmployees = [];
    const halfDayEmployees = [];
    const absentEmployees = [];
    const notCheckedInEmployees = [];

    employees.forEach((employee) => {
      const record = attendanceMap.get(String(employee._id));

      const employeeData = {
        _id: employee._id,
        fullName: employee.fullName,
        email: employee.email,
        employeeId: employee.employeeId,
        department: employee.department,
        designation: employee.designation,
        profilePicture: employee.profilePicture,
      };

      if (!record) {
        notCheckedInEmployees.push(employeeData);
        return;
      }

      const data = {
        ...employeeData,
        attendanceId: record._id,
        checkIn: record.checkIn,
        checkOut: record.checkOut,
        workingHours: record.workingHours,
        status: record.status,
        remarks: record.remarks,
      };

      if (record.status === "Present") {
        presentEmployees.push(data);
      } else if (record.status === "Late") {
        lateEmployees.push(data);
      } else if (record.status === "Half-Day") {
        halfDayEmployees.push(data);
      } else if (record.status === "Absent") {
        absentEmployees.push(data);
      }
    });

    return res.status(200).json({
      success: true,
      message: "Today's Attendance Fetched Successfully",

      date: today,

      summary: {
        totalEmployees: employees.length,
        present: presentEmployees.length,
        late: lateEmployees.length,
        halfDay: halfDayEmployees.length,
        absent: absentEmployees.length,
        notCheckedIn: notCheckedInEmployees.length,
      },

      employees: {
        presentEmployees,
        lateEmployees,
        halfDayEmployees,
        absentEmployees,
        notCheckedInEmployees,
      },
    });

  } catch (error) {
    console.log("Get Today Attendance Error:", error);

    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};


export const getMonthlyAttendance = async (req, res) => {
  try {
    const { month, employeeId } = req.query;
    if (!month || !isValidMonth(month)) {
      return res.status(400).json({
        success: false,
        message: "Please Provide Month In YYYY-MM Format",
      });
    }
    const [year, monthNumber] = month.split("-").map(Number);
    const lastDay = new Date(Date.UTC(year, monthNumber, 0)).getUTCDate();
    const startDate = `${month}-01`;
    const endDate = `${month}-${String(lastDay).padStart(2, "0")}`;
    const filter = {date: {
        $gte: startDate,
        $lte: endDate,
      },
    };

    if (employeeId) {
      if (!/^[0-9a-fA-F]{24}$/.test(employeeId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid Employee ID",
        });
      }
      filter.employee = employeeId;
    }
    const attendance = await attendanceModel.find(filter).populate("employee","fullName email employeeId department designation profilePicture").sort({ date: 1 });
    const summary = {
      totalRecords: attendance.length,
      present: 0,
      late: 0,
      halfDay: 0,
      absent: 0,
      totalWorkingHours: 0,
    };

    attendance.forEach((record) => {
      if (record.status === "Present") summary.present++;
      if (record.status === "Late") summary.late++;
      if (record.status === "Half-Day") summary.halfDay++;
      if (record.status === "Absent") summary.absent++;
      summary.totalWorkingHours += record.workingHours || 0;
    });
    summary.totalWorkingHours = Number(summary.totalWorkingHours.toFixed(2));
    return res.status(200).json({
      success: true,
      message: "Monthly Attendance Fetched Successfully",
      month,
      summary,
      attendance,
    });
  } catch (error) {
    console.log("Get Monthly Attendance Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const getIndividualEmployeeAttendance = async (req, res) => {
  try {
    const { employeeId } = req.params;
    const { month } = req.query;
    if (!/^[0-9a-fA-F]{24}$/.test(employeeId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Employee ID",
      });
    }
    if (!month || !isValidMonth(month)) {
      return res.status(400).json({
        success: false,
        message: "Please Provide Month In YYYY-MM Format",
      });
    }
    const employee = await employeeModel.findById(employeeId).select("-password");
    if (!employee) {
      return res.status(404).json({
        success: false,
        message: "Employee Not Found",
      });
    }
    const [year, monthNumber] = month.split("-").map(Number);
    const lastDay = new Date(Date.UTC(year, monthNumber, 0)).getUTCDate();
    const startDate = `${month}-01`;
    const monthEnd = `${month}-${String(lastDay).padStart(2, "0")}`;
    const today = getIndiaDate();
    const endDate = monthEnd < today ? monthEnd : today;
    const records = await attendanceModel
      .find({
        employee: employeeId,
        date: {
          $gte: startDate,
          $lte: endDate,
        },
      })
      .sort({ date: 1 });
    const attendanceMap = new Map(records.map((record) => [record.date, record]));
    const calendar = [];
    let presentDays = 0;
    let absentDays = 0;
    let lateDays = 0;
    let halfDays = 0;
    let totalWorkingHours = 0;
    const joiningDateKey = new Intl.DateTimeFormat("en-CA", {timeZone: "Asia/Kolkata"}).format(new Date(employee.joiningDate));
    for (let day = 1; day <= lastDay; day++) {
      const date = `${month}-${String(day).padStart(2, "0")}`;
      if (date > endDate) break;
      const weekday = new Date(Date.UTC(year, monthNumber - 1, day)).getUTCDay();
      if (weekday === 0 || date < joiningDateKey) continue;
      const record = attendanceMap.get(date);
      const status = record?.status || "Absent";
      if (status === "Present") presentDays++;
      if (status === "Late") lateDays++;
      if (status === "Half-Day") halfDays++;
      if (status === "Absent") absentDays++;
      totalWorkingHours += record?.workingHours || 0;
      calendar.push({
        date,
        status,
        checkIn: record?.checkIn || null,
        checkOut: record?.checkOut || null,
        workingHours: record?.workingHours || 0,
        remarks: record?.remarks || "",
      });
    }
    return res.status(200).json({
      success: true,
      message: "Individual Employee Attendance Fetched Successfully",
      employee,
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
    console.log("Individual Attendance Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const markEmployeeAbsent = async (req, res) => {
  try {
    const { employeeId, date, remarks } = req.body || {};
    if (!employeeId || !date) {
      return res.status(400).json({
        success: false,
        message: "Employee ID And Date Are Required",
      });
    }
    if (!/^[0-9a-fA-F]{24}$/.test(employeeId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Employee ID",
      });
    }
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
      return res.status(400).json({
        success: false,
        message: "Date Must Be In YYYY-MM-DD Format",
      });
    }
    const parsedDate = new Date(`${date}T00:00:00.000Z`);
    if (Number.isNaN(parsedDate.getTime()) || parsedDate.toISOString().slice(0, 10) !== date) {
      return res.status(400).json({
        success: false,
        message: "Invalid Date",
      });
    }
    const employee = await employeeModel.findById(employeeId);
    if (!employee) {
      return res.status(404).json({
        success: false,
        message: "Employee Not Found",
      });
    }
    const joiningDateKey = new Intl.DateTimeFormat("en-CA", {timeZone: "Asia/Kolkata"}).format(new Date(employee.joiningDate));
    if (date < joiningDateKey) {
      return res.status(400).json({
        success: false,
        message: "Cannot Mark Absent Before Employee Joining Date",
      });
    }
    const weekday = new Date(`${date}T00:00:00.000Z`).getUTCDay();
    if (weekday === 0) {
      return res.status(400).json({
        success: false,
        message: "Sunday Is A Weekly Off",
      });
    }
    const existing = await attendanceModel.findOne({
      employee: employeeId,
      date,
    });
    if (existing) {
      return res.status(409).json({
        success: false,
        message: "Attendance Record Already Exists For This Date",
      });
    }
    const attendance = await attendanceModel.create({
      employee: employeeId,
      date,
      status: "Absent",
      remarks: remarks || "Marked absent by Admin",
    });
    return res.status(201).json({
      success: true,
      message: "Employee Marked Absent Successfully",
      attendance,
    });
  } catch (error) {
    console.log("Mark Employee Absent Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const updateAttendanceStatus = async (req, res) => {
  try {
    const { attendanceId } = req.params;
    const { status, remarks } = req.body || {};
    if (!["Present", "Late", "Half-Day", "Absent"].includes(status)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Attendance Status",
      });
    }
    if (!/^[0-9a-fA-F]{24}$/.test(attendanceId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Attendance ID",
      });
    }
    const attendance = await attendanceModel.findById(attendanceId);
    if (!attendance) {
      return res.status(404).json({
        success: false,
        message: "Attendance Record Not Found",
      });
    }
    attendance.status = status;
    if (remarks !== undefined) {attendance.remarks = remarks}
    await attendance.save();
    return res.status(200).json({
      success: true,
      message: "Attendance Status Updated Successfully",
      attendance,
    });
  } catch (error) {
    console.log("Update Attendance Status Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};


export const getAllLeaveRequests = async (req, res) => {
  try {
    const { status, leaveType, employeeId } = req.query;
    const filter = {};
    if (status) {
      if (!["Pending", "Approved", "Rejected", "Cancelled"].includes(status)) {
        return res.status(400).json({
          success: false,
          message: "Invalid Leave Status",
        });
      }
      filter.status = status;
    }
    if (leaveType) {
      if (!["Casual", "Sick", "Paid", "Unpaid"].includes(leaveType)) {
        return res.status(400).json({
          success: false,
          message: "Invalid Leave Type",
        });
      }
      filter.leaveType = leaveType;
    }
    if (employeeId) {
      if (!mongoose.Types.ObjectId.isValid(employeeId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid Employee ID",
        });
      }
      filter.employee = employeeId;
    }
    const leaves = await leaveModel.find(filter).populate("employee","fullName email employeeId department designation profilePicture").populate("reviewedBy", "email").populate("cancellationReviewedBy", "email").sort({ createdAt:-1});
    return res.status(200).json({
      success: true,
      totalRequests: leaves.length,
      leaves,
    });
  } catch (error) {
    console.log("Get All Leave Requests Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const reviewLeaveRequest = async (req, res) => {
  try {
    const { status, adminRemarks = "" } = req.body;
    const { leaveId } = req.params;
    if (!mongoose.Types.ObjectId.isValid(leaveId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Leave ID",
      });
    }
    if (!["Approved", "Rejected"].includes(status)) {
      return res.status(400).json({
        success: false,
        message: "Status Must Be Approved Or Rejected",
      });
    }
    const leave = await leaveModel.findById(leaveId);
    if (!leave) {
      return res.status(404).json({
        success: false,
        message: "Leave Request Not Found",
      });
    }
    if (leave.status !== "Pending") {
      return res.status(400).json({
        success: false,
        message: "Only Pending Leave Requests Can Be Reviewed",
      });
    }
    if (status === "Approved" && leave.leaveType !== "Unpaid") {
      const type = leave.leaveType.toLowerCase();
      const balance = await leaveBalanceModel.findOne({
        employee: leave.employee,
      });
      if (!balance) {
        return res.status(400).json({
          success: false,
          message: "Leave Balance Is Not Configured For This Employee",
        });
      }
      const total = balance[type].total;
      const used = balance[type].used;
      const remaining = total - used;
      if (remaining < leave.totalDays) {
        return res.status(400).json({
          success: false,
          message: `Insufficient ${leave.leaveType} Leave Balance`,
          remaining,
          requested: leave.totalDays,
        });
      }
      balance[type].used += leave.totalDays;
      await balance.save();
    }
    leave.status = status;
    leave.adminRemarks = adminRemarks.trim();
    leave.reviewedBy = req.adminId;
    leave.reviewedAt = new Date();
    await leave.save();
    const employee = await employeeModel.findById(leave.employee);
    await sendLeaveNotification({
      req,
      recipient: employee._id,
      recipientRole: "employee",
      email: employee.email,
      title: `Leave Request ${status}`,
      message: `Your ${leave.leaveType} leave request has been ${status.toLowerCase()}. ${adminRemarks}`,
      type: `LEAVE_${status.toUpperCase()}`,
    });
    return res.status(200).json({
      success: true,
      message: `Leave Request ${status} Successfully`,
      leave,
    });
  } catch (error) {
    console.log("Review Leave Request Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const reviewLeaveCancellation = async (req, res) => {
  try {
    const { status, cancellationRemarks = "" } = req.body;
    const { leaveId } = req.params;
    if (!mongoose.Types.ObjectId.isValid(leaveId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Leave ID",
      });
    }
    if (!["Approved", "Rejected"].includes(status)) {
      return res.status(400).json({
        success: false,
        message: "Status Must Be Approved Or Rejected",
      });
    }
    const leave = await leaveModel.findById(leaveId);
    if (!leave) {
      return res.status(404).json({
        success: false,
        message: "Leave Request Not Found",
      });
    }
    if (
      leave.status !== "Approved" ||
      leave.cancellationStatus !== "Pending"
    ) {
      return res.status(400).json({
        success: false,
        message: "No Pending Cancellation Request Found",
      });
    }
    if (status === "Approved" && leave.leaveType !== "Unpaid") {
      const type = leave.leaveType.toLowerCase();
      const balance = await leaveBalanceModel.findOne({
        employee: leave.employee,
      });
      if (balance) {
        balance[type].used = Math.max(
          0,
          balance[type].used - leave.totalDays
        );
        await balance.save();
      }
      leave.status = "Cancelled";
    }
    leave.cancellationStatus = status;
    leave.cancellationRemarks = cancellationRemarks.trim();
    leave.cancellationReviewedBy = req.adminId;
    leave.cancellationReviewedAt = new Date();
    await leave.save();
    const employee = await employeeModel.findById(leave.employee);
    await sendLeaveNotification({
      req,
      recipient: employee._id,
      recipientRole: "employee",
      email: employee.email,
      title: `Leave Cancellation ${status}`,
      message:
        status === "Approved"
          ? `Your leave cancellation request has been approved. Your leave has been cancelled. ${cancellationRemarks}`
          : `Your leave cancellation request has been rejected. Your approved leave remains unchanged. ${cancellationRemarks}`,
      type: `LEAVE_CANCELLATION_${status.toUpperCase()}`,
    });
    return res.status(200).json({
      success: true,
      message: `Leave Cancellation ${status} Successfully`,
      leave,
    });
  } catch (error) {
    console.log("Review Leave Cancellation Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const updateEmployeeLeaveBalance = async (req, res) => {
  try {
    const { employeeId } = req.params;
    const { casual, sick, paid } = req.body;
    if (!mongoose.Types.ObjectId.isValid(employeeId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Employee ID",
      });
    }

    const employee = await employeeModel.findById(employeeId);

    if (!employee) {
      return res.status(404).json({
        success: false,
        message: "Employee Not Found",
      });
    }

    const updates = { casual, sick, paid };

    for (const [type, value] of Object.entries(updates)) {
      if (value !== undefined) {
        if (
          typeof value !== "number" ||
          !Number.isFinite(value) ||
          value < 0
        ) {
          return res.status(400).json({
            success: false,
            message: `${type} Leave Total Must Be A Valid Non-Negative Number`,
          });
        }

        const currentBalance = await leaveBalanceModel.findOne({
          employee: employeeId,
        });

        if (
          currentBalance &&
          value < (currentBalance[type]?.used || 0)
        ) {
          return res.status(400).json({
            success: false,
            message: `${type} Total Cannot Be Less Than Already Used Leaves`,
          });
        }
      }
    }

    const balance = await leaveBalanceModel.findOneAndUpdate(
      { employee: employeeId },
      {
        $set: {
          ...(casual !== undefined && { "casual.total": casual }),
          ...(sick !== undefined && { "sick.total": sick }),
          ...(paid !== undefined && { "paid.total": paid }),
        },
      },
      {
        new: true,
        upsert: true,
        runValidators: true,
        setDefaultsOnInsert: true,
      }
    );
    return res.status(200).json({
      success: true,
      message: "Employee Leave Balance Updated Successfully",
      balance,
    });
  } catch (error) {
    console.log("Update Employee Leave Balance Error:", error);
    return res.status(500).json({
      success: false,
      message: "Internal Server Error",
    });
  }
};

export const createTask = async (req, res) => {
  try {
    const {
      title,
      description,
      assignedEmployee,
      priority,
      startDate,
      deadline,
    } = req.body;

    if (
      !title?.trim() ||
      !description?.trim() ||
      !assignedEmployee ||
      !startDate ||
      !deadline
    ) {
      return res.status(400).json({
        success: false,
        message: "Please provide all required task details",
      });
    }

    if (!mongoose.isValidObjectId(assignedEmployee)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Employee ID",
      });
    }

    const validPriorities = ["Low", "Medium", "High", "Urgent"];

    if (priority && !validPriorities.includes(priority)) {
      return res.status(400).json({
        success: false,
        message: "Invalid task priority",
      });
    }

    const employee = await employeeModel.findById(assignedEmployee);

    if (!employee || employee.accountStatus !== "Active") {
      return res.status(404).json({
        success: false,
        message: "Active employee not found",
      });
    }

    const start = new Date(startDate);
    const end = new Date(deadline);

    if (
      Number.isNaN(start.getTime()) ||
      Number.isNaN(end.getTime()) ||
      end < start
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid start date or deadline",
      });
    }

    let attachment = {
      url: "",
      public_id: "",
      originalName: "",
    };

    if (req.file) {
      const uploadedFile = await uploadBufferToCloudinary(
        req.file.buffer,
        "worksphere/tasks"
      );

      attachment = {
        url: uploadedFile.secure_url,
        public_id: uploadedFile.public_id,
        originalName: req.file.originalname,
      };
    }

    const task = await taskModel.create({
      title: title.trim(),
      description: description.trim(),
      assignedEmployee: employee._id,
      assignedBy: req.adminId,
      priority: priority || "Medium",
      startDate: start,
      deadline: end,
      attachment,
    });

    await sendTaskNotification({
      req,
      recipient: employee._id,
      recipientRole: "employee",
      email: employee.email,
      title: "New Task Assigned",
      message: `A new task "${task.title}" has been assigned to you.`,
      type: "task_assigned",
    });

    return res.status(201).json({
      success: true,
      message: "Task assigned successfully",
      task,
    });
  } catch (error) {
    console.log("Create Task Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const getAllTasks = async (req, res) => {
  try {
    const filter = {};

    if (req.query.status) {
      filter.status = req.query.status;
    }

    if (req.query.priority) {
      filter.priority = req.query.priority;
    }

    if (req.query.employeeId) {
      if (!mongoose.isValidObjectId(req.query.employeeId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid Employee ID",
        });
      }

      filter.assignedEmployee = req.query.employeeId;
    }

    const tasks = await taskModel
      .find(filter)
      .populate(
        "assignedEmployee",
        "fullName email employeeId department designation profilePicture"
      )
      .populate("assignedBy", "email")
      .sort({ createdAt: -1 });

    return res.status(200).json({
      success: true,
      totalTasks: tasks.length,
      tasks,
    });
  } catch (error) {
    console.log("Get All Tasks Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const getTaskById = async (req, res) => {
  try {
    const { taskId } = req.params;

    if (!mongoose.isValidObjectId(taskId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Task ID",
      });
    }

    const task = await taskModel
      .findById(taskId)
      .populate(
        "assignedEmployee",
        "fullName email employeeId department designation"
      )
      .populate("assignedBy", "email");

    if (!task) {
      return res.status(404).json({
        success: false,
        message: "Task not found",
      });
    }

    return res.status(200).json({
      success: true,
      task,
    });
  } catch (error) {
    console.log("Get Task Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const updateTask = async (req, res) => {
  try {
    const { taskId } = req.params;

    if (!mongoose.isValidObjectId(taskId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Task ID",
      });
    }

    const task = await taskModel.findById(taskId);

    if (!task) {
      return res.status(404).json({
        success: false,
        message: "Task not found",
      });
    }

    const {
      title,
      description,
      priority,
      startDate,
      deadline,
      assignedEmployee,
      status,
    } = req.body;

    if (title !== undefined) {
      if (!title.trim()) {
        return res.status(400).json({
          success: false,
          message: "Task title cannot be empty",
        });
      }
      task.title = title.trim();
    }

    if (description !== undefined) {
      if (!description.trim()) {
        return res.status(400).json({
          success: false,
          message: "Task description cannot be empty",
        });
      }
      task.description = description.trim();
    }

    if (priority !== undefined) {
      if (!["Low", "Medium", "High", "Urgent"].includes(priority)) {
        return res.status(400).json({
          success: false,
          message: "Invalid task priority",
        });
      }
      task.priority = priority;
    }

    if (startDate !== undefined) {
      task.startDate = new Date(startDate);
    }

    if (deadline !== undefined) {
      task.deadline = new Date(deadline);
    }

    if (
      Number.isNaN(task.startDate.getTime()) ||
      Number.isNaN(task.deadline.getTime()) ||
      task.deadline < task.startDate
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid start date or deadline",
      });
    }

    if (assignedEmployee !== undefined) {
      if (!mongoose.isValidObjectId(assignedEmployee)) {
        return res.status(400).json({
          success: false,
          message: "Invalid Employee ID",
        });
      }
      const employee = await employeeModel.findOne({
        _id: assignedEmployee,
        accountStatus: "Active",
      });
      if (!employee) {
        return res.status(404).json({
          success: false,
          message: "Active employee not found",
        });
      }
      task.assignedEmployee = employee._id;
    }
    if (status !== undefined) {
      if (!["Pending", "In Progress", "Completed"].includes(status)) {
        return res.status(400).json({
          success: false,
          message: "Invalid task status",
        });
      }
      task.status = status;
      if (status === "Completed") {
        task.progress = 100;
        task.completedAt = new Date();
      } else {
        task.completedAt = null;
      }
    }
    if (req.file) {
      const uploadedFile = await uploadBufferToCloudinary(
        req.file.buffer,
        "worksphere/tasks"
      );
      task.attachment = {
        url: uploadedFile.secure_url,
        public_id: uploadedFile.public_id,
        originalName: req.file.originalname,
      };
    }
    await task.save();
    const employee = await employeeModel.findById(task.assignedEmployee);
    if (employee) {
      await sendTaskNotification({
        req,
        recipient: employee._id,
        recipientRole: "employee",
        email: employee.email,
        title: "Task Updated",
        message: `Your task "${task.title}" has been updated by Admin.`,
        type: "task_updated",
      });
    }
    return res.status(200).json({
      success: true,
      message: "Task updated successfully",
      task,
    });
  } catch (error) {
    console.log("Update Task Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const deleteTask = async (req, res) => {
  try {
    const { taskId } = req.params;

    if (!mongoose.isValidObjectId(taskId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Task ID",
      });
    }

    const task = await taskModel.findByIdAndDelete(taskId);

    if (!task) {
      return res.status(404).json({
        success: false,
        message: "Task not found",
      });
    }

    return res.status(200).json({
      success: true,
      message: "Task deleted successfully",
    });
  } catch (error) {
    console.log("Delete Task Error:", error);
    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


const calculateNetSalary = ({
  basicSalary,
  allowances,
  bonus,
  deductions,
}) => {
  return (
    Number(basicSalary) +
    Number(allowances) +
    Number(bonus) -
    Number(deductions)
  );
};

const validateAmounts = (values) => {
  return Object.values(values).every(
    (value) =>
      Number.isFinite(Number(value)) &&
      Number(value) >= 0
  );
};


export const updateEmployeeSalary = async (req, res) => {
  try {
    const { employeeId } = req.params;
    const { basicSalary } = req.body;

    if (!mongoose.isValidObjectId(employeeId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Employee ID",
      });
    }

    if (
      basicSalary === undefined ||
      !Number.isFinite(Number(basicSalary)) ||
      Number(basicSalary) < 0
    ) {
      return res.status(400).json({
        success: false,
        message: "Please provide a valid basic salary",
      });
    }

    const employee = await employeeModel.findByIdAndUpdate(
      employeeId,
      { $set: { basicSalary: Number(basicSalary) } },
      { returnDocument: "after" }
    ).select("-password");

    if (!employee) {
      return res.status(404).json({
        success: false,
        message: "Employee not found",
      });
    }

    return res.status(200).json({
      success: true,
      message: "Employee basic salary updated successfully",
      employee: {
        _id: employee._id,
        fullName: employee.fullName,
        employeeId: employee.employeeId,
        email: employee.email,
        basicSalary: employee.basicSalary,
      },
    });
  } catch (error) {
    console.log("Update Employee Salary Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const createPayroll = async (req, res) => {
  try {
    const {
      employeeId,
      month,
      year,
      basicSalary,
      allowances = 0,
      bonus = 0,
      deductions = 0,
      remarks = "",
    } = req.body;

    if (
      !employeeId ||
      month === undefined ||
      year === undefined
    ) {
      return res.status(400).json({
        success: false,
        message: "Employee ID, month and year are required",
      });
    }

    if (!mongoose.isValidObjectId(employeeId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Employee ID",
      });
    }

    const selectedMonth = Number(month);
    const selectedYear = Number(year);

    if (
      !Number.isInteger(selectedMonth) ||
      selectedMonth < 1 ||
      selectedMonth > 12 ||
      !Number.isInteger(selectedYear) ||
      selectedYear < 2000 ||
      selectedYear > 2100
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid month or year",
      });
    }

    const employee = await employeeModel.findById(employeeId);

    if (!employee) {
      return res.status(404).json({
        success: false,
        message: "Employee not found",
      });
    }

    const finalBasicSalary =
      basicSalary === undefined
        ? Number(employee.basicSalary || 0)
        : Number(basicSalary);

    const amounts = {
      basicSalary: finalBasicSalary,
      allowances: Number(allowances),
      bonus: Number(bonus),
      deductions: Number(deductions),
    };

    if (!validateAmounts(amounts)) {
      return res.status(400).json({
        success: false,
        message: "All salary amounts must be valid non-negative numbers",
      });
    }

    const netSalary = calculateNetSalary(amounts);

    if (netSalary < 0) {
      return res.status(400).json({
        success: false,
        message: "Deductions cannot exceed total earnings",
      });
    }

    const existingPayroll = await payrollModel.findOne({
      employee: employeeId,
      month: selectedMonth,
      year: selectedYear,
    });

    if (existingPayroll) {
      return res.status(409).json({
        success: false,
        message: "Payroll record already exists for this employee and month",
      });
    }

    const payroll = await payrollModel.create({
      employee: employeeId,
      month: selectedMonth,
      year: selectedYear,
      ...amounts,
      netSalary,
      remarks,
      createdBy: req.adminId,
    });

    await sendPayrollNotification({
      req,
      recipient: employee._id,
      email: employee.email,
      title: "Monthly Salary Record Created",
      message: `Your salary record for ${selectedMonth}/${selectedYear} is available.`,
      type: "payroll_created",
    });

    return res.status(201).json({
      success: true,
      message: "Monthly payroll created successfully",
      payroll,
    });
  } catch (error) {
    console.log("Create Payroll Error:", error);

    if (error.code === 11000) {
      return res.status(409).json({
        success: false,
        message: "Payroll record already exists for this employee and month",
      });
    }

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const getAllPayrolls = async (req, res) => {
  try {
    const filter = {};

    if (req.query.employeeId) {
      if (!mongoose.isValidObjectId(req.query.employeeId)) {
        return res.status(400).json({
          success: false,
          message: "Invalid Employee ID",
        });
      }

      filter.employee = req.query.employeeId;
    }

    if (req.query.month) {
      const month = Number(req.query.month);

      if (!Number.isInteger(month) || month < 1 || month > 12) {
        return res.status(400).json({
          success: false,
          message: "Invalid month",
        });
      }

      filter.month = month;
    }

    if (req.query.year) {
      const year = Number(req.query.year);

      if (!Number.isInteger(year) || year < 2000 || year > 2100) {
        return res.status(400).json({
          success: false,
          message: "Invalid year",
        });
      }

      filter.year = year;
    }
    const payrolls = await payrollModel
      .find(filter)
      .populate(
        "employee",
        "fullName email employeeId department designation"
      )
      .populate("createdBy", "email")
      .sort({ year: -1, month: -1 });
    return res.status(200).json({
      success: true,
      totalRecords: payrolls.length,
      payrolls,
    });
  } catch (error) {
    console.log("Get All Payrolls Error:", error);
    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const getPayrollById = async (req, res) => {
  try {
    const { payrollId } = req.params;
    if (!mongoose.isValidObjectId(payrollId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Payroll ID",
      });
    }
    const payroll = await payrollModel
      .findById(payrollId)
      .populate(
        "employee",
        "fullName email employeeId department designation basicSalary"
      ).populate("createdBy", "email");
    if (!payroll) {
      return res.status(404).json({
        success: false,
        message: "Payroll record not found",
      });
    }

    return res.status(200).json({
      success: true,
      payroll,
    });
  } catch (error) {
    console.log("Get Payroll Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

export const updatePayroll = async (req, res) => {
  try {
    const { payrollId } = req.params;
    if (!mongoose.isValidObjectId(payrollId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Payroll ID",
      });
    }
    const payroll = await payrollModel.findById(payrollId);
    if (!payroll) {
      return res.status(404).json({
        success: false,
        message: "Payroll record not found",
      });
    }
    const fields = [
      "basicSalary",
      "allowances",
      "bonus",
      "deductions",
    ];
    for (const field of fields) {
      if (req.body[field] !== undefined) {
        const amount = Number(req.body[field]);
        if (!Number.isFinite(amount) || amount < 0) {
          return res.status(400).json({
            success: false,
            message: `${field} must be a valid non-negative number`,
          });
        }
        payroll[field] = amount;
      }
    }
    if (req.body.remarks !== undefined) {
      payroll.remarks = req.body.remarks;
    }
    const netSalary = calculateNetSalary(payroll);
    if (netSalary < 0) {
      return res.status(400).json({
        success: false,
        message: "Deductions cannot exceed total earnings",
      });
    }
    payroll.netSalary = netSalary;
    payroll.payslipGenerated = false;
    payroll.generatedAt = null;
    await payroll.save();
    const employee = await employeeModel.findById(payroll.employee);
    if (employee) {
      await sendPayrollNotification({
        req,
        recipient: employee._id,
        email: employee.email,
        title: "Salary Record Updated",
        message: `Your salary record for ${payroll.month}/${payroll.year} has been updated.`,
        type: "payroll_updated",
      });
    }
    return res.status(200).json({
      success: true,
      message: "Payroll updated successfully",
      payroll,
    });
  } catch (error) {
    console.log("Update Payroll Error:", error);
    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

export const downloadPayrollPayslip = async (req, res) => {
  try {
    const { payrollId } = req.params;
    if (!mongoose.isValidObjectId(payrollId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Payroll ID",
      });
    }
    const payroll = await payrollModel.findById(payrollId);
    if (!payroll) {
      return res.status(404).json({
        success: false,
        message: "Payroll record not found",
      });
    }
    const employee = await employeeModel.findById(payroll.employee);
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
    console.log("Download Payslip Error:", error);
    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


const notifyEmployeesAboutAnnouncement = async (req, announcement) => {
  const employees = await employeeModel.find({
    accountStatus: "Active",
  });

  const io = req.app.get("io");

  const results = await Promise.allSettled(
    employees.map((employee) =>
      sendAnnouncementNotification({
        employee,
        announcement,
        io,
      })
    )
  );

  const failed = results.filter(
    (result) => result.status === "rejected"
  );

  if (failed.length > 0) {
    console.error(
      `${failed.length} announcement notifications failed`
    );
  }
};

// --------------------------------------------------
// CREATE ANNOUNCEMENT
// --------------------------------------------------

export const createAnnouncement = async (req, res) => {
  try {
    const {
      title,
      description,
      category,
      priority,
      status = "Draft",
      eventDate,
      endDate,
      location,
      publishAt,
      expiresAt,
    } = req.body;

    if (!title?.trim() || !description?.trim() || !category) {
      return res.status(400).json({
        success: false,
        message: "Title, description and category are required",
      });
    }

    if (!["Draft", "Published"].includes(status)) {
      return res.status(400).json({
        success: false,
        message: "Create status must be Draft or Published",
      });
    }

    if (publishAt && Number.isNaN(new Date(publishAt).getTime())) {
      return res.status(400).json({
        success: false,
        message: "Invalid publishAt date",
      });
    }

    if (expiresAt && Number.isNaN(new Date(expiresAt).getTime())) {
      return res.status(400).json({
        success: false,
        message: "Invalid expiresAt date",
      });
    }

    if (
      publishAt &&
      expiresAt &&
      new Date(expiresAt) < new Date(publishAt)
    ) {
      return res.status(400).json({
        success: false,
        message: "Expiry date cannot be before publish date",
      });
    }

    const announcement = await announcementModel.create({
      title: title.trim(),
      description: description.trim(),
      category,
      priority: priority || "Medium",
      status,
      eventDate: eventDate || null,
      endDate: endDate || null,
      location: location || "",
      publishAt: publishAt || null,
      expiresAt: expiresAt || null,
      createdBy: req.adminId,
      publishedAt:
        status === "Published"
          ? getPublishedAt(publishAt)
          : null,
    });

    if (isAnnouncementVisible(announcement)) {
      await notifyEmployeesAboutAnnouncement(req, announcement);
    }

    return res.status(201).json({
      success: true,
      message: "Announcement created successfully",
      announcement,
    });
  } catch (error) {
    console.error("Create Announcement Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

// --------------------------------------------------
// GET ALL ANNOUNCEMENTS - ADMIN
// --------------------------------------------------

export const getAllAnnouncements = async (req, res) => {
  try {
    const { category, status, search } = req.query;

    const filter = {};

    if (category) filter.category = category;
    if (status) filter.status = status;

    if (search?.trim()) {
      filter.$or = [
        { title: { $regex: search.trim(), $options: "i" } },
        { description: { $regex: search.trim(), $options: "i" } },
      ];
    }

    const announcements = await announcementModel
      .find(filter)
      .populate("createdBy", "email")
      .sort({ createdAt: -1 });

    return res.status(200).json({
      success: true,
      total: announcements.length,
      announcements,
    });
  } catch (error) {
    console.error("Get All Announcements Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

// --------------------------------------------------
// GET SINGLE ANNOUNCEMENT - ADMIN
// --------------------------------------------------

export const getAnnouncementById = async (req, res) => {
  try {
    const announcement = await announcementModel
      .findById(req.params.id)
      .populate("createdBy", "email");

    if (!announcement) {
      return res.status(404).json({
        success: false,
        message: "Announcement not found",
      });
    }

    return res.status(200).json({
      success: true,
      announcement,
    });
  } catch (error) {
    console.error("Get Announcement By ID Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

// --------------------------------------------------
// UPDATE ANNOUNCEMENT
// --------------------------------------------------

export const updateAnnouncement = async (req, res) => {
  try {
    const announcement = await announcementModel.findById(
      req.params.id
    );

    if (!announcement) {
      return res.status(404).json({
        success: false,
        message: "Announcement not found",
      });
    }

    if (announcement.status === "Archived") {
      return res.status(400).json({
        success: false,
        message: "Unarchive this announcement before updating",
      });
    }

    const wasVisible = isAnnouncementVisible(announcement);

    const allowedFields = [
      "title",
      "description",
      "category",
      "priority",
      "eventDate",
      "endDate",
      "location",
      "publishAt",
      "expiresAt",
    ];

    allowedFields.forEach((field) => {
      if (req.body[field] !== undefined) {
        announcement[field] = req.body[field];
      }
    });

    if (req.body.status !== undefined) {
      if (!["Draft", "Published"].includes(req.body.status)) {
        return res.status(400).json({
          success: false,
          message: "Status must be Draft or Published. Use archive endpoint to archive.",
        });
      }

      announcement.status = req.body.status;
    }

    if (
      announcement.publishAt &&
      Number.isNaN(new Date(announcement.publishAt).getTime())
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid publishAt date",
      });
    }

    if (
      announcement.expiresAt &&
      Number.isNaN(new Date(announcement.expiresAt).getTime())
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid expiresAt date",
      });
    }

    if (
      announcement.publishAt &&
      announcement.expiresAt &&
      new Date(announcement.expiresAt) <
        new Date(announcement.publishAt)
    ) {
      return res.status(400).json({
        success: false,
        message: "Expiry date cannot be before publish date",
      });
    }

    if (announcement.status === "Draft") {
      announcement.publishedAt = null;
    } else if (!announcement.publishedAt) {
      announcement.publishedAt = getPublishedAt(
        announcement.publishAt
      );
    }

    await announcement.save();

    const isVisible = isAnnouncementVisible(announcement);

    if (isVisible && !wasVisible) {
      await notifyEmployeesAboutAnnouncement(req, announcement);
    }

    return res.status(200).json({
      success: true,
      message: "Announcement updated successfully",
      announcement,
    });
  } catch (error) {
    console.error("Update Announcement Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

// --------------------------------------------------
// PUBLISH ANNOUNCEMENT
// --------------------------------------------------

export const publishAnnouncement = async (req, res) => {
  try {
    const announcement = await announcementModel.findById(
      req.params.id
    );

    if (!announcement) {
      return res.status(404).json({
        success: false,
        message: "Announcement not found",
      });
    }

    if (announcement.status === "Archived") {
      return res.status(400).json({
        success: false,
        message: "Unarchive announcement before publishing",
      });
    }

    if (
      announcement.publishAt &&
      new Date(announcement.publishAt) > new Date()
    ) {
      return res.status(400).json({
        success: false,
        message: "Scheduled publish time has not arrived yet",
      });
    }

    const wasVisible = isAnnouncementVisible(announcement);

    announcement.status = "Published";

    if (!announcement.publishedAt) {
      announcement.publishedAt = new Date();
    }

    await announcement.save();

    if (!wasVisible && isAnnouncementVisible(announcement)) {
      await notifyEmployeesAboutAnnouncement(req, announcement);
    }

    return res.status(200).json({
      success: true,
      message: "Announcement published successfully",
      announcement,
    });
  } catch (error) {
    console.error("Publish Announcement Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

// --------------------------------------------------
// ARCHIVE ANNOUNCEMENT
// --------------------------------------------------

export const archiveAnnouncement = async (req, res) => {
  try {
    const announcement = await announcementModel.findById(
      req.params.id
    );

    if (!announcement) {
      return res.status(404).json({
        success: false,
        message: "Announcement not found",
      });
    }

    announcement.status = "Archived";

    await announcement.save();

    return res.status(200).json({
      success: true,
      message: "Announcement archived successfully",
      announcement,
    });
  } catch (error) {
    console.error("Archive Announcement Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

// --------------------------------------------------
// UNARCHIVE ANNOUNCEMENT
// --------------------------------------------------

export const unarchiveAnnouncement = async (req, res) => {
  try {
    const announcement = await announcementModel.findById(
      req.params.id
    );

    if (!announcement) {
      return res.status(404).json({
        success: false,
        message: "Announcement not found",
      });
    }

    if (announcement.status !== "Archived") {
      return res.status(400).json({
        success: false,
        message: "Announcement is not archived",
      });
    }

    // Restore as Draft. Admin can publish it separately.
    announcement.status = "Draft";
    announcement.publishedAt = null;

    await announcement.save();

    return res.status(200).json({
      success: true,
      message: "Announcement restored as Draft",
      announcement,
    });
  } catch (error) {
    console.error("Unarchive Announcement Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

// --------------------------------------------------
// DELETE ANNOUNCEMENT
// --------------------------------------------------

export const deleteAnnouncement = async (req, res) => {
  try {
    const announcement = await announcementModel.findByIdAndDelete(
      req.params.id
    );

    if (!announcement) {
      return res.status(404).json({
        success: false,
        message: "Announcement not found",
      });
    }

    await announcementReadModel.deleteMany({
      announcement: announcement._id,
    });

    return res.status(200).json({
      success: true,
      message: "Announcement deleted successfully",
    });
  } catch (error) {
    console.error("Delete Announcement Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};

// --------------------------------------------------
// GET ANNOUNCEMENT READ REPORT
// --------------------------------------------------

export const getAnnouncementReadReport = async (req, res) => {
  try {
    const announcement = await announcementModel.findById(
      req.params.id
    );

    if (!announcement) {
      return res.status(404).json({
        success: false,
        message: "Announcement not found",
      });
    }

    const employees = await employeeModel
      .find({ accountStatus: "Active" })
      .select("fullName email employeeId department");

    const readRecords = await announcementReadModel.find({
      announcement: announcement._id,
    });

    const readMap = new Map(
      readRecords.map((record) => [
        record.employee.toString(),
        record,
      ])
    );

    const report = employees.map((employee) => {
      const record = readMap.get(employee._id.toString());

      return {
        employee,
        isRead: record?.isRead || false,
        readAt: record?.readAt || null,
      };
    });

    const readCount = report.filter((item) => item.isRead).length;

    return res.status(200).json({
      success: true,
      totalEmployees: employees.length,
      readCount,
      unreadCount: employees.length - readCount,
      report,
    });
  } catch (error) {
    console.error("Announcement Read Report Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};


export const getAdminDashboard = async (req, res) => {
  try {
    const today = getIndiaDate();

    const currentDate = new Date();
    const currentMonth = currentDate.getMonth() + 1;
    const currentYear = currentDate.getFullYear();

    const [
      totalEmployees,
      activeEmployees,
      inactiveEmployees,

      todayAttendance,
      pendingLeaves,
      approvedLeaves,
      rejectedLeaves,

      pendingTasks,
      inProgressTasks,
      completedTasks,

      monthlyPayroll,
      publishedAnnouncements,
      draftAnnouncements,
      archivedAnnouncements,

      recentEmployees,
      recentLeaves,
      recentTasks,
      recentAnnouncements,
    ] = await Promise.all([
      // Employee Statistics
      employeeModel.countDocuments(),

      employeeModel.countDocuments({
        accountStatus: "Active",
      }),

      employeeModel.countDocuments({
        accountStatus: "Inactive",
      }),

      // Today's Attendance
      attendanceModel.find({
        date: today,
      })
        .populate(
          "employee",
          "fullName email employeeId department designation profilePicture"
        )
        .sort({ createdAt: -1 }),

      // Leave Statistics
      leaveModel.countDocuments({
        status: "Pending",
      }),

      leaveModel.countDocuments({
        status: "Approved",
      }),

      leaveModel.countDocuments({
        status: "Rejected",
      }),

      // Task Statistics
      taskModel.countDocuments({
        status: "Pending",
      }),

      taskModel.countDocuments({
        status: "In Progress",
      }),

      taskModel.countDocuments({
        status: "Completed",
      }),

      // Monthly Payroll
      payrollModel.find({
        month: currentMonth,
        year: currentYear,
      })
        .populate(
          "employee",
          "fullName employeeId department"
        )
        .sort({ createdAt: -1 }),

      // Announcement Statistics
      announcementModel.countDocuments({
        status: "Published",
      }),

      announcementModel.countDocuments({
        status: "Draft",
      }),

      announcementModel.countDocuments({
        status: "Archived",
      }),

      // Recent Employees
      employeeModel.find()
        .select("-password")
        .sort({ createdAt: -1 })
        .limit(5),

      // Recent Leave Requests
      leaveModel.find()
        .populate(
          "employee",
          "fullName employeeId department"
        )
        .sort({ createdAt: -1 })
        .limit(5),

      // Recent Tasks
      taskModel.find()
        .populate(
          "assignedEmployee",
          "fullName employeeId department designation profilePicture"
        )
        .populate(
          "assignedBy",
          "email"
        )
        .sort({ createdAt: -1 })
        .limit(5),

      // Recent Announcements
      announcementModel.find()
        .sort({ createdAt: -1 })
        .limit(5),
    ]);

    // Attendance Statistics
    const present = todayAttendance.filter(
      (item) => item.status === "Present"
    ).length;

    const late = todayAttendance.filter(
      (item) => item.status === "Late"
    ).length;

    const halfDay = todayAttendance.filter(
      (item) => item.status === "Half-Day"
    ).length;

    const absent = todayAttendance.filter(
      (item) => item.status === "Absent"
    ).length;

    const checkedIn = todayAttendance.filter(
      (item) => item.checkIn && !item.checkOut
    ).length;

    const notCheckedIn = Math.max(
      activeEmployees - todayAttendance.length,
      0
    );

    // Payroll Summary
    const payrollSummary = monthlyPayroll.reduce(
      (acc, item) => {
        acc.totalBasicSalary += item.basicSalary || 0;
        acc.totalAllowances += item.allowances || 0;
        acc.totalBonus += item.bonus || 0;
        acc.totalDeductions += item.deductions || 0;
        acc.totalNetSalary += item.netSalary || 0;

        return acc;
      },
      {
        totalBasicSalary: 0,
        totalAllowances: 0,
        totalBonus: 0,
        totalDeductions: 0,
        totalNetSalary: 0,
      }
    );

    return res.status(200).json({
      success: true,
      message: "Admin dashboard data fetched successfully",

      dashboard: {
        employees: {
          total: totalEmployees,
          active: activeEmployees,
          inactive: inactiveEmployees,
        },

        attendance: {
          date: today,
          present,
          late,
          halfDay,
          absent,
          checkedIn,
          notCheckedIn,
          totalRecords: todayAttendance.length,
        },

        leaves: {
          pending: pendingLeaves,
          approved: approvedLeaves,
          rejected: rejectedLeaves,
        },

        tasks: {
          pending: pendingTasks,
          inProgress: inProgressTasks,
          completed: completedTasks,

          total:
            pendingTasks +
            inProgressTasks +
            completedTasks,
        },

        payroll: {
          month: currentMonth,
          year: currentYear,
          totalRecords: monthlyPayroll.length,
          ...payrollSummary,
        },

        announcements: {
          published: publishedAnnouncements,
          draft: draftAnnouncements,
          archived: archivedAnnouncements,
        },

        recent: {
          employees: recentEmployees,
          leaves: recentLeaves,
          tasks: recentTasks,
          announcements: recentAnnouncements,
        },
      },
    });

  } catch (error) {
    console.error("Admin Dashboard Error:", error);

    return res.status(500).json({
      success: false,
      message: error.message,
    });
  }
};
