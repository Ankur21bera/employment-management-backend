import jwt from "jsonwebtoken";
import employeeModel from "../models/Employee.js";


export const employeeAuth = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return res.status(401).json({
        success: false,
        message: "Employee Authorization Token Required",
      });
    }

    const token = authHeader.split(" ")[1];

    if (!token || token.split(".").length !== 3) {
      return res.status(401).json({
        success: false,
        message: "Invalid JWT Token Format",
      });
    }

    const decoded = jwt.verify(token,process.env.JWT_SECRET);
    if (decoded.role !== "employee") {
      return res.status(403).json({
        success: false,
        message: "Employee Access Required",
      });
    }

    const employee = await employeeModel.findById(decoded.id);

    if (!employee) {
      return res.status(401).json({
        success: false,
        message: "Employee Not Found",
      });
    }

    if (employee.accountStatus !== "Active") {
      return res.status(403).json({
        success: false,
        message: "Your Employee Account Is Inactive",
      });
    }

    req.employee = employee;
    req.employeeId = employee._id;

    next();

  } catch (error) {
    console.log("Employee Auth Error:", error);

    return res.status(401).json({
      success: false,
      message: "Invalid Or Expired Employee Token",
    });
  }
};