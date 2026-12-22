// import jwt from 'jsonwebtoken';
// import managerModel from '../models/Manager.js';

// export const adminAuth = async(req,res,next) => {
//     try {
//         const authHeader = req.headers.authorization;
//         if(!authHeader || !authHeader.startsWith("Bearer ")){
//             return res.status(401).json({success:false,message:"Authorization Token Is Required"})
//         }
//         const token = authHeader.split(" ")[1];
//         const decoded = jwt.verify(token,process.env.JWT_SECRET);
//         if(decoded.role !== "admin"){
//             return res.status(403).json({success:false,message:"Admin Access Required"})
//         }
//         const admin = await managerModel.findById(decoded.id);
//         if(!admin){
//             return res.status(401).json({success:false,message:"Admin Not Found"})
//         }
//         req.admin = admin;
//         req.adminId = admin._id;
//         next();
//     } catch (error) {
//         console.log(error);
//         return res.status(500).json({success:false,message:"Something Went Wrong"})
//     }
// }



import jwt from "jsonwebtoken";
import managerModel from "../models/Manager.js";

export const adminAuth = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return res.status(401).json({
        success: false,
        message: "Authorization Token Is Required",
      });
    }

    const token = authHeader.split(" ")[1];

    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    if (decoded.role !== "admin") {
      return res.status(403).json({
        success: false,
        message: "Admin Access Required",
      });
    }

    const admin = await managerModel.findById(decoded.id);

    if (!admin) {
      return res.status(401).json({
        success: false,
        message: "Admin Not Found",
      });
    }

    req.admin = admin;
    req.adminId = admin._id;

    next();

  } catch (error) {
    console.log("Admin Auth Error:", error.message);

    if (
      error.name === "JsonWebTokenError" ||
      error.name === "TokenExpiredError" ||
      error.name === "NotBeforeError"
    ) {
      return res.status(401).json({
        success: false,
        message: "Invalid Or Expired Token. Please Login Again.",
      });
    }

    return res.status(500).json({
      success: false,
      message: "Something Went Wrong",
    });
  }
};
