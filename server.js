
import express from "express";
import cors from "cors";
import "dotenv/config";

import ConnectDb from "./config/mongodb.js";
import connectCloudinary from "./config/cloudinary.js";

import adminRouter from "./routes/adminRoute.js";
import employeeAuthRouter from "./routes/employeeRoute.js";

const app = express();

const port = process.env.PORT || 5000;

// Middlewares
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cors());

// Test API
app.get("/", (req, res) => {
  res.send("EMS API Is Working");
});

// Routes
app.use("/api/admin", adminRouter);
app.use("/api/employee", employeeAuthRouter);

// Start Server
const startServer = async () => {
  try {
    await ConnectDb();
    await connectCloudinary();

    app.listen(port, () => {
      console.log("Server Started On Port", port);
    });
  } catch (error) {
    console.error("Server Startup Error:", error.message);
    process.exit(1);
  }
};

startServer();
