import mongoose from "mongoose";

const attendanceSchema = new mongoose.Schema({
    employee:{type:mongoose.Schema.Types.ObjectId,ref:"Employee",required:true},
    date:{type:String,required:true},
    checkIn:{type:Date,default:null},
    checkOut:{type:Date,default:null},
    status:{type:String,enum:["Present","Late","Half-Day","Absent"],default:"Present"},
    workingHours:{type:Number,default:0,min:0},
    remarks:{type:String,default:"",trim:true}
},{timestamps:true});

attendanceSchema.index({employee:1,date:1},{unique:true});

const attendanceModel = mongoose.models.Attendance || mongoose.model("Attendance", attendanceSchema);
export default attendanceModel;