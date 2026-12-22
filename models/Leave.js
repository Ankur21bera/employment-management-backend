import mongoose from "mongoose";

const leaveSchema = new mongoose.Schema({
    employee:{type:mongoose.Schema.Types.ObjectId,ref:"Employee",required:true},
    leaveType:{type:String,enum:["Casual","Sick","Paid","Unpaid"],required:true},
    startDate:{type:Date,required:true},
    endDate:{type:Date,required:true},
    totalDays:{type:Number,required:true,min:1},
    reason:{type:String,required:true,trim:true},
    attachment:{url:{type:String,default:""},public_id:{type:String,default:""}},
    status:{type:String,enum:["Pending","Approved","Rejected","Cancelled"],default:"Pending"},
    adminRemarks:{type:String,default:"",trim:true},
    cancellationStatus:{type:String,enum:["NotRequested","Pending","Approved","Rejected"],default:"NotRequested"},
    cancellationReason:{type:String,default:"",trim:true},
    cancellationRemarks:{type:String,default:"",trim:true},
    reviewedBy:{type:mongoose.Schema.Types.ObjectId,ref:"Manager",default:null},
    reviewedAt:{type:Date,default:null},
    cancellationReviewedBy:{type:mongoose.Schema.Types.ObjectId,ref:"Manager",default:null},
    cancellationReviewedAt:{type:Date,default:null}
},{timestamps:true});

leaveSchema.index({employee:1,startDate:1,endDate:1});

const leaveModel = mongoose.models.Leave || mongoose.model("Leave",leaveSchema);
export default leaveModel;