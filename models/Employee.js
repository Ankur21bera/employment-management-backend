import mongoose from "mongoose";

const employmentSchema = new mongoose.Schema({
    fullName:{type:String,required:true,trim:true},
    email:{type:String,required:true,unique:true,lowercase:true,trim:true},
    password:{type:String,required:true,select:false},
    phoneNumber:{type:String,required:true,trim:true},
    profilePicture:{url:{type:String,default:""},public_id:{type:String,default:""}},
    gender:{type:String,enum:["Male","Female","Other"],required:true},
    dateOfBirth:{type:Date,required:true},
    address:{type:String,required:true,trim:true},
    employeeId:{type:String,required:true,unique:true},
    department:{type:String,required:true,trim:true},
    designation:{type:String,required:true,trim:true},
    joiningDate:{type:Date,required:true},
    employmentType:{type:String,enum:["Full-Time","Part-Time","Contract","Intern"],required:true},
    basicSalary:{type:Number,required:true,min:0},
    accountStatus:{type:String,enum:["Active","Inactive"],default:"Active"}
},{timestamps:true});


const employeeModel = mongoose.models.Employee || mongoose.model("Employee", employmentSchema);
export default employeeModel;