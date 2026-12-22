import mongoose from "mongoose";

const managerSchema = new mongoose.Schema({
    email:{type:String,required:true,unique:true,lowercase:true,trim:true},
    password:{type:String,required:true,select:false}
});

const managerModel = mongoose.models.Manager || mongoose.model("Manager",managerSchema);
export default managerModel;
