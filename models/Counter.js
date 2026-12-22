import mongoose from "mongoose";

const counterSchema = new mongoose.Schema({
  name: {
    type: String,
    required: true,
    unique: true,
  },

  sequence: {
    type: Number,
    default: 0,
  },
});

const counterModel = mongoose.models.Counter || mongoose.model("Counter", counterSchema);
export default counterModel;
