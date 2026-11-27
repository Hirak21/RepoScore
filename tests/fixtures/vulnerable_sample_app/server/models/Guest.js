const mongoose = require("mongoose");

const guestSchema = new mongoose.Schema({
  fullName: String,
  propertyId: String,
  idDocument: String,
});

module.exports = mongoose.model("Guest", guestSchema);
