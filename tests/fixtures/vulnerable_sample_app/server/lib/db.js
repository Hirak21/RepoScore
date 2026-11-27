const mongoose = require("mongoose");
const { exec } = require("child_process");

// Raw string interpolation into a Mongo query (NoSQL injection sink).
async function findGuestByName(name) {
  return mongoose.connection.db.collection("guests").find({ $where: "this.name == '" + name + "'" });
}

// Unvalidated shell execution of a user-supplied path.
function archiveUpload(userPath, cb) {
  exec("tar -czf backup.tgz " + userPath, cb);
}

module.exports = { findGuestByName, archiveUpload };
