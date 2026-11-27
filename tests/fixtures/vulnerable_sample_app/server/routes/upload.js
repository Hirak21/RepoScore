const express = require("express");
const multer = require("multer");
const path = require("path");

const router = express.Router();
const upload = multer({ dest: path.join(__dirname, "../public/uploads") });

// Guest ID documents (Aadhaar / passport) uploaded with no MIME check, no size cap,
// and stored inside the public web root.
router.post("/guest-id", upload.single("document"), (req, res) => {
  res.json({ path: `/uploads/${req.file.filename}` });
});

module.exports = router;
