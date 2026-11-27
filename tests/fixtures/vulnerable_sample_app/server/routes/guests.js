const express = require("express");
const Guest = require("../models/Guest");

const router = express.Router();

// No auth middleware: anyone can delete a guest record for any property.
router.delete("/:id", async (req, res) => {
  await Guest.findByIdAndDelete(req.params.id);
  res.json({ ok: true });
});

// No tenant scoping: propertyId is taken from the query string, trusted blindly.
router.get("/", async (req, res) => {
  const guests = await Guest.find({ propertyId: req.query.propertyId });
  res.json(guests);
});

module.exports = router;
