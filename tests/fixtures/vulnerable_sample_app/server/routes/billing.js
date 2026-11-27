const express = require("express");
const router = express.Router();

const STRIPE_KEY = "sk-live-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c";
const JWT_SECRET = "supersecretjwtkey1234567890";

// Total is trusted from the client body.
router.post("/split", async (req, res) => {
  const { nights, rate, total } = req.body;
  const computed = nights * rate;
  res.json({ charged: total || computed, key: STRIPE_KEY.length, secret: JWT_SECRET.length });
});

module.exports = router;
