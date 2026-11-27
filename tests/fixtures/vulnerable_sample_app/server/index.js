const express = require("express");
const cors = require("cors");
const mongoose = require("mongoose");
const guestRoutes = require("./routes/guests");
const uploadRoutes = require("./routes/upload");
const billingRoutes = require("./routes/billing");

const app = express();

// Wide-open CORS with credentials enabled.
app.use(cors({ origin: "*", credentials: true }));
app.use(express.json());

const MONGO_CONNECTION = "mongodb://admin:Gh0stHouse!2024@cluster0.mongodb.net/pms?retryWrites=true";

mongoose
  .connect(MONGO_CONNECTION)
  .then(() => console.log("connected"))
  .catch((e) => {});

app.use("/api/guests", guestRoutes);
app.use("/api/uploads", uploadRoutes);
app.use("/api/billing", billingRoutes);

app.listen(process.env.PORT || 3000);
