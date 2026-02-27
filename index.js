import express from "express";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";
import db from "./database.js"

dotenv.config();

const app = express();
app.use(express.json());

const SECRET = process.env.JWT_SECRET;


// ----------SIGNUP-------------------
app.post("/register", async (req, res) => {
  const { name, email, password } = req.body;

  db.query("SELECT * FROM users WHERE email = ?", [email], async (err, result) => {

    if (result.length > 0) {
      return res.status(400).json({ message: "User already exists" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    db.query(
      "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
      [name, email, hashedPassword],
      (err, result) => {
        if (err) {
          return res.status(500).json({ message: "Error inserting user" });
        }
        res.status(201).json({ message: "User registered successfully" });
      }
    );
  });
});


// ---------LOGIN------------
app.post("/login", (req, res) => {

  const { email, password } = req.body;

  db.query("SELECT * FROM users WHERE email = ?", [email], async (err, result) => {

    if (result.length === 0) {
      return res.status(400).json({ message: "Invalid credentials" });
    }

    const user = result[0];

    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) {
      return res.status(400).json({ message: "Invalid credentials" });
    }

    const token = jwt.sign(
      { id: user.id },
      SECRET,
      { expiresIn: "1h" }
    );

    res.json({ token });
  });
});


// --------------JWT tOKEN-----------
app.get("/profile", verifyToken, (req, res) => {
  res.json({ message: "Access granted ", userId: req.user.id });
});


function verifyToken(req, res, next) {

  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).json({ message: "No token provided" });
  }

  const token = authHeader.split(" ")[1];

  try {
    const decoded = jwt.verify(token, SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    res.status(401).json({ message: "Invalid token" });
  }
}


app.listen(process.env.PORT, () => {
  console.log(`Server running on port ${process.env.PORT} `);
});