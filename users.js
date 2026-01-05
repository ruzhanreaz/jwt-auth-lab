const bcrypt = require("bcryptjs");

// In-memory user storage with hashed passwords
// Password for admin: admin123
// Password for student: student123
// Password for user: user123

const users = [
  {
    id: 1,
    username: "admin",
    password: bcrypt.hashSync("admin123", 10),
    role: "admin",
  },
  {
    id: 2,
    username: "student",
    password: bcrypt.hashSync("student123", 10),
    role: "student",
  },
  {
    id: 3,
    username: "user",
    password: bcrypt.hashSync("user123", 10),
    role: "user",
  },
];

module.exports = users;
