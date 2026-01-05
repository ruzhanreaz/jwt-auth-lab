const express = require("express");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const users = require("./users");
const authenticateToken = require("./authMiddleware");
const { authorizeRole } = require("./authMiddleware");

const app = express();
app.use(express.json());

const SECRET_KEY = "7bed84b42d2f737c84fdc8d210ee9b5";

// Welcome Route
app.get("/", (req, res) => {
  res.json({
    message: "JWT Authentication API",
    endpoints: {
      login: "POST /login",
      profile: "GET /profile (requires token)",
      admin: "GET /admin (requires admin role)",
      student: "GET /student (requires student role)",
      users: "GET /users (requires admin role)",
    },
  });
});

// Login Route
app.post("/login", (req, res) => {
  // 1. Extract username and password from req.body
  const { username, password } = req.body;

  // Validate input
  if (!username || !password) {
    return res.status(400).json({
      error: "Username and password are required",
    });
  }

  // 2. Find the user from the users array
  const user = users.find((u) => u.username === username);

  // 3. If user not found, return 401
  if (!user) {
    return res.status(401).json({
      error: "Invalid username or password",
    });
  }

  // 4. Compare password using bcrypt.compareSync
  const isPasswordValid = bcrypt.compareSync(password, user.password);

  // 5. If password invalid, return 401
  if (!isPasswordValid) {
    return res.status(401).json({
      error: "Invalid username or password",
    });
  }

  // 6. Generate JWT token with userId and role
  const payload = {
    userId: user.id,
    username: user.username,
    role: user.role,
  };

  // 7. Set token expiry to 1 hour
  const token = jwt.sign(payload, SECRET_KEY, { expiresIn: "1h" });

  // 8. Return token in JSON response
  res.json({
    message: "Login successful",
    token: token,
    user: {
      id: user.id,
      username: user.username,
      role: user.role,
    },
  });
});

// Protected Profile Route
app.get("/profile", authenticateToken, (req, res) => {
  // 1. Access decoded token data from req.user
  // 2. Return userId and role in response
  res.json({
    message: "Profile accessed successfully",
    user: {
      userId: req.user.userId,
      username: req.user.username,
      role: req.user.role,
    },
  });
});

// Admin-only Route
app.get("/admin", authenticateToken, (req, res) => {
  // 1. Check if req.user.role is "admin"
  if (req.user.role !== "admin") {
    // 2. If not, return 403 Forbidden
    return res.status(403).json({
      error: "Access denied. Admin role required.",
    });
  }

  // 3. If yes, return success message
  res.json({
    message: "Welcome to Admin Dashboard",
    adminData: {
      totalUsers: users.length,
      systemStatus: "Active",
    },
  });
});

// Student-only Route
app.get("/student", authenticateToken, (req, res) => {
  if (req.user.role !== "student") {
    return res.status(403).json({
      error: "Access denied. Student role required.",
    });
  }

  res.json({
    message: "Welcome to Student Portal",
    courses: ["Mathematics", "Science", "Programming"],
  });
});

// Admin route to view all users (using authorizeRole middleware)
app.get("/users", authenticateToken, authorizeRole("admin"), (req, res) => {
  const userList = users.map((u) => ({
    id: u.id,
    username: u.username,
    role: u.role,
  }));

  res.json({
    message: "User list retrieved successfully",
    users: userList,
  });
});

// Test route - No authentication required
app.get("/public", (req, res) => {
  res.json({
    message: "This is a public route. No authentication required.",
  });
});

// Error handling for undefined routes
app.use((req, res) => {
  res.status(404).json({
    error: "Route not found",
  });
});

const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
  console.log(`\nTest credentials:`);
  console.log(`Admin - username: admin, password: admin123`);
  console.log(`Student - username: student, password: student123`);
  console.log(`User - username: user, password: user123`);
});
