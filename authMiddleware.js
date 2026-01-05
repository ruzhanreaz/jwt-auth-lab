// authMiddleware.js

const jwt = require("jsonwebtoken");

const SECRET_KEY = "7bed84b42d2f737c84fdc8d210ee9b5";

function authenticateToken(req, res, next) {
  // 1. Read Authorization header
  const authHeader = req.headers["authorization"];

  // 2. Extract token from "Bearer <token>"
  const token = authHeader && authHeader.split(" ")[1];

  // 3. If token missing, return 401
  if (!token) {
    return res.status(401).json({
      error: "Access denied. No token provided.",
    });
  }

  // 4. Verify token using jwt.verify
  jwt.verify(token, SECRET_KEY, (err, decoded) => {
    // 5. If invalid or expired, return 403
    if (err) {
      if (err.name === "TokenExpiredError") {
        return res.status(403).json({
          error: "Token has expired. Please login again.",
        });
      }
      return res.status(403).json({
        error: "Invalid token.",
      });
    }

    // 6. Attach decoded payload to req.user
    req.user = decoded;

    // 7. Call next()
    next();
  });
}

// Optional: Role-based authorization middleware
function authorizeRole(...requiredRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        error: "Authentication required.",
      });
    }

    if (!requiredRoles.includes(req.user.role)) {
      return res.status(403).json({
        error: `Access denied. Required role: ${requiredRoles.join(" or ")}`,
      });
    }

    next();
  };
}

module.exports = authenticateToken;
module.exports.authorizeRole = authorizeRole;
