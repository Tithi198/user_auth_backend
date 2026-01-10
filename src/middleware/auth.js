const jwt = require("jsonwebtoken");

function requireAuth(req, res, next) {
  const cookieName = process.env.ACCESS_COOKIE_NAME || "accessToken";
  const token = req.cookies?.[cookieName];

  if (!token) return res.status(401).json({ message: "Unauthorized: access token missing" });

  try {
    const payload = jwt.verify(token, process.env.JWT_ACCESS_SECRET);
    req.user = payload; // { userId, role, iat, exp }
    next();
  } catch {
    return res.status(401).json({ message: "Unauthorized: invalid/expired access token" });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user?.role || !roles.includes(req.user.role)) {
      return res.status(403).json({ message: "Forbidden: insufficient role" });
    }
    next();
  };
}

// user can only act on their own id, unless admin
function requireOwnerOrAdmin(paramIdKey = "id") {
  return (req, res, next) => {
    const targetId = req.params[paramIdKey];
    if (req.user.role === "admin") return next();
    if (req.user.userId !== targetId) {
      return res.status(403).json({ message: "Forbidden: only owner can access this resource" });
    }
    next();
  };
}

module.exports = { requireAuth, requireRole, requireOwnerOrAdmin };
