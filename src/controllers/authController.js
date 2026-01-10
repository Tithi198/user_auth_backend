// src/controllers/authController.js
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const User = require("../models/User");

// Account lock settings
const MAX_LOGIN_ATTEMPTS = 5;
const LOCK_TIME_MS = 15 * 60 * 1000; // 15 minutes

function signAccessToken(user) {
  return jwt.sign(
    { userId: user._id.toString(), role: user.role },
    process.env.JWT_ACCESS_SECRET,
    { expiresIn: process.env.ACCESS_EXPIRES_IN || "15m" }
  );
}

function signRefreshToken(user) {
  return jwt.sign(
    { userId: user._id.toString(), role: user.role },
    process.env.JWT_REFRESH_SECRET,
    { expiresIn: process.env.REFRESH_EXPIRES_IN || "7d" }
  );
}

function cookieOptions() {
  const isProd = process.env.NODE_ENV === "production";
  return {
    httpOnly: true,
    secure: isProd,
    sameSite: isProd ? "none" : "lax"
  };
}

function setAuthCookies(res, accessToken, refreshToken) {
  // Respect env expirations where possible, but keep safe defaults.
  // Access token cookie maxAge default 15 minutes
  res.cookie(process.env.ACCESS_COOKIE_NAME || "accessToken", accessToken, {
    ...cookieOptions(),
    maxAge: 15 * 60 * 1000
  });

  // Refresh token cookie maxAge default 7 days
  res.cookie(process.env.REFRESH_COOKIE_NAME || "refreshToken", refreshToken, {
    ...cookieOptions(),
    maxAge: 7 * 24 * 60 * 60 * 1000
  });
}

function clearAuthCookies(res) {
  res.clearCookie(process.env.ACCESS_COOKIE_NAME || "accessToken", cookieOptions());
  res.clearCookie(process.env.REFRESH_COOKIE_NAME || "refreshToken", cookieOptions());
}

// (1) Register
async function register(req, res) {
  try {
    const { firstName, lastName, NIDNumber, phoneNumber, password, bloodGroup } = req.body;

    const existing = await User.findOne({ $or: [{ NIDNumber }, { phoneNumber }] });
    if (existing) return res.status(409).json({ message: "User exists with this NID or phone number" });

    const hashedPass = await bcrypt.hash(password, 12);
    const user = await User.create({
      firstName,
      lastName,
      NIDNumber,
      phoneNumber,
      password: hashedPass,
      bloodGroup
    });

    const accessToken = signAccessToken(user);
    const refreshToken = signRefreshToken(user);

    // store hashed refresh token for rotation protection
    user.refreshTokenHash = await bcrypt.hash(refreshToken, 12);

    // reset lock fields (if schema includes them)
    user.loginAttempts = 0;
    user.lockUntil = null;

    await user.save();

    setAuthCookies(res, accessToken, refreshToken);

    return res.status(201).json({
      message: "Registered successfully",
      user: {
        id: user._id,
        firstName: user.firstName,
        lastName: user.lastName,
        NIDNumber: user.NIDNumber,
        phoneNumber: user.phoneNumber,
        bloodGroup: user.bloodGroup,
        role: user.role
      }
    });
  } catch (err) {
    if (err.code === 11000) return res.status(409).json({ message: "Duplicate NIDNumber or phoneNumber" });
    return res.status(500).json({ message: "Server error", error: err.message });
  }
}

// (2) Login + account lock after multiple failed attempts
async function login(req, res) {
  try {
    const { phoneNumber, password } = req.body;

    const user = await User.findOne({ phoneNumber }).select(
      "+password +refreshTokenHash +loginAttempts +lockUntil"
    );
    if (!user) return res.status(401).json({ message: "Invalid credentials" });

    // If locked and lock not expired
    if (user.lockUntil && user.lockUntil.getTime() > Date.now()) {
      const waitSeconds = Math.ceil((user.lockUntil.getTime() - Date.now()) / 1000);
      return res.status(423).json({
        message: "Account locked due to multiple failed logins. Try again later.",
        retryAfterSeconds: waitSeconds
      });
    }

    const ok = await bcrypt.compare(password, user.password);

    if (!ok) {
      // If previous lock expired, reset
      if (user.lockUntil && user.lockUntil.getTime() <= Date.now()) {
        user.loginAttempts = 0;
        user.lockUntil = null;
      }

      user.loginAttempts = (user.loginAttempts || 0) + 1;

      if (user.loginAttempts >= MAX_LOGIN_ATTEMPTS) {
        user.lockUntil = new Date(Date.now() + LOCK_TIME_MS);
      }

      await user.save();

      return res.status(401).json({
        message: "Invalid credentials",
        attemptsLeft: Math.max(0, MAX_LOGIN_ATTEMPTS - user.loginAttempts),
        locked: !!(user.lockUntil && user.lockUntil.getTime() > Date.now())
      });
    }

    // Successful login: clear attempts + lock
    user.loginAttempts = 0;
    user.lockUntil = null;

    const accessToken = signAccessToken(user);
    const refreshToken = signRefreshToken(user);

    // rotate refresh token hash
    user.refreshTokenHash = await bcrypt.hash(refreshToken, 12);
    await user.save();

    setAuthCookies(res, accessToken, refreshToken);

    return res.json({
      message: "Login successful",
      user: {
        id: user._id,
        firstName: user.firstName,
        lastName: user.lastName,
        NIDNumber: user.NIDNumber,
        phoneNumber: user.phoneNumber,
        bloodGroup: user.bloodGroup,
        role: user.role
      }
    });
  } catch (err) {
    return res.status(500).json({ message: "Server error", error: err.message });
  }
}

// Refresh access token (and rotate refresh token)
async function refresh(req, res) {
  const cookieName = process.env.REFRESH_COOKIE_NAME || "refreshToken";
  const refreshToken = req.cookies?.[cookieName];
  if (!refreshToken) return res.status(401).json({ message: "Unauthorized: refresh token missing" });

  try {
    const payload = jwt.verify(refreshToken, process.env.JWT_REFRESH_SECRET);

    const user = await User.findById(payload.userId).select("+refreshTokenHash");
    if (!user || !user.refreshTokenHash) return res.status(401).json({ message: "Unauthorized" });

    const matches = await bcrypt.compare(refreshToken, user.refreshTokenHash);
    if (!matches) {
      // Possible token reuse: revoke
      user.refreshTokenHash = null;
      await user.save();
      clearAuthCookies(res);
      return res.status(401).json({ message: "Unauthorized: refresh token invalid" });
    }

    // Rotate tokens
    const newAccess = signAccessToken(user);
    const newRefresh = signRefreshToken(user);

    user.refreshTokenHash = await bcrypt.hash(newRefresh, 12);
    await user.save();

    setAuthCookies(res, newAccess, newRefresh);
    return res.json({ message: "Token refreshed" });
  } catch (err) {
    return res.status(401).json({ message: "Unauthorized: refresh token expired/invalid" });
  }
}

// Logout
async function logout(req, res) {
  try {
    const cookieName = process.env.REFRESH_COOKIE_NAME || "refreshToken";
    const refreshToken = req.cookies?.[cookieName];

    if (refreshToken) {
      try {
        const payload = jwt.verify(refreshToken, process.env.JWT_REFRESH_SECRET);
        await User.findByIdAndUpdate(payload.userId, { refreshTokenHash: null });
      } catch {
        // ignore
      }
    }

    clearAuthCookies(res);
    return res.json({ message: "Logged out" });
  } catch (err) {
    return res.status(500).json({ message: "Server error", error: err.message });
  }
}

module.exports = { register, login, refresh, logout };
