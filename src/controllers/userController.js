// src/controllers/userController.js
const bcrypt = require("bcryptjs");
const User = require("../models/User");

// Never expose password or refresh token hash
const SAFE_SELECT = "firstName lastName NIDNumber phoneNumber bloodGroup role createdAt updatedAt";

// (4) Single profile (self)
async function getMyProfile(req, res) {
  try {
    const user = await User.findById(req.user.userId).select(SAFE_SELECT);
    if (!user) return res.status(404).json({ message: "User not found" });
    return res.json({ user });
  } catch (err) {
    return res.status(500).json({ message: "Server error", error: err.message });
  }
}

// (4) Single user by id
// - In /api/users/:id route: owner/admin middleware should protect
// - In /api/admin/users/:id route: admin-only middleware should protect
async function getUserById(req, res) {
  try {
    const user = await User.findById(req.params.id).select(SAFE_SELECT);
    if (!user) return res.status(404).json({ message: "User not found" });
    return res.json({ user });
  } catch (err) {
    return res.status(500).json({ message: "Server error", error: err.message });
  }
}

// (5) All users (admin only) + Pagination + Search
// GET /api/admin/users?page=1&limit=10&search=ridiba
async function getAllUsers(req, res) {
  try {
    const page = Math.max(parseInt(req.query.page || "1", 10), 1);
    const limit = Math.min(Math.max(parseInt(req.query.limit || "10", 10), 1), 100);
    const search = (req.query.search || "").trim();

    const filter = {};
    if (search) {
      const regex = new RegExp(search, "i");
      filter.$or = [
        { firstName: regex },
        { lastName: regex },
        { phoneNumber: regex },
        { NIDNumber: regex },
        { bloodGroup: regex }
      ];
    }

    const total = await User.countDocuments(filter);

    const users = await User.find(filter)
      .select(SAFE_SELECT)
      .sort({ createdAt: -1 })
      .skip((page - 1) * limit)
      .limit(limit);

    return res.json({
      page,
      limit,
      total,
      totalPages: Math.ceil(total / limit),
      count: users.length,
      users
    });
  } catch (err) {
    return res.status(500).json({ message: "Server error", error: err.message });
  }
}

// (6) USER update (owner): cannot update role at all
// PUT /api/users/:id
async function updateUser(req, res) {
  try {
    const allowed = ["firstName", "lastName", "NIDNumber", "phoneNumber", "bloodGroup"];
    const updates = {};

    for (const k of allowed) {
      if (req.body[k] !== undefined) updates[k] = req.body[k];
    }

    // Explicitly ignore role if sent by client
    if (req.body.role !== undefined) {
      // do nothing; strict separation
    }

    const updated = await User.findByIdAndUpdate(req.params.id, updates, {
      new: true,
      runValidators: true
    }).select(SAFE_SELECT);

    if (!updated) return res.status(404).json({ message: "User not found" });

    return res.json({ message: "User updated", user: updated });
  } catch (err) {
    if (err.code === 11000) {
      return res.status(409).json({ message: "Duplicate NIDNumber or phoneNumber" });
    }
    return res.status(500).json({ message: "Server error", error: err.message });
  }
}

// (6) ADMIN update: can update role
// PUT /api/admin/users/:id
async function adminUpdateUser(req, res) {
  try {
    const allowed = ["firstName", "lastName", "NIDNumber", "phoneNumber", "bloodGroup", "role"];
    const updates = {};

    for (const k of allowed) {
      if (req.body[k] !== undefined) updates[k] = req.body[k];
    }

    const updated = await User.findByIdAndUpdate(req.params.id, updates, {
      new: true,
      runValidators: true
    }).select(SAFE_SELECT);

    if (!updated) return res.status(404).json({ message: "User not found" });

    return res.json({ message: "Admin updated user", user: updated });
  } catch (err) {
    if (err.code === 11000) {
      return res.status(409).json({ message: "Duplicate NIDNumber or phoneNumber" });
    }
    return res.status(500).json({ message: "Server error", error: err.message });
  }
}

// Change password (owner) - optional but included
// PUT /api/users/:id/change-password
async function changePassword(req, res) {
  try {
    const { currentPassword, newPassword } = req.body;

    const user = await User.findById(req.params.id).select("+password +refreshTokenHash");
    if (!user) return res.status(404).json({ message: "User not found" });

    const ok = await bcrypt.compare(currentPassword, user.password);
    if (!ok) return res.status(401).json({ message: "Current password is incorrect" });

    user.password = await bcrypt.hash(newPassword, 12);

    // revoke refresh tokens -> forces login again elsewhere
    user.refreshTokenHash = null;
    await user.save();

    return res.json({ message: "Password changed. Please login again." });
  } catch (err) {
    return res.status(500).json({ message: "Server error", error: err.message });
  }
}

// (7) Delete user (owner/admin depending on route middleware)
// DELETE /api/users/:id  OR  DELETE /api/admin/users/:id
async function deleteUser(req, res) {
  try {
    const deleted = await User.findByIdAndDelete(req.params.id).select(SAFE_SELECT);
    if (!deleted) return res.status(404).json({ message: "User not found" });
    return res.json({ message: "User deleted", user: deleted });
  } catch (err) {
    return res.status(500).json({ message: "Server error", error: err.message });
  }
}

module.exports = {
  getMyProfile,
  getUserById,
  getAllUsers,
  updateUser,
  adminUpdateUser,
  changePassword,
  deleteUser
};
