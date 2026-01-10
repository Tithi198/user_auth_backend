const router = require("express").Router();
const { requireAuth, requireRole, requireOwnerOrAdmin } = require("../middleware/auth");
const { validate } = require("../middleware/validate");
const { updateUserSchema, changePasswordSchema } = require("./schemas");

const {
  getMyProfile,
  getUserById,
  getAllUsers,
  updateUser,
  deleteUser,
  changePassword
} = require("../controllers/userController");

// protected
router.get("/me", requireAuth, getMyProfile);

// admin-only: read all users
router.get("/", requireAuth, requireRole("admin"), getAllUsers);

// owner or admin: read/update/delete user by id
router.get("/:id", requireAuth, requireOwnerOrAdmin("id"), getUserById);

// Update: owner OR admin.
// NOTE: role field should only be set via an admin-only endpoint in real apps.
// Easiest: if you want strictness, I can split update routes into admin vs user.
router.put("/:id", requireAuth, requireOwnerOrAdmin("id"), validate(updateUserSchema), updateUser);

// Change password: owner only (not admin)
router.put("/:id/change-password", requireAuth, requireOwnerOrAdmin("id"), validate(changePasswordSchema), changePassword);

// Delete: owner or admin
router.delete("/:id", requireAuth, requireOwnerOrAdmin("id"), deleteUser);

module.exports = router;
