const router = require("express").Router();
const { requireAuth, requireRole } = require("../middleware/auth");
const { validate } = require("../middleware/validate");
const { adminUpdateUserSchema } = require("./schemas");
const { adminUpdateUser, deleteUser, getAllUsers, getUserById } = require("../controllers/userController");

// Admin-only list with pagination/search will be applied in getAllUsers (next section)
router.get("/users", requireAuth, requireRole("admin"), getAllUsers);
router.get("/users/:id", requireAuth, requireRole("admin"), getUserById);
router.put("/users/:id", requireAuth, requireRole("admin"), validate(adminUpdateUserSchema), adminUpdateUser);
router.delete("/users/:id", requireAuth, requireRole("admin"), deleteUser);

module.exports = router;
