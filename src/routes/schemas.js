const Joi = require("joi");

const bloodGroups = ["A+","A-","B+","B-","AB+","AB-","O+","O-"];

const registerSchema = Joi.object({
  firstName: Joi.string().min(1).max(60).required(),
  lastName: Joi.string().min(1).max(60).required(),
  NIDNumber: Joi.string().min(6).max(30).required(),
  phoneNumber: Joi.string().min(8).max(20).required(),
  password: Joi.string().min(6).max(128).required(),
  bloodGroup: Joi.string().valid(...bloodGroups).required()
});

const loginSchema = Joi.object({
  phoneNumber: Joi.string().min(8).max(20).required(),
  password: Joi.string().min(6).max(128).required()
});

const updateUserSchema = Joi.object({
  firstName: Joi.string().min(1).max(60),
  lastName: Joi.string().min(1).max(60),
  NIDNumber: Joi.string().min(6).max(30),
  phoneNumber: Joi.string().min(8).max(20),
  bloodGroup: Joi.string().valid(...bloodGroups)
}).min(1);

// admin can also update role
const adminUpdateUserSchema = Joi.object({
  firstName: Joi.string().min(1).max(60),
  lastName: Joi.string().min(1).max(60),
  NIDNumber: Joi.string().min(6).max(30),
  phoneNumber: Joi.string().min(8).max(20),
  bloodGroup: Joi.string().valid(...bloodGroups),
  role: Joi.string().valid("user", "admin")
}).min(1);


const changePasswordSchema = Joi.object({
  currentPassword: Joi.string().min(6).max(128).required(),
  newPassword: Joi.string().min(6).max(128).required()
});

module.exports = {
  registerSchema,
  loginSchema,
  updateUserSchema,
  adminUpdateUserSchema,
  changePasswordSchema
};
