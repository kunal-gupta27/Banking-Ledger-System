const express = require("express");

const authController = require("../controllers/auth.controller");

const validate = require("../middleware/validate.middleware");

const {
    authMiddleware
} = require("../middleware/auth.middleware");

const {
    registerSchema,
    loginSchema,
    verifyEmailSchema,
    resendOTPSchema
} = require("../validators/auth.validator");

const router = express.Router();


// POST /api/auth/register
router.post(
    "/register",
    validate(registerSchema),
    authController.userRegisterController
);


// POST /api/auth/login
router.post(
    "/login",
    validate(loginSchema),
    authController.userLoginController
);


// POST /api/auth/verify-email
router.post(
    "/verify-email",
    authMiddleware,
    validate(verifyEmailSchema),
    authController.verifyEmailController
);


// POST /api/auth/resend-otp
router.post(
    "/resend-otp",
    authMiddleware,
    validate(resendOTPSchema),
    authController.resendOTPController
);


module.exports = router;