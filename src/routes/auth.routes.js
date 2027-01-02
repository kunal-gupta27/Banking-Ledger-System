const express = require("express");

const authController = require("../controllers/auth.controller");

const validate = require("../middleware/validate.middleware");

const {
    authMiddleware
} = require("../middleware/auth.middleware");

const {
    registerLimiter,
    loginLimiter,
    verifyOTPLimiter,
    resendOTPLimiter
} = require("../middleware/rateLimit.middleware");

const {
    registerSchema,
    loginSchema,
    verifyEmailSchema,
    resendOTPSchema
} = require("../validators/auth.validator");

const router = express.Router();


// POST /api/auth/register
// Rate limit: 5 requests per hour
router.post(
    "/register",
    registerLimiter,
    validate(registerSchema),
    authController.userRegisterController
);


// POST /api/auth/login
// Rate limit: 20 requests per 15 minutes
router.post(
    "/login",
    loginLimiter,
    validate(loginSchema),
    authController.userLoginController
);


// POST /api/auth/verify-email
// Rate limit: 10 requests per 15 minutes
router.post(
    "/verify-email",
    verifyOTPLimiter,
    authMiddleware,
    validate(verifyEmailSchema),
    authController.verifyEmailController
);


// POST /api/auth/resend-otp
// Rate limit: 5 requests per 15 minutes
router.post(
    "/resend-otp",
    resendOTPLimiter,
    authMiddleware,
    validate(resendOTPSchema),
    authController.resendOTPController
);


module.exports = router;