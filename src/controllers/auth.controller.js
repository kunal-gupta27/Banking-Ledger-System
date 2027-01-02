const userModel = require("../models/user.model");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");

const otpService = require("../services/otp.service");
const loginService = require("../services/login.service");

const AUTH_CONFIG = require("../config/auth.config");
const AppError = require("../utils/AppError");


// Generic authentication error message
const INVALID_CREDENTIALS = "Invalid email or password";


// Temporary hash for nonexistent user comparison
const dummyPasswordHash = bcrypt.hashSync(
    "DummyPasswordForLoginComparison",
    10
);


/**
 * Generate versioned JWT and store in HttpOnly cookie
 */

function generateTokenAndSetCookie(res, user) {

    // Step 1: Validate token version
    if (
        !Number.isSafeInteger(user.tokenVersion) ||
        user.tokenVersion < 0
    ) {
        throw new Error("Invalid user token version");
    }

    // Step 2: Generate JWT access token
    const token = jwt.sign(
        {
            userId: user._id.toString(),
            tokenVersion: user.tokenVersion
        },
        process.env.JWT_SECRET,
        {
            algorithm: "HS256",
            expiresIn: AUTH_CONFIG.ACCESS_TOKEN_EXPIRY
        }
    );

    // Step 3: Store JWT in HttpOnly cookie
    res.cookie("token", token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict",
        maxAge: AUTH_CONFIG.COOKIE_MAX_AGE,
        path: "/"
    });
}


/**
 * User Registration Controller
 * POST /api/auth/register
 */

async function userRegisterController(req, res) {

    const { email, password, name } = req.body;

    // Step 1: Check whether user already exists
    const existingUser = await userModel.exists({ email });

    if (existingUser) {

        throw new AppError(
            "User already exists with this email",
            409
        );
    }

    // Step 2: Create new user
    const user = await userModel.create({
        name,
        email,
        password
    });

    // Step 3: Generate versioned JWT
    generateTokenAndSetCookie(res, user);

    // Step 4: Automatically send verification OTP
    let otpSent = false;

    try {

        const result = await otpService.sendVerificationOTP(
            user._id
        );

        otpSent = result.success === true;

    } catch (error) {

        console.error("Registration OTP sending failed", {
            name: error.name,
            statusCode: error.statusCode
        });
    }

    // Step 5: Return registration response
    return res.status(201).json({

        success: true,

        message: otpSent
            ? "User registered successfully. Verification OTP sent."
            : "User registered successfully. Please request a new OTP.",

        user: {
            _id: user._id,
            name: user.name,
            email: user.email,
            isEmailVerified: user.isEmailVerified
        },

        verification: {
            required: true,
            otpSent,
            expiresIn: otpSent ? "5 minutes" : null
        }
    });
}


/**
 * Advanced User Login Controller
 * POST /api/auth/login
 */

async function userLoginController(req, res) {

    const { email, password } = req.body;

    // Step 1: Check bcrypt password byte limit
    if (bcrypt.truncates(password)) {

        throw new AppError(
            INVALID_CREDENTIALS,
            401
        );
    }

    // Step 2: Fetch required security fields
    const user = await userModel
        .findOne({ email })
        .select("+password +failedLoginAttempts +lockUntil");

    // Step 3: Reduce timing differences
    if (!user) {

        await bcrypt.compare(
            password,
            dummyPasswordHash
        );

        throw new AppError(
            INVALID_CREDENTIALS,
            401
        );
    }

    // Step 4: Compare password
    const isValidPassword = await user.comparePassword(
        password
    );

    // Step 5: Check account status
    if (user.status !== "ACTIVE") {

        throw new AppError(
            INVALID_CREDENTIALS,
            401
        );
    }

    // Step 6: Check temporary account lock
    if (user.isAccountLocked()) {

        throw new AppError(
            INVALID_CREDENTIALS,
            401
        );
    }

    // Step 7: Record failed login attempt
    if (!isValidPassword) {

        try {

            await loginService.recordFailedLogin(
                user._id,
                user.password
            );

        } catch (error) {

            if (error.statusCode !== 401) {
                throw error;
            }
        }

        throw new AppError(
            INVALID_CREDENTIALS,
            401
        );
    }

    // Step 8: Atomically record successful login
    let authenticatedUser;

    try {

        authenticatedUser =
            await loginService.recordSuccessfulLogin(
                user._id,
                user.password
            );

    } catch (error) {

        if (error.statusCode === 401) {

            throw new AppError(
                INVALID_CREDENTIALS,
                401
            );
        }

        throw error;
    }

    // Step 9: Generate versioned JWT
    generateTokenAndSetCookie(
        res,
        authenticatedUser
    );

    // Step 10: Return public user information
    return res.status(200).json({

        success: true,

        message: "Login successful",

        user: {
            _id: authenticatedUser._id,
            name: authenticatedUser.name,
            email: authenticatedUser.email,
            isEmailVerified:
                authenticatedUser.isEmailVerified,
            lastLoginAt:
                authenticatedUser.lastLoginAt
        },

        verification: {
            required: !authenticatedUser.isEmailVerified
        }
    });
}


/**
 * Verify Email OTP Controller
 * POST /api/auth/verify-email
 */

async function verifyEmailController(req, res) {

    const userId = req.user._id;

    const { otp } = req.body;

    const result = await otpService.verifyEmailOTP(
        userId,
        otp
    );

    return res.status(200).json({
        success: true,
        message: result.message,
        isEmailVerified: result.isEmailVerified,
        emailVerifiedAt: result.emailVerifiedAt
    });
}


/**
 * Resend Email OTP Controller
 * POST /api/auth/resend-otp
 */

async function resendOTPController(req, res) {

    const userId = req.user._id;

    const result = await otpService.sendVerificationOTP(
        userId
    );

    return res.status(200).json({
        success: true,
        message: result.message,
        expiresIn: result.expiresIn
    });
}


// Export controllers
module.exports = {
    userRegisterController,
    userLoginController,
    verifyEmailController,
    resendOTPController
};