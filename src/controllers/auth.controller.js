const userModel = require("../models/user.model");
const jwt = require("jsonwebtoken");
const otpService = require("../services/otp.service");
const AppError = require("../utils/AppError");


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

    // Step 3: Generate JWT access token
    const token = jwt.sign(
        {
            userId: user._id
        },
        process.env.JWT_SECRET,
        {
            expiresIn: "15m"
        }
    );

    // Step 4: Store token in HttpOnly cookie
    res.cookie("token", token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict",
        maxAge: 15 * 60 * 1000,
        path: "/"
    });

    // Step 5: Automatically send verification OTP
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

    // Step 6: Return registration response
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
 * User Login Controller
 * POST /api/auth/login
 */

async function userLoginController(req, res) {

    const { email, password } = req.body;

    const user = await userModel
        .findOne({ email })
        .select("+password");

    if (!user) {
        return res.status(401).json({
            message: "Email or password is INVALID"
        });
    }

    const isValidPassword = await user.comparePassword(password);

    if (!isValidPassword) {
        return res.status(401).json({
            message: "Email or password is INVALID"
        });
    }

    const token = jwt.sign(
        {
            userId: user._id
        },
        process.env.JWT_SECRET,
        {
            expiresIn: "3d"
        }
    );

    res.cookie("token", token);

    return res.status(200).json({
        user: {
            _id: user._id,
            email: user.email,
            name: user.name
        },
        token
    });
}


/**
 * Verify Email OTP Controller
 * POST /api/auth/verify-email
 */

async function verifyEmailController(req, res) {

    // Step 1: Get authenticated user ID
    const userId = req.user._id;

    // Step 2: Extract validated OTP
    const { otp } = req.body;

    // Step 3: Verify OTP using service layer
    const result = await otpService.verifyEmailOTP(
        userId,
        otp
    );

    // Step 4: Return verification response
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

    // Step 1: Get authenticated user ID
    const userId = req.user._id;

    // Step 2: Request new verification OTP
    const result = await otpService.sendVerificationOTP(
        userId
    );

    // Step 3: Return successful response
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