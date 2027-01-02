const userModel = require("../models/user.model");
const jwt = require("jsonwebtoken");
const AppError = require("../utils/AppError");


/**
 * Authentication Middleware
 * Verify JWT, account status and token version
 */

async function authMiddleware(req, res, next) {

    // Step 1: Extract token from cookie
    let token = req.cookies?.token;

    // Step 2: Extract Bearer token
    const authorization = req.headers.authorization;

    if (!token && typeof authorization === "string") {

        const match = authorization.match(/^Bearer\s+(\S+)$/i);

        if (match) {
            token = match[1];
        }
    }

    // Step 3: Check whether token exists
    if (!token) {

        throw new AppError(
            "Unauthorized access, token is missing",
            401
        );
    }

    // Step 4: Verify JWT signature and expiration
    const decoded = jwt.verify(
        token,
        process.env.JWT_SECRET,
        {
            algorithms: ["HS256"]
        }
    );

    // Step 5: Validate JWT payload
    if (
        !decoded ||
        typeof decoded.userId !== "string" ||
        !/^[a-fA-F0-9]{24}$/.test(decoded.userId) ||
        !Number.isSafeInteger(decoded.tokenVersion) ||
        decoded.tokenVersion < 0 ||
        !Number.isSafeInteger(decoded.exp)
    ) {

        throw new AppError(
            "Invalid authentication token",
            401
        );
    }

    // Step 6: Fetch user with token version
    const user = await userModel.findById(
        decoded.userId,
        "+tokenVersion"
    );

    if (!user) {

        throw new AppError(
            "Unauthorized access, user not found",
            401
        );
    }

    // Step 7: Verify token version
    if (decoded.tokenVersion !== user.tokenVersion) {

        throw new AppError(
            "Session expired. Please login again",
            401
        );
    }

    // Step 8: Check account status
    if (user.status !== "ACTIVE") {

        throw new AppError(
            "Your account is not active",
            403
        );
    }

    // Step 9: Attach authenticated user
    req.user = user;

    return next();
}


/**
 * Email Verification Middleware
 * Restrict unverified users from banking operations
 */

function requireVerifiedEmail(req, res, next) {

    // Step 1: Ensure user is authenticated
    if (!req.user) {

        throw new AppError(
            "Authentication required",
            401
        );
    }

    // Step 2: Check email verification
    if (req.user.isEmailVerified !== true) {

        throw new AppError(
            "Please verify your email before accessing banking services",
            403
        );
    }

    return next();
}


/**
 * System User Authorization Middleware
 * Restrict system-level operations
 */

async function requireSystemUser(req, res, next) {

    // Step 1: Ensure user is authenticated
    if (!req.user) {

        throw new AppError(
            "Authentication required",
            401
        );
    }

    // Step 2: Check system user permission
    const systemUser = await userModel.exists({
        _id: req.user._id,
        systemUser: true,
        status: "ACTIVE",
        isEmailVerified: true
    });

    // Step 3: Reject unauthorized users
    if (!systemUser) {

        throw new AppError(
            "Access denied. System user permission required",
            403
        );
    }

    return next();
}


// Export middleware
module.exports = {
    authMiddleware,
    requireVerifiedEmail,
    requireSystemUser
};