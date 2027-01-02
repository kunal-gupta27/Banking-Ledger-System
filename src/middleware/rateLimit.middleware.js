const { rateLimit } = require("express-rate-limit");


// Time constants
const MINUTE = 60 * 1000;
const HOUR = 60 * MINUTE;


/**
 * Reusable rate limiter factory
 */

function createRateLimiter(windowMs, limit, message, identifier) {

    return rateLimit({

        // Time window
        windowMs,

        // Maximum requests per IP
        limit,

        // Rate limit policy name
        identifier,

        // Standard rate limit response headers
        standardHeaders: "draft-8",

        // Disable legacy headers
        legacyHeaders: false,

        // Separate request properties for each limiter
        requestPropertyName: `${identifier}RateLimit`,

        // Custom error response
        handler: (req, res) => {

            return res.status(429).json({
                success: false,
                status: "fail",
                message
            });
        }
    });
}


/**
 * General API Rate Limiter
 * 100 requests per minute per IP
 */

const generalLimiter = createRateLimiter(
    1 * MINUTE,
    100,
    "Too many requests. Please try again later.",
    "general"
);


/**
 * Login Rate Limiter
 * 20 requests per 15 minutes per IP
 */

const loginLimiter = createRateLimiter(
    15 * MINUTE,
    20,
    "Too many login requests. Please try again later.",
    "login"
);


/**
 * Registration Rate Limiter
 * 5 requests per hour per IP
 */

const registerLimiter = createRateLimiter(
    1 * HOUR,
    5,
    "Too many registration requests. Please try again later.",
    "register"
);


/**
 * OTP Verification Rate Limiter
 * 10 requests per 15 minutes per IP
 */

const verifyOTPLimiter = createRateLimiter(
    15 * MINUTE,
    10,
    "Too many OTP verification requests. Please try again later.",
    "verifyOTP"
);


/**
 * Resend OTP Rate Limiter
 * 5 requests per 15 minutes per IP
 */

const resendOTPLimiter = createRateLimiter(
    15 * MINUTE,
    5,
    "Too many OTP resend requests. Please try again later.",
    "resendOTP"
);


// Export rate limiters
module.exports = {
    generalLimiter,
    loginLimiter,
    registerLimiter,
    verifyOTPLimiter,
    resendOTPLimiter
};