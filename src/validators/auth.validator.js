const { z } = require("zod");


// Registration request validation
const registerSchema = z.object({

    name: z.string()
        .trim()
        .min(2, "Name must contain at least 2 characters")
        .max(100, "Name cannot exceed 100 characters"),

    email: z.string()
        .trim()
        .toLowerCase()
        .email("Invalid email address")
        .max(254, "Email is too long"),

    password: z.string()
        .min(15, "Password must contain at least 15 characters")
        .refine(
            (password) => Buffer.byteLength(password, "utf8") <= 72,
            "Password cannot exceed 72 bytes"
        )

}).strict();


// Login request validation
const loginSchema = z.object({

    email: z.string()
        .trim()
        .toLowerCase()
        .email("Invalid email address"),

    password: z.string()
        .min(1, "Password is required")

}).strict();


// Email OTP verification validation
const verifyEmailSchema = z.object({

    otp: z.string({
        error: "OTP must be a string"
    })
        .regex(
            /^[0-9]{6}$/,
            "OTP must contain exactly 6 digits"
        )

}).strict();


// Resend email OTP validation
const resendOTPSchema = z.object({}).strict();


// Export validation schemas
module.exports = {
    registerSchema,
    loginSchema,
    verifyEmailSchema,
    resendOTPSchema
};