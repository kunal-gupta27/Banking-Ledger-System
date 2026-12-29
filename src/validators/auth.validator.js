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


module.exports = {
    registerSchema,
    loginSchema
};