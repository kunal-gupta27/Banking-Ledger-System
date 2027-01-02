const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");

const userSchema = new mongoose.Schema(
    {
        // User full name
        name: {
            type: String,
            required: [true, "Name is required"],
            trim: true,
            minlength: [2, "Name must contain at least 2 characters"],
            maxlength: [100, "Name cannot exceed 100 characters"]
        },

        // User email
        email: {
            type: String,
            required: [true, "Email is required"],
            trim: true,
            lowercase: true,
            unique: true,
            maxlength: [254, "Email is too long"],
            match: [
                /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/,
                "Invalid email address"
            ]
        },

        // User password
        password: {
            type: String,
            required: [true, "Password is required"],
            minlength: [
                15,
                "Password must contain at least 15 characters"
            ],
            validate: {
                validator: function (password) {
                    return !bcrypt.truncates(password);
                },
                message: "Password cannot exceed 72 bytes"
            },
            select: false
        },

        // User role
        role: {
            type: String,
            enum: ["USER", "ADMIN"],
            default: "USER"
        },

        // Existing system user
        systemUser: {
            type: Boolean,
            default: false,
            immutable: true,
            select: false
        },

        // User status
        status: {
            type: String,
            enum: ["ACTIVE", "BLOCKED", "SUSPENDED"],
            default: "ACTIVE"
        },

        // Email verification
        isEmailVerified: {
            type: Boolean,
            default: false
        },

        // Email OTP hash
        emailOTPHash: {
            type: String,
            default: null,
            select: false
        },

        // Email OTP expiration time
        emailOTPExpiresAt: {
            type: Date,
            default: null,
            select: false
        },

        // Failed OTP verification attempts
        emailOTPAttempts: {
            type: Number,
            default: 0,
            min: 0,
            select: false
        },

        // Last OTP sent timestamp
        emailOTPLastSentAt: {
            type: Date,
            default: null,
            select: false
        },

        // Email verification timestamp
        emailVerifiedAt: {
            type: Date,
            default: null
        },

        // Failed login attempts
        failedLoginAttempts: {
            type: Number,
            default: 0,
            min: 0,
            select: false
        },

        // Temporary login lock
        lockUntil: {
            type: Date,
            default: null,
            select: false
        },

        // Last successful login
        lastLoginAt: {
            type: Date,
            default: null
        },

        // Password modification time
        passwordChangedAt: {
            type: Date,
            default: null,
            select: false
        },

        // JWT token version
        tokenVersion: {
            type: Number,
            default: 0,
            min: 0,
            select: false
        }
    },
    {
        timestamps: true
    }
);


// Password hashing middleware
userSchema.pre("save", async function () {

    // Step 1: Skip if password is unchanged
    if (!this.isModified("password")) {
        return;
    }

    // Step 2: Hash password
    this.password = await bcrypt.hash(
        this.password,
        10
    );

    // Step 3: Update security fields after password change
    if (!this.isNew) {

        // Record password modification timestamp
        this.passwordChangedAt = new Date();

        // Increment JWT token version atomically
        this.$inc("tokenVersion", 1);
    }
});


// Compare login password with stored password
userSchema.methods.comparePassword = async function (password) {

    if (typeof password !== "string" || !this.password) {
        return false;
    }

    return bcrypt.compare(password, this.password);
};


// Check whether user login is temporarily locked
userSchema.methods.isAccountLocked = function () {

    return Boolean(
        this.lockUntil && this.lockUntil > new Date()
    );
};


// Create user model
const userModel = mongoose.model("user", userSchema);


// Export user model
module.exports = userModel;