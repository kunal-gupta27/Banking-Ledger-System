const userModel = require("../models/user.model");
const AppError = require("../utils/AppError");
const AUTH_CONFIG = require("../config/auth.config");


/**
 * Record failed login attempt
 * Atomically increase failed attempts and apply account lock
 */

async function recordFailedLogin(userId, passwordHash) {

    if (!userId || !passwordHash) {
        throw new AppError("Invalid login context", 500);
    }

    const updatedUser = await userModel.findOneAndUpdate(

        // Step 1: Find active and unlocked user
        {
            _id: userId,
            password: passwordHash,
            status: "ACTIVE",

            $expr: {
                $lte: [
                    {
                        $ifNull: ["$lockUntil", new Date(0)]
                    },
                    "$$NOW"
                ]
            }
        },

        // Step 2: Atomic update pipeline
        [
            {
                $set: {

                    failedLoginAttempts: {

                        $cond: [

                            // Reset attempts after an expired lock
                            {
                                $ne: [
                                    {
                                        $ifNull: ["$lockUntil", null]
                                    },
                                    null
                                ]
                            },

                            1,

                            // Otherwise increment attempts
                            {
                                $add: [
                                    {
                                        $ifNull: [
                                            "$failedLoginAttempts",
                                            0
                                        ]
                                    },
                                    1
                                ]
                            }
                        ]
                    }
                }
            },

            // Step 3: Lock account when limit is reached
            {
                $set: {

                    lockUntil: {

                        $cond: [

                            {
                                $gte: [
                                    "$failedLoginAttempts",
                                    AUTH_CONFIG.MAX_LOGIN_ATTEMPTS
                                ]
                            },

                            {
                                $add: [
                                    "$$NOW",
                                    AUTH_CONFIG.LOGIN_LOCK_DURATION
                                ]
                            },

                            null
                        ]
                    }
                }
            }
        ],

        // Step 4: Return updated document
        {
            returnDocument: "after",
            updatePipeline: true
        }

    ).select("_id +failedLoginAttempts +lockUntil");


    // Step 5: Handle restricted or changed account
    if (!updatedUser) {

        throw new AppError(
            "Unable to login. Please try again later",
            401
        );
    }


    // Step 6: Return internal login attempt information
    return {

        failedAttempts: updatedUser.failedLoginAttempts,

        remainingAttempts: Math.max(
            0,
            AUTH_CONFIG.MAX_LOGIN_ATTEMPTS -
            updatedUser.failedLoginAttempts
        ),

        isLocked: Boolean(updatedUser.lockUntil),

        lockUntil: updatedUser.lockUntil
    };
}


/**
 * Record successful login
 * Reset failed attempts and update last login timestamp
 */

async function recordSuccessfulLogin(userId, passwordHash) {

    if (!userId || !passwordHash) {
        throw new AppError("Invalid login context", 500);
    }

    // Step 1: Update only active and unlocked users
    const updatedUser = await userModel.findOneAndUpdate(

        {
            _id: userId,
            password: passwordHash,
            status: "ACTIVE",

            $expr: {
                $lte: [
                    {
                        $ifNull: ["$lockUntil", new Date(0)]
                    },
                    "$$NOW"
                ]
            }
        },

        // Step 2: Reset login security fields
        {
            $set: {
                failedLoginAttempts: 0,
                lockUntil: null
            },

            $currentDate: {
                lastLoginAt: true
            }
        },

        {
            returnDocument: "after",
            runValidators: true
        }

    ).select(
    "_id name email status isEmailVerified lastLoginAt tokenVersion"
);


    // Step 3: Prevent login if account state changed
    if (!updatedUser) {

        throw new AppError(
            "Unable to login. Please try again later",
            401
        );
    }

    return updatedUser;
}


// Export login security services
module.exports = {
    recordFailedLogin,
    recordSuccessfulLogin
};