const userModel = require("../models/user.model");
const generateOTP = require("../utils/generateOTP");
const AppError = require("../utils/AppError");
const emailService = require("./email.service");

const {
    hashOTP,
    compareOTP,
    generateOTPExpiry,
    isOTPExpired,
    OTP_RESEND_COOLDOWN,
    MAX_OTP_ATTEMPTS
} = require("../utils/otp.utils");


// ==========================================
// SEND VERIFICATION OTP
// ==========================================

async function sendVerificationOTP(userId) {

    // Step 1: Find user
    const user = await userModel.findById(userId);

    if (!user) {
        throw new AppError("User not found", 404);
    }


    // Step 2: Check user status
    if (user.status !== "ACTIVE") {

        throw new AppError(
            "User account is not active",
            403
        );

    }


    // Step 3: Check email verification
    if (user.isEmailVerified) {

        throw new AppError(
            "Email is already verified",
            400
        );

    }


    // Step 4: Generate OTP
    const otp = generateOTP();


    // Step 5: Hash OTP
    const hashedOTP = await hashOTP(otp);


    // Step 6: Generate expiration time
    const expiryTime = generateOTPExpiry();

    const now = new Date();

    const cooldownTime = new Date(
        now.getTime() - OTP_RESEND_COOLDOWN
    );


    // Step 7: Atomically store OTP and enforce cooldown
    const updatedUser = await userModel.findOneAndUpdate(
        {
            _id: userId,
            email: user.email,
            status: "ACTIVE",
            isEmailVerified: { $ne: true },

            $and: [
                {
                    $or: [
                        {
                            emailOTPLastSentAt: null
                        },
                        {
                            emailOTPLastSentAt: {
                                $lte: cooldownTime
                            }
                        }
                    ]
                },
                {
                    $or: [
                        {
                            emailOTPAttempts: null
                        },
                        {
                            emailOTPAttempts: {
                                $lt: MAX_OTP_ATTEMPTS
                            }
                        },
                        {
                            emailOTPExpiresAt: {
                                $lte: now
                            }
                        }
                    ]
                }
            ]
        },
        {
            $set: {
                emailOTPHash: hashedOTP,
                emailOTPExpiresAt: expiryTime,
                emailOTPLastSentAt: now,
                emailOTPAttempts: 0
            }
        },
        {
            returnDocument: "after",
            runValidators: true
        }
    );


    // Step 8: Handle restricted resend requests
    if (!updatedUser) {

        throw new AppError(
            "OTP cannot be sent right now. Please try again later.",
            429
        );

    }


    // Step 9: Send OTP email
    let emailResult;

    try {

        emailResult = await emailService.sendOTPEmail(
            updatedUser.email,
            otp
        );

    } catch (error) {

        emailResult = {
            success: false
        };

    }


    // Step 10: Handle email failure
    if (!emailResult?.success) {

        await userModel.updateOne(
            {
                _id: userId,
                emailOTPHash: hashedOTP
            },
            {
                $set: {
                    emailOTPHash: null,
                    emailOTPExpiresAt: null
                }
            }
        );

        throw new AppError(
            "Unable to send verification email",
            503
        );

    }


    // Step 11: Return successful result
    return {
        success: true,
        message: "Verification OTP sent successfully",
        expiresIn: "5 minutes"
    };

}


// ==========================================
// VERIFY EMAIL OTP
// ==========================================

async function verifyEmailOTP(userId, enteredOTP) {

    // Step 1: Validate OTP format
    if (
        typeof enteredOTP !== "string" ||
        !/^[0-9]{6}$/.test(enteredOTP)
    ) {

        throw new AppError(
            "Invalid OTP format",
            400
        );

    }


    // Step 2: Find user with OTP information
    const user = await userModel.findById(userId)
        .select(
            "+emailOTPHash +emailOTPExpiresAt " +
            "+emailOTPAttempts +emailOTPLastSentAt"
        );

    if (!user) {

        throw new AppError(
            "User not found",
            404
        );

    }


    // Step 3: Check user status
    if (user.status !== "ACTIVE") {

        throw new AppError(
            "User account is not active",
            403
        );

    }


    // Step 4: Check existing verification
    if (user.isEmailVerified) {

        throw new AppError(
            "Email is already verified",
            400
        );

    }


    // Step 5: Check whether OTP exists
    if (!user.emailOTPHash) {

        throw new AppError(
            "Please request a verification OTP",
            400
        );

    }


    // Step 6: Check OTP expiration
    if (isOTPExpired(user.emailOTPExpiresAt)) {

        throw new AppError(
            "OTP expired. Please request a new OTP",
            400
        );

    }


    // Step 7: Check maximum attempts
    if (user.emailOTPAttempts >= MAX_OTP_ATTEMPTS) {

        throw new AppError(
            "Maximum OTP attempts exceeded",
            429
        );

    }


    // Step 8: Compare entered OTP with stored hash
    const isValidOTP = await compareOTP(
        enteredOTP,
        user.emailOTPHash
    );


    // Step 9: Prepare atomic verification conditions
    const verificationFilter = {

        _id: userId,

        email: user.email,

        status: "ACTIVE",

        isEmailVerified: {
            $ne: true
        },

        emailOTPHash: user.emailOTPHash,

        emailOTPExpiresAt: {
            $gt: new Date()
        },

        emailOTPAttempts: {
            $lt: MAX_OTP_ATTEMPTS
        }

    };


    // Step 10: Handle incorrect OTP
    if (!isValidOTP) {

        const updatedUser = await userModel.findOneAndUpdate(
            verificationFilter,
            {
                $inc: {
                    emailOTPAttempts: 1
                }
            },
            {
                returnDocument: "after",
                runValidators: true
            }
        ).select("+emailOTPAttempts");


        if (!updatedUser) {

            throw new AppError(
                "OTP is no longer valid",
                400
            );

        }


        // Check maximum failed attempts
        if (
            updatedUser.emailOTPAttempts >= MAX_OTP_ATTEMPTS
        ) {

            throw new AppError(
                "Maximum OTP attempts exceeded",
                429
            );

        }


        // Calculate remaining attempts
        const remainingAttempts =
            MAX_OTP_ATTEMPTS - updatedUser.emailOTPAttempts;


        throw new AppError(
            `Incorrect OTP. ${remainingAttempts} attempts remaining`,
            400
        );

    }


    // Step 11: Verify email and clear OTP information
    const verifiedUser = await userModel.findOneAndUpdate(
        verificationFilter,
        {
            $set: {
                isEmailVerified: true,
                emailVerifiedAt: new Date(),
                emailOTPHash: null,
                emailOTPExpiresAt: null,
                emailOTPAttempts: 0,
                emailOTPLastSentAt: null
            }
        },
        {
            returnDocument: "after",
            runValidators: true
        }
    );


    // Step 12: Prevent duplicate OTP verification
    if (!verifiedUser) {

        throw new AppError(
            "OTP is no longer valid or already used",
            400
        );

    }


    // Step 13: Return successful response
    return {
        success: true,
        message: "Email verified successfully",
        isEmailVerified: verifiedUser.isEmailVerified,
        emailVerifiedAt: verifiedUser.emailVerifiedAt
    };

}


// ==========================================
// EXPORT OTP SERVICES
// ==========================================

module.exports = {
    sendVerificationOTP,
    verifyEmailOTP
};