require("dotenv").config();

process.env.EMAIL_ENABLED = "false";

const mongoose = require("mongoose");
const crypto = require("node:crypto");
const assert = require("node:assert/strict");
const test = require("node:test");

const User = require("../src/models/user.model");
const otpService = require("../src/services/otp.service");
const generateOTP = require("../src/utils/generateOTP");

const {
    hashOTP,
    generateOTPExpiry,
    MAX_OTP_ATTEMPTS
} = require("../src/utils/otp.utils");


test("OTP maximum attempts enforcement", async () => {

    let testUser;

    try {

        // Connect to database
        await mongoose.connect(process.env.MONGO_URI, {
            family: 4,
            serverSelectionTimeoutMS: 15000
        });

        console.log("MongoDB Connected");


        // Generate test OTP
        const correctOTP = generateOTP();

        const hashedOTP = await hashOTP(correctOTP);


        // Create temporary test user
        testUser = await User.create({

            name: "OTP Test User",

            email: `otp-test-${crypto.randomUUID()}@example.com`,

            password: crypto.randomBytes(20).toString("hex"),

            emailOTPHash: hashedOTP,

            emailOTPExpiresAt: generateOTPExpiry(),

            emailOTPLastSentAt: new Date(),

            emailOTPAttempts: 0

        });

        console.log("Temporary test user created");


        // Test incorrect OTP attempts
        for (let i = 1; i <= MAX_OTP_ATTEMPTS; i++) {

            const expectedStatus =
                i === MAX_OTP_ATTEMPTS ? 429 : 400;

            await assert.rejects(

                otpService.verifyEmailOTP(
                    testUser._id,
                    "000000"
                ),

                (error) => {

                    console.log(
                        `Attempt ${i}:`,
                        error.message
                    );

                    return error.statusCode === expectedStatus;
                }
            );

            const updatedUser = await User
                .findById(testUser._id)
                .select("+emailOTPAttempts");

            assert.equal(
                updatedUser.emailOTPAttempts,
                i
            );

        }


        // Try correct OTP after maximum attempts
        await assert.rejects(

            otpService.verifyEmailOTP(
                testUser._id,
                correctOTP
            ),

            (error) => {

                console.log(
                    "Correct OTP after limit:",
                    error.message
                );

                return error.statusCode === 429;
            }
        );


        // Verify final database state
        const finalUser = await User
            .findById(testUser._id)
            .select("+emailOTPAttempts");

        assert.equal(
            finalUser.emailOTPAttempts,
            MAX_OTP_ATTEMPTS
        );

        assert.equal(
            finalUser.isEmailVerified,
            false
        );

        console.log("Maximum attempts test passed");

    } finally {

        try {

            // Remove only the temporary test user
            if (testUser) {

                await User.deleteOne({
                    _id: testUser._id,
                    email: testUser.email
                });

                console.log("Temporary test user removed");
            }

        } finally {

            await mongoose.disconnect();

        }
    }

});