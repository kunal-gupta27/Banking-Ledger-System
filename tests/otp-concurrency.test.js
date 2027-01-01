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
    generateOTPExpiry
} = require("../src/utils/otp.utils");


test("Concurrent OTP verification", async () => {

    let testUser;

    try {

        // Step 1: Connect to MongoDB
        await mongoose.connect(process.env.MONGO_URI, {
            family: 4,
            serverSelectionTimeoutMS: 15000
        });

        console.log("MongoDB Connected");


        // Step 2: Generate OTP
        const correctOTP = generateOTP();

        const hashedOTP = await hashOTP(correctOTP);


        // Step 3: Create temporary user
        testUser = await User.create({

            name: "Concurrency Test User",

            email: `otp-test-${crypto.randomUUID()}@example.com`,

            password: crypto.randomBytes(20).toString("hex"),

            emailOTPHash: hashedOTP,

            emailOTPExpiresAt: generateOTPExpiry(),

            emailOTPLastSentAt: new Date(),

            emailOTPAttempts: 0

        });

        console.log("Temporary test user created");


        // Step 4: Create concurrent requests
        const requests = [];

        for (let i = 0; i < 5; i++) {

            requests.push(
                otpService.verifyEmailOTP(
                    testUser._id,
                    correctOTP
                )
            );

        }

        console.log("5 concurrent requests initiated");


        // Step 5: Wait for all requests
        const results = await Promise.allSettled(requests);


        // Step 6: Count successful and rejected requests
        let successCount = 0;
        let failedCount = 0;

        for (let i = 0; i < results.length; i++) {

            const result = results[i];

            if (result.status === "fulfilled") {

                successCount++;

                assert.equal(result.value.success, true);

                console.log(
                    `Request ${i + 1}: SUCCESS`
                );

            } else {

                failedCount++;

                console.log(
                    `Request ${i + 1}:`,
                    result.reason.message
                );

                // Ensure rejection is an expected OTP error
                assert.equal(result.reason.statusCode, 400);

                assert.ok(
                    [
                        "Email is already verified",
                        "OTP is no longer valid or already used"
                    ].includes(result.reason.message)
                );

            }

        }


        // Step 7: Print results
        console.log("Total Requests:", results.length);

        console.log("Successful Requests:", successCount);

        console.log("Rejected Requests:", failedCount);


        // Step 8: Verify concurrency protection
        assert.equal(successCount, 1);

        assert.equal(failedCount, 4);


        // Step 9: Check final database state
        const finalUser = await User
            .findById(testUser._id)
            .select(
                "+emailOTPHash +emailOTPExpiresAt " +
                "+emailOTPAttempts +emailOTPLastSentAt"
            );

        assert.equal(finalUser.isEmailVerified, true);

        assert.equal(finalUser.emailOTPHash, null);

        assert.equal(finalUser.emailOTPExpiresAt, null);

        assert.equal(finalUser.emailOTPAttempts, 0);

        assert.equal(finalUser.emailOTPLastSentAt, null);

        assert.ok(finalUser.emailVerifiedAt instanceof Date);

        console.log("Database verification passed");

        console.log("Concurrency test passed");

    } finally {

        try {

            // Step 10: Cleanup temporary user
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