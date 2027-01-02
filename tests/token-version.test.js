require("dotenv").config();

const { test } = require("node:test");
const assert = require("node:assert/strict");
const mongoose = require("mongoose");
const crypto = require("node:crypto");

const User = require("../src/models/user.model");


test("Token version database lifecycle", async (t) => {

    let testUserId;

    const testEmail =
        `token-version-${crypto.randomUUID()}@example.com`;

    const password1 = crypto.randomBytes(24).toString("hex");
    const password2 = crypto.randomBytes(24).toString("hex");
    const password3 = crypto.randomBytes(24).toString("hex");

    try {

        // Connect to MongoDB
        if (!process.env.MONGO_URI) {
            throw new Error("MONGO_URI is missing");
        }

        await mongoose.connect(process.env.MONGO_URI, {
            family: 4,
            serverSelectionTimeoutMS: 15000
        });

        console.log("MongoDB Connected");


        // Create temporary test user
        const user = await User.create({
            name: "Token Version Test",
            email: testEmail,
            password: password1
        });

        testUserId = user._id;

        console.log("Temporary test user created");


        // Fetch security fields from database
        async function getUser() {

            const currentUser = await User
                .findById(testUserId)
                .select("+password +tokenVersion +passwordChangedAt");

            assert.ok(currentUser);

            return currentUser;
        }


        // Test 1: Initial token version
        await t.test("Initial token version is zero", async () => {

            const currentUser = await getUser();

            assert.equal(currentUser.tokenVersion, 0);
            assert.equal(currentUser.passwordChangedAt, null);

            console.log("Initial Token Version:", currentUser.tokenVersion);
        });


        // Test 2: First password change
        await t.test("First password change increments version", async () => {

            const currentUser = await getUser();

            currentUser.password = password2;

            await currentUser.save();

            const updatedUser = await getUser();

            assert.equal(updatedUser.tokenVersion, 1);

            console.log(
                "First Password Change:",
                updatedUser.tokenVersion
            );
        });


        // Test 3: Password modification timestamp
        await t.test("Password change timestamp is recorded", async () => {

            const currentUser = await getUser();

            assert.ok(
                currentUser.passwordChangedAt instanceof Date
            );

            console.log(
                "Password Changed At:",
                currentUser.passwordChangedAt
            );
        });


        // Test 4: Old password rejection
        await t.test("Old password is rejected", async () => {

            const currentUser = await getUser();

            const result = await currentUser.comparePassword(
                password1
            );

            assert.equal(result, false);

            console.log("Old Password Accepted:", result);
        });


        // Test 5: New password acceptance
        await t.test("New password is accepted", async () => {

            const currentUser = await getUser();

            const result = await currentUser.comparePassword(
                password2
            );

            assert.equal(result, true);

            console.log("New Password Accepted:", result);
        });


        // Test 6: Second password change
        await t.test("Second password change increments version", async () => {

            const currentUser = await getUser();

            currentUser.password = password3;

            await currentUser.save();

            const updatedUser = await getUser();

            assert.equal(updatedUser.tokenVersion, 2);

            console.log(
                "Second Password Change:",
                updatedUser.tokenVersion
            );
        });


        // Test 7: Normal profile update
        await t.test("Profile update preserves token version", async () => {

            const currentUser = await getUser();

            const previousVersion = currentUser.tokenVersion;

            const previousTimestamp =
                currentUser.passwordChangedAt.getTime();

            currentUser.name = "Updated Test User";

            await currentUser.save();

            const updatedUser = await getUser();

            assert.equal(
                updatedUser.tokenVersion,
                previousVersion
            );

            assert.equal(
                updatedUser.passwordChangedAt.getTime(),
                previousTimestamp
            );

            console.log("Token version unchanged after name update");
        });


        // Test 8: Hidden security fields
        await t.test("Security fields are hidden by default", async () => {

            const currentUser = await User.findById(testUserId);

            assert.ok(currentUser);

            assert.equal(currentUser.tokenVersion, undefined);
            assert.equal(currentUser.password, undefined);
            assert.equal(currentUser.passwordChangedAt, undefined);

            console.log("Security fields hidden successfully");
        });

    } finally {

        // Remove temporary test user
        try {

            if (testUserId) {

                const result = await User.deleteOne({
                    _id: testUserId,
                    email: testEmail
                });

                assert.equal(result.deletedCount, 1);

                console.log("Temporary test user removed");
            }

        } finally {

            await mongoose.disconnect();

            console.log("MongoDB Disconnected");
        }
    }
});