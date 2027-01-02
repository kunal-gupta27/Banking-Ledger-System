require("dotenv").config();

const { test } = require("node:test");
const assert = require("node:assert/strict");
const mongoose = require("mongoose");
const crypto = require("node:crypto");
const jwt = require("jsonwebtoken");
const express = require("express");
const { once } = require("node:events");


// Test environment configuration
process.env.NODE_ENV = "test";
process.env.EMAIL_ENABLED = "false";
process.env.JWT_SECRET = crypto.randomBytes(32).toString("hex");


// Import application and dependencies
const app = require("../src/app");
const User = require("../src/models/user.model");

const {
    authMiddleware
} = require("../src/middleware/auth.middleware");

const errorMiddleware = require(
    "../src/middleware/error.middleware"
);

const cookieParser = require("cookie-parser");


// Temporary test application
const testApp = express();

testApp.use(cookieParser());


// Protected endpoint available only during testing
testApp.get(
    "/test/protected",
    authMiddleware,
    (req, res) => {

        return res.status(200).json({
            success: true,
            userId: req.user._id.toString()
        });
    }
);


// Use actual Express application
testApp.use(app);


// Handle test endpoint errors
testApp.use(errorMiddleware);


// Temporary server
let server;
let baseURL;


// Login using actual HTTP request
async function login(email, password) {

    const response = await fetch(
        `${baseURL}/api/auth/login`,
        {
            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                email,
                password
            }),

            signal: AbortSignal.timeout(10000)
        }
    );

    const data = await response.json();

    const cookie = response.headers.get("set-cookie");

    return {
        status: response.status,
        data,
        cookie
    };
}


// Extract JWT from response cookie
function extractToken(cookie) {

    assert.ok(cookie, "Authentication cookie is missing");

    const match = cookie.match(/(?:^|;\s*)token=([^;]+)/);

    assert.ok(match, "JWT not found in cookie");

    return decodeURIComponent(match[1]);
}


// Access protected endpoint using JWT cookie
async function accessProtectedRoute(token) {

    const response = await fetch(
        `${baseURL}/test/protected`,
        {
            method: "GET",

            headers: {
                Cookie: `token=${token}`
            },

            signal: AbortSignal.timeout(10000)
        }
    );

    const data = await response.json();

    return {
        status: response.status,
        data
    };
}


/**
 * JWT invalidation integration test
 */

test("Complete JWT invalidation lifecycle", async (t) => {

    let testUserId;

    let oldToken;
    let newToken;

    const testEmail =
        `jwt-test-${crypto.randomUUID()}@example.com`;

    const originalPassword =
        crypto.randomBytes(24).toString("hex");

    const newPassword =
        crypto.randomBytes(24).toString("hex");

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


        // Start temporary HTTP server
        server = testApp.listen(0, "127.0.0.1");

        await once(server, "listening");

        const port = server.address().port;

        baseURL = `http://127.0.0.1:${port}`;

        console.log("Temporary HTTP server started");


        // Create temporary verified user
        const user = await User.create({
            name: "JWT Invalidation Test User",
            email: testEmail,
            password: originalPassword,
            isEmailVerified: true
        });

        testUserId = user._id;

        console.log("Temporary test user created");


        // Test 1: Initial token version
        await t.test("Initial token version is zero", async () => {

            const currentUser = await User
                .findById(testUserId)
                .select("+tokenVersion");

            assert.ok(currentUser);

            assert.equal(currentUser.tokenVersion, 0);

            console.log("Initial Token Version: 0");
        });


        // Test 2: Login with original password
        await t.test("Login with original password", async () => {

            const result = await login(
                testEmail,
                originalPassword
            );

            assert.equal(result.status, 200);
            assert.equal(result.data.success, true);

            assert.equal(result.data.token, undefined);
            assert.equal(result.data.user.tokenVersion, undefined);

            oldToken = extractToken(result.cookie);

            const decoded = jwt.verify(
                oldToken,
                process.env.JWT_SECRET,
                {
                    algorithms: ["HS256"]
                }
            );

            assert.equal(decoded.tokenVersion, 0);

            assert.equal(
                decoded.userId,
                testUserId.toString()
            );

            console.log("Original JWT generated successfully");
            console.log("Original JWT Version:", decoded.tokenVersion);
        });


        // Test 3: Access protected route with original JWT
        await t.test("Original JWT grants access", async () => {

            const result = await accessProtectedRoute(
                oldToken
            );

            assert.equal(result.status, 200);
            assert.equal(result.data.success, true);

            assert.equal(
                result.data.userId,
                testUserId.toString()
            );

            console.log("Original JWT accepted");
        });


        // Test 4: Change password
        await t.test("Password change increments token version", async () => {

            const currentUser = await User
                .findById(testUserId)
                .select("+password +tokenVersion");

            assert.ok(currentUser);

            currentUser.password = newPassword;

            await currentUser.save();

            const updatedUser = await User
                .findById(testUserId)
                .select("+tokenVersion +passwordChangedAt");

            assert.equal(updatedUser.tokenVersion, 1);

            assert.ok(
                updatedUser.passwordChangedAt instanceof Date
            );

            console.log("Password changed successfully");

            console.log(
                "Updated Token Version:",
                updatedUser.tokenVersion
            );
        });


        // Test 5: Reject original JWT after password change
        await t.test("Old JWT rejected after password change", async () => {

            const result = await accessProtectedRoute(
                oldToken
            );

            assert.equal(result.status, 401);
            assert.equal(result.data.success, false);

            assert.equal(
                result.data.message,
                "Session expired. Please login again"
            );

            console.log("Old JWT rejected successfully");
        });


        // Test 6: Reject original password
        await t.test("Old password login rejected", async () => {

            const result = await login(
                testEmail,
                originalPassword
            );

            assert.equal(result.status, 401);
            assert.equal(result.data.success, false);

            assert.equal(
                result.data.message,
                "Invalid email or password"
            );

            assert.equal(result.cookie, null);

            console.log("Old password rejected successfully");
        });


        // Test 7: Login using new password
        await t.test("Login with new password", async () => {

            const result = await login(
                testEmail,
                newPassword
            );

            assert.equal(result.status, 200);
            assert.equal(result.data.success, true);

            newToken = extractToken(result.cookie);

            const decoded = jwt.verify(
                newToken,
                process.env.JWT_SECRET,
                {
                    algorithms: ["HS256"]
                }
            );

            assert.equal(decoded.tokenVersion, 1);

            assert.equal(
                decoded.userId,
                testUserId.toString()
            );

            assert.ok(
                newToken !== oldToken,
                "Fresh JWT should differ from original JWT"
            );

            console.log("Fresh JWT generated successfully");
            console.log("Fresh JWT Version:", decoded.tokenVersion);
        });


        // Test 8: Fresh JWT grants access
        await t.test("Fresh JWT grants protected access", async () => {

            const result = await accessProtectedRoute(
                newToken
            );

            assert.equal(result.status, 200);
            assert.equal(result.data.success, true);

            assert.equal(
                result.data.userId,
                testUserId.toString()
            );

            console.log("Fresh JWT accepted successfully");
        });


        // Test 9: Old JWT remains invalid
        await t.test("Old JWT remains invalid after fresh login", async () => {

            const result = await accessProtectedRoute(
                oldToken
            );

            assert.equal(result.status, 401);
            assert.equal(result.data.success, false);

            assert.equal(
                result.data.message,
                "Session expired. Please login again"
            );

            console.log("Old JWT remains invalid");
        });


        // Test 10: Verify final database state
        await t.test("Verify final database security state", async () => {

            const currentUser = await User
                .findById(testUserId)
                .select("+tokenVersion +failedLoginAttempts +lockUntil");

            assert.ok(currentUser);

            assert.equal(currentUser.tokenVersion, 1);
            assert.equal(currentUser.failedLoginAttempts, 0);
            assert.equal(currentUser.lockUntil, null);

            assert.ok(currentUser.lastLoginAt instanceof Date);

            console.log("Final database state verified");
        });

    } finally {

        // Close temporary HTTP server
        try {

            if (server && server.listening) {

                await new Promise((resolve, reject) => {

                    server.close((error) => {

                        if (error) {
                            reject(error);
                            return;
                        }

                        resolve();
                    });
                });

                console.log("Temporary HTTP server closed");
            }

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
    }
});