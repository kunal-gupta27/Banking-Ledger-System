require("dotenv").config();

const { test, before, after, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const mongoose = require("mongoose");
const crypto = require("node:crypto");

const User = require("../src/models/user.model");

const {
    recordFailedLogin,
    recordSuccessfulLogin
} = require("../src/services/login.service");

const AUTH_CONFIG = require("../src/config/auth.config");


// Temporary test user
let testUserId;
let passwordHash;

const testEmail =
    `login-security-${crypto.randomUUID()}@example.com`;


// Connect database and create temporary test user
before(async () => {

    if (!process.env.MONGO_URI) {
        throw new Error("MONGO_URI is missing");
    }

    await mongoose.connect(process.env.MONGO_URI, {
        family: 4,
        serverSelectionTimeoutMS: 15000
    });

    console.log("MongoDB Connected");

    const user = await User.create({
        name: "Login Security Test User",
        email: testEmail,
        password: crypto.randomBytes(24).toString("hex"),
        isEmailVerified: true
    });

    testUserId = user._id;
    passwordHash = user.password;

    console.log("Temporary test user created");
});


// Reset test user before every test
beforeEach(async () => {

    await User.updateOne(
        {
            _id: testUserId,
            email: testEmail
        },
        {
            $set: {
                failedLoginAttempts: 0,
                lockUntil: null,
                lastLoginAt: null,
                status: "ACTIVE"
            }
        }
    );
});


// Fetch current login security information
async function getLoginState() {

    const user = await User.findById(testUserId)
        .select("+failedLoginAttempts +lockUntil lastLoginAt status");

    assert.ok(user, "Test user should exist");

    return user;
}


// Remove temporary test user and disconnect
after(async () => {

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
});


/**
 * Test 1: First failed login attempt
 */

test("Record first failed login attempt", async () => {

    const result = await recordFailedLogin(
        testUserId,
        passwordHash
    );

    assert.equal(result.failedAttempts, 1);
    assert.equal(result.remainingAttempts, 4);
    assert.equal(result.isLocked, false);
    assert.equal(result.lockUntil, null);

    const user = await getLoginState();

    assert.equal(user.failedLoginAttempts, 1);

    console.log("First failed login recorded");
});


/**
 * Test 2: Multiple failed login attempts
 */

test("Record four consecutive failed attempts", async () => {

    for (let i = 1; i <= 4; i++) {

        const result = await recordFailedLogin(
            testUserId,
            passwordHash
        );

        assert.equal(result.failedAttempts, i);

        assert.equal(
            result.remainingAttempts,
            AUTH_CONFIG.MAX_LOGIN_ATTEMPTS - i
        );

        assert.equal(result.isLocked, false);

        console.log(
            `Attempt ${i}: ${result.remainingAttempts} remaining`
        );
    }

    const user = await getLoginState();

    assert.equal(user.failedLoginAttempts, 4);
    assert.equal(user.lockUntil, null);
});


/**
 * Test 3: Fifth attempt locks account
 */

test("Lock account after five failed attempts", async () => {

    let result;

    for (let i = 1; i <= AUTH_CONFIG.MAX_LOGIN_ATTEMPTS; i++) {

        result = await recordFailedLogin(
            testUserId,
            passwordHash
        );
    }

    assert.equal(result.failedAttempts, 5);
    assert.equal(result.remainingAttempts, 0);
    assert.equal(result.isLocked, true);

    assert.ok(result.lockUntil instanceof Date);

    const remainingLockTime =
        result.lockUntil.getTime() - Date.now();

    assert.ok(remainingLockTime > 0);

    assert.ok(
        Math.abs(
            remainingLockTime - AUTH_CONFIG.LOGIN_LOCK_DURATION
        ) < 30000,
        "Account lock duration should be approximately 15 minutes"
    );

    const user = await getLoginState();

    assert.equal(user.failedLoginAttempts, 5);
    assert.ok(user.lockUntil > new Date());

    console.log("Account locked successfully");
});


/**
 * Test 4: Reject failed attempts during active lock
 */

test("Reject additional failed attempts during lock", async () => {

    const lockTime = new Date(
        Date.now() + AUTH_CONFIG.LOGIN_LOCK_DURATION
    );

    await User.updateOne(
        { _id: testUserId },
        {
            $set: {
                failedLoginAttempts: 5,
                lockUntil: lockTime
            }
        }
    );

    await assert.rejects(

        recordFailedLogin(testUserId, passwordHash),

        (error) => {

            assert.equal(error.statusCode, 401);

            return true;
        }
    );

    const user = await getLoginState();

    assert.equal(user.failedLoginAttempts, 5);

    assert.equal(
        user.lockUntil.getTime(),
        lockTime.getTime()
    );

    console.log("Additional failed attempt rejected");
});


/**
 * Test 5: Reject successful login during lock
 */

test("Reject successful login update during lock", async () => {

    await User.updateOne(
        { _id: testUserId },
        {
            $set: {
                failedLoginAttempts: 5,
                lockUntil: new Date(
                    Date.now() + AUTH_CONFIG.LOGIN_LOCK_DURATION
                )
            }
        }
    );

    await assert.rejects(

        recordSuccessfulLogin(testUserId, passwordHash),

        (error) => {

            assert.equal(error.statusCode, 401);

            return true;
        }
    );

    const user = await getLoginState();

    assert.equal(user.failedLoginAttempts, 5);
    assert.equal(user.lastLoginAt, null);
    assert.ok(user.lockUntil > new Date());

    console.log("Login rejected during account lock");
});


/**
 * Test 6: Successful login resets failed attempts
 */

test("Reset failed attempts after successful login", async () => {

    await recordFailedLogin(testUserId, passwordHash);
    await recordFailedLogin(testUserId, passwordHash);
    await recordFailedLogin(testUserId, passwordHash);

    const beforeLogin = await getLoginState();

    assert.equal(beforeLogin.failedLoginAttempts, 3);

    await recordSuccessfulLogin(
        testUserId,
        passwordHash
    );

    const user = await getLoginState();

    assert.equal(user.failedLoginAttempts, 0);
    assert.equal(user.lockUntil, null);
    assert.ok(user.lastLoginAt instanceof Date);

    console.log("Failed login attempts reset");
});


/**
 * Test 7: Successful login after lock expiration
 */

test("Allow successful login after lock expires", async () => {

    await User.updateOne(
        { _id: testUserId },
        {
            $set: {
                failedLoginAttempts: 5,
                lockUntil: new Date(Date.now() - 60000)
            }
        }
    );

    const result = await recordSuccessfulLogin(
        testUserId,
        passwordHash
    );

    assert.ok(result);

    const user = await getLoginState();

    assert.equal(user.failedLoginAttempts, 0);
    assert.equal(user.lockUntil, null);
    assert.ok(user.lastLoginAt instanceof Date);

    console.log("Expired lock cleared successfully");
});


/**
 * Test 8: Failed login after lock expiration
 */

test("Restart failed attempts after lock expires", async () => {

    await User.updateOne(
        { _id: testUserId },
        {
            $set: {
                failedLoginAttempts: 5,
                lockUntil: new Date(Date.now() - 60000)
            }
        }
    );

    const result = await recordFailedLogin(
        testUserId,
        passwordHash
    );

    assert.equal(result.failedAttempts, 1);
    assert.equal(result.remainingAttempts, 4);
    assert.equal(result.isLocked, false);

    const user = await getLoginState();

    assert.equal(user.failedLoginAttempts, 1);
    assert.equal(user.lockUntil, null);

    console.log("Failed attempts restarted from one");
});


/**
 * Test 9: Concurrent failed login attempts
 */

test("Enforce login limit during concurrent requests", async () => {

    const requests = [];

    for (let i = 0; i < 10; i++) {

        requests.push(
            recordFailedLogin(testUserId, passwordHash)
        );
    }

    console.log("10 concurrent requests initiated");

    const results = await Promise.allSettled(requests);

    const successful = results.filter(
        result => result.status === "fulfilled"
    );

    const rejected = results.filter(
        result => result.status === "rejected"
    );

    console.log("Recorded attempts:", successful.length);
    console.log("Rejected attempts:", rejected.length);

    assert.equal(successful.length, 5);
    assert.equal(rejected.length, 5);

    for (const result of rejected) {
        assert.equal(result.reason.statusCode, 401);
    }

    const recordedCounts = successful
        .map(result => result.value.failedAttempts)
        .sort((a, b) => a - b);

    assert.deepEqual(recordedCounts, [1, 2, 3, 4, 5]);

    const user = await getLoginState();

    assert.equal(user.failedLoginAttempts, 5);
    assert.ok(user.lockUntil > new Date());

    console.log("Concurrency protection verified");
});


/**
 * Test 10: Blocked account restriction
 */

test("Reject login updates for blocked users", async () => {

    await User.updateOne(
        { _id: testUserId },
        {
            $set: {
                status: "BLOCKED"
            }
        }
    );

    await assert.rejects(
        recordSuccessfulLogin(testUserId, passwordHash),
        { statusCode: 401 }
    );

    await assert.rejects(
        recordFailedLogin(testUserId, passwordHash),
        { statusCode: 401 }
    );

    const user = await getLoginState();

    assert.equal(user.lastLoginAt, null);
    assert.equal(user.failedLoginAttempts, 0);

    console.log("Blocked account restriction verified");
});


/**
 * Test 11: Suspended account restriction
 */

test("Reject login updates for suspended users", async () => {

    await User.updateOne(
        { _id: testUserId },
        {
            $set: {
                status: "SUSPENDED"
            }
        }
    );

    await assert.rejects(
        recordSuccessfulLogin(testUserId, passwordHash),
        { statusCode: 401 }
    );

    const user = await getLoginState();

    assert.equal(user.lastLoginAt, null);

    console.log("Suspended account restriction verified");
});


/**
 * Test 12: Reject stale password hash
 */

test("Reject login update with stale password hash", async () => {

    const staleHash = "invalid-outdated-password-hash";

    await assert.rejects(
        recordSuccessfulLogin(testUserId, staleHash),
        { statusCode: 401 }
    );

    await assert.rejects(
        recordFailedLogin(testUserId, staleHash),
        { statusCode: 401 }
    );

    const user = await getLoginState();

    assert.equal(user.failedLoginAttempts, 0);
    assert.equal(user.lastLoginAt, null);

    console.log("Stale password hash rejected");
});