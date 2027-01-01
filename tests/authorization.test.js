const { test } = require("node:test");
const assert = require("node:assert/strict");
const jwt = require("jsonwebtoken");
const crypto = require("node:crypto");

// Generate temporary JWT secret for testing
process.env.JWT_SECRET = crypto.randomBytes(32).toString("hex");

const userModel = require("../src/models/user.model");

const {
    authMiddleware,
    requireVerifiedEmail,
    requireSystemUser
} = require("../src/middleware/auth.middleware");


// Temporary test user ID
const userId = "507f1f77bcf86cd799439011";


// Generate test JWT
function generateTestToken(expiresIn = "15m") {

    return jwt.sign(
        { userId },
        process.env.JWT_SECRET,
        { expiresIn }
    );
}


// Create mock request
function createMockRequest(token) {

    return {
        cookies: token ? { token } : {},
        headers: {}
    };
}


// Prevent unauthorized requests from reaching next middleware
function unexpectedNext() {
    assert.fail("Request should have been rejected");
}


/**
 * Test 1: Missing JWT token
 */

test("Reject request without JWT token", async () => {

    const req = createMockRequest();

    await assert.rejects(
        authMiddleware(req, {}, unexpectedNext),
        (error) => {

            assert.equal(error.statusCode, 401);

            assert.equal(
                error.message,
                "Unauthorized access, token is missing"
            );

            return true;
        }
    );
});


/**
 * Test 2: Invalid JWT token
 */

test("Reject invalid JWT token", async () => {

    const req = createMockRequest("invalid-token");

    await assert.rejects(
        authMiddleware(req, {}, unexpectedNext),
        (error) => {

            assert.equal(
                error.name,
                "JsonWebTokenError"
            );

            return true;
        }
    );
});


/**
 * Test 3: Expired JWT token
 */

test("Reject expired JWT token", async () => {

    const token = generateTestToken("-10s");

    const req = createMockRequest(token);

    await assert.rejects(
        authMiddleware(req, {}, unexpectedNext),
        (error) => {

            assert.equal(
                error.name,
                "TokenExpiredError"
            );

            return true;
        }
    );
});


/**
 * Test 4: Blocked user
 */

test("Reject blocked user", async (t) => {

    t.mock.method(userModel, "findById", async () => {

        return {
            _id: userId,
            status: "BLOCKED"
        };
    });

    const req = createMockRequest(generateTestToken());

    await assert.rejects(
        authMiddleware(req, {}, unexpectedNext),
        (error) => {

            assert.equal(error.statusCode, 403);

            assert.equal(
                error.message,
                "Your account is not active"
            );

            return true;
        }
    );
});


/**
 * Test 5: Suspended user
 */

test("Reject suspended user", async (t) => {

    t.mock.method(userModel, "findById", async () => {

        return {
            _id: userId,
            status: "SUSPENDED"
        };
    });

    const req = createMockRequest(generateTestToken());

    await assert.rejects(
        authMiddleware(req, {}, unexpectedNext),
        (error) => {

            assert.equal(error.statusCode, 403);

            assert.equal(
                error.message,
                "Your account is not active"
            );

            return true;
        }
    );
});


/**
 * Test 6: Unverified email
 */

test("Reject unverified user", () => {

    const req = {
        user: {
            _id: userId,
            status: "ACTIVE",
            isEmailVerified: false
        }
    };

    assert.throws(
        () => requireVerifiedEmail(
            req,
            {},
            unexpectedNext
        ),
        (error) => {

            assert.equal(error.statusCode, 403);

            assert.equal(
                error.message,
                "Please verify your email before accessing banking services"
            );

            return true;
        }
    );
});


/**
 * Test 7: Verified email
 */

test("Allow verified user", () => {

    const req = {
        user: {
            _id: userId,
            status: "ACTIVE",
            isEmailVerified: true
        }
    };

    let nextCalls = 0;

    requireVerifiedEmail(req, {}, () => {
        nextCalls++;
    });

    assert.equal(nextCalls, 1);
});


/**
 * Test 8: Normal user system access
 */

test("Reject normal user from system operations", async (t) => {

    t.mock.method(userModel, "exists", async (filter) => {

        assert.equal(filter._id, userId);
        assert.equal(filter.systemUser, true);
        assert.equal(filter.status, "ACTIVE");
        assert.equal(filter.isEmailVerified, true);

        return null;
    });

    const req = {
        user: {
            _id: userId,
            isEmailVerified: true
        }
    };

    await assert.rejects(
        requireSystemUser(req, {}, unexpectedNext),
        (error) => {

            assert.equal(error.statusCode, 403);

            assert.equal(
                error.message,
                "Access denied. System user permission required"
            );

            return true;
        }
    );
});


/**
 * Test 9: Authorized system user
 */

test("Allow authorized system user", async (t) => {

    t.mock.method(userModel, "exists", async (filter) => {

        assert.equal(filter._id, userId);
        assert.equal(filter.systemUser, true);
        assert.equal(filter.status, "ACTIVE");
        assert.equal(filter.isEmailVerified, true);

        return {
            _id: userId
        };
    });

    const req = {
        user: {
            _id: userId,
            isEmailVerified: true
        }
    };

    let nextCalls = 0;

    await requireSystemUser(req, {}, () => {
        nextCalls++;
    });

    assert.equal(nextCalls, 1);
});


/**
 * Test 10: Valid authenticated user
 */

test("Authenticate active user successfully", async (t) => {

    const mockUser = {
        _id: userId,
        status: "ACTIVE",
        isEmailVerified: true
    };

    t.mock.method(userModel, "findById", async (id) => {

        assert.equal(id, userId);

        return mockUser;
    });

    const req = createMockRequest(generateTestToken());

    let nextCalls = 0;

    await authMiddleware(req, {}, () => {
        nextCalls++;
    });

    assert.equal(nextCalls, 1);

    assert.deepEqual(req.user, mockUser);
});


/**
 * Test 11: Deleted or nonexistent user
 */

test("Reject nonexistent user", async (t) => {

    t.mock.method(userModel, "findById", async () => {
        return null;
    });

    const req = createMockRequest(generateTestToken());

    await assert.rejects(
        authMiddleware(req, {}, unexpectedNext),
        (error) => {

            assert.equal(error.statusCode, 401);

            assert.equal(
                error.message,
                "Unauthorized access, user not found"
            );

            return true;
        }
    );
});


/**
 * Test 12: Bearer token authentication
 */

test("Authenticate user using Bearer token", async (t) => {

    const mockUser = {
        _id: userId,
        status: "ACTIVE",
        isEmailVerified: true
    };

    t.mock.method(userModel, "findById", async (id) => {

        assert.equal(id, userId);

        return mockUser;
    });

    const req = {
        cookies: {},
        headers: {
            authorization: `Bearer ${generateTestToken()}`
        }
    };

    let nextCalls = 0;

    await authMiddleware(req, {}, () => {
        nextCalls++;
    });

    assert.equal(nextCalls, 1);

    assert.deepEqual(req.user, mockUser);
});