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


// Generate versioned test JWT
function generateTestToken(
    expiresIn = "15m",
    tokenVersion = 0
) {

    return jwt.sign(
        {
            userId,
            tokenVersion
        },
        process.env.JWT_SECRET,
        {
            algorithm: "HS256",
            expiresIn
        }
    );
}


// Create mock request
function createMockRequest(token) {

    return {
        cookies: token ? { token } : {},
        headers: {}
    };
}


// Create mock user
function createMockUser(overrides = {}) {

    return {
        _id: userId,
        status: "ACTIVE",
        isEmailVerified: true,
        tokenVersion: 0,
        ...overrides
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
        {
            statusCode: 401,
            message: "Unauthorized access, token is missing"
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
        {
            name: "JsonWebTokenError"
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
        {
            name: "TokenExpiredError"
        }
    );
});


/**
 * Test 4: Blocked user
 */

test("Reject blocked user", async (t) => {

    t.mock.method(userModel, "findById", async () => {

        return createMockUser({
            status: "BLOCKED"
        });
    });

    const req = createMockRequest(generateTestToken());

    await assert.rejects(
        authMiddleware(req, {}, unexpectedNext),
        {
            statusCode: 403,
            message: "Your account is not active"
        }
    );
});


/**
 * Test 5: Suspended user
 */

test("Reject suspended user", async (t) => {

    t.mock.method(userModel, "findById", async () => {

        return createMockUser({
            status: "SUSPENDED"
        });
    });

    const req = createMockRequest(generateTestToken());

    await assert.rejects(
        authMiddleware(req, {}, unexpectedNext),
        {
            statusCode: 403,
            message: "Your account is not active"
        }
    );
});


/**
 * Test 6: Unverified email
 */

test("Reject unverified user", () => {

    const req = {
        user: createMockUser({
            isEmailVerified: false
        })
    };

    assert.throws(
        () => requireVerifiedEmail(
            req,
            {},
            unexpectedNext
        ),
        {
            statusCode: 403,
            message:
                "Please verify your email before accessing banking services"
        }
    );
});


/**
 * Test 7: Verified email
 */

test("Allow verified user", () => {

    const req = {
        user: createMockUser()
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
        user: createMockUser()
    };

    await assert.rejects(
        requireSystemUser(req, {}, unexpectedNext),
        {
            statusCode: 403,
            message:
                "Access denied. System user permission required"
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
        user: createMockUser()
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

    const mockUser = createMockUser();

    t.mock.method(
        userModel,
        "findById",
        async (id, projection) => {

            assert.equal(id, userId);
            assert.equal(projection, "+tokenVersion");

            return mockUser;
        }
    );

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
        {
            statusCode: 401,
            message: "Unauthorized access, user not found"
        }
    );
});


/**
 * Test 12: Bearer token authentication
 */

test("Authenticate user using Bearer token", async (t) => {

    const mockUser = createMockUser();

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


/**
 * Test 13: Matching token version
 */

test("Allow JWT with matching token version", async (t) => {

    const mockUser = createMockUser({
        tokenVersion: 3
    });

    t.mock.method(userModel, "findById", async () => {
        return mockUser;
    });

    const token = generateTestToken("15m", 3);

    const req = createMockRequest(token);

    let nextCalls = 0;

    await authMiddleware(req, {}, () => {
        nextCalls++;
    });

    assert.equal(nextCalls, 1);
    assert.equal(req.user.tokenVersion, 3);

    console.log("Matching token version accepted");
});


/**
 * Test 14: Old JWT after password change
 */

test("Reject JWT with outdated token version", async (t) => {

    // Current database version
    const mockUser = createMockUser({
        tokenVersion: 2
    });

    t.mock.method(userModel, "findById", async () => {
        return mockUser;
    });

    // Old JWT version
    const token = generateTestToken("15m", 1);

    const req = createMockRequest(token);

    await assert.rejects(
        authMiddleware(req, {}, unexpectedNext),
        {
            statusCode: 401,
            message: "Session expired. Please login again"
        }
    );

    assert.equal(req.user, undefined);

    console.log("Outdated token version rejected");
});


/**
 * Test 15: Missing token version
 */

test("Reject JWT without token version", async (t) => {

    const findUser = t.mock.method(
        userModel,
        "findById",
        async () => createMockUser()
    );

    const token = jwt.sign(
        {
            userId
        },
        process.env.JWT_SECRET,
        {
            algorithm: "HS256",
            expiresIn: "15m"
        }
    );

    const req = createMockRequest(token);

    await assert.rejects(
        authMiddleware(req, {}, unexpectedNext),
        {
            statusCode: 401,
            message: "Invalid authentication token"
        }
    );

    assert.equal(findUser.mock.callCount(), 0);

    console.log("Missing token version rejected");
});


/**
 * Test 16: Negative token version
 */

test("Reject JWT with negative token version", async (t) => {

    const findUser = t.mock.method(
        userModel,
        "findById",
        async () => createMockUser()
    );

    const token = generateTestToken("15m", -1);

    const req = createMockRequest(token);

    await assert.rejects(
        authMiddleware(req, {}, unexpectedNext),
        {
            statusCode: 401,
            message: "Invalid authentication token"
        }
    );

    assert.equal(findUser.mock.callCount(), 0);

    console.log("Negative token version rejected");
});


/**
 * Test 17: Invalid token version data type
 */

test("Reject JWT with invalid token version type", async (t) => {

    const findUser = t.mock.method(
        userModel,
        "findById",
        async () => createMockUser()
    );

    const token = generateTestToken("15m", "1");

    const req = createMockRequest(token);

    await assert.rejects(
        authMiddleware(req, {}, unexpectedNext),
        {
            statusCode: 401,
            message: "Invalid authentication token"
        }
    );

    assert.equal(findUser.mock.callCount(), 0);

    console.log("Invalid token version type rejected");
});