const {
    test,
    before,
    after
} = require("node:test");

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { once } = require("node:events");
const { setTimeout: delay } = require("node:timers/promises");


// Test environment configuration
process.env.NODE_ENV = "test";
process.env.EMAIL_ENABLED = "false";
process.env.JWT_SECRET = crypto.randomBytes(32).toString("hex");


// Import Express application
const app = require("../src/app");


// Temporary server configuration
let server;
let baseURL;


// Start temporary HTTP server
before(async () => {

    server = app.listen(0, "127.0.0.1");

    await once(server, "listening");

    const port = server.address().port;

    baseURL = `http://127.0.0.1:${port}`;

    console.log("Temporary test server started");
});


// Close temporary HTTP server
after(async () => {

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

        console.log("Temporary test server closed");
    }
});


// Helper function to send HTTP requests
async function sendRequest(path, method = "POST") {

    const options = {
        method,
        headers: {
            "Content-Type": "application/json"
        },
        signal: AbortSignal.timeout(5000)
    };

    // Empty body prevents valid registration or login
    if (method !== "GET") {
        options.body = JSON.stringify({});
    }

    const response = await fetch(
        `${baseURL}${path}`,
        options
    );

    const data = await response.json();

    return {
        status: response.status,
        headers: response.headers,
        data
    };
}


// Helper function to test individual rate limiters
async function testEndpointLimit(
    path,
    limit,
    expectedStatus,
    expectedMessage
) {

    // Send requests within allowed limit
    for (let i = 1; i <= limit; i++) {

        const response = await sendRequest(path);

        assert.equal(
            response.status,
            expectedStatus,
            `Unexpected response on request ${i}`
        );
    }

    // Send one additional request
    const blockedResponse = await sendRequest(path);

    assert.equal(blockedResponse.status, 429);
    assert.equal(blockedResponse.data.success, false);
    assert.equal(blockedResponse.data.status, "fail");

    assert.equal(
        blockedResponse.data.message,
        expectedMessage
    );

    console.log(`Allowed requests: ${limit}`);
    console.log(`Blocked request: ${limit + 1}`);

    return blockedResponse;
}


/**
 * Test 1: Registration rate limiter
 */

test("Registration rate limit enforcement", async () => {

    await testEndpointLimit(
        "/api/auth/register",
        5,
        400,
        "Too many registration requests. Please try again later."
    );

    console.log("Registration rate limiter passed");
});


/**
 * Test 2: Login rate limiter
 */

test("Login rate limit enforcement", async () => {

    await testEndpointLimit(
        "/api/auth/login",
        20,
        400,
        "Too many login requests. Please try again later."
    );

    console.log("Login rate limiter passed");
});


/**
 * Test 3: OTP verification rate limiter
 */

test("OTP verification rate limit enforcement", async () => {

    await testEndpointLimit(
        "/api/auth/verify-email",
        10,
        401,
        "Too many OTP verification requests. Please try again later."
    );

    console.log("OTP verification rate limiter passed");
});


/**
 * Test 4: Resend OTP rate limiter
 */

test("Resend OTP rate limit enforcement", async () => {

    await testEndpointLimit(
        "/api/auth/resend-otp",
        5,
        401,
        "Too many OTP resend requests. Please try again later."
    );

    console.log("Resend OTP rate limiter passed");
});


/**
 * Test 5: Standard rate limit headers
 */

test("RateLimit headers are present", async () => {

    const response = await sendRequest(
        "/api/rate-limit-test",
        "GET"
    );

    assert.equal(response.status, 404);

    const rateLimit = response.headers.get("ratelimit");

    const rateLimitPolicy = response.headers.get(
        "ratelimit-policy"
    );

    assert.ok(rateLimit);
    assert.ok(rateLimitPolicy);

    assert.ok(rateLimitPolicy.includes("general"));

    console.log("RateLimit:", rateLimit);
    console.log("RateLimit Policy:", rateLimitPolicy);
});


/**
 * Test 6: Legacy rate limit headers disabled
 */

test("Legacy rate limit headers are disabled", async () => {

    const response = await sendRequest(
        "/api/rate-limit-test",
        "GET"
    );

    assert.equal(response.status, 404);

    assert.equal(
        response.headers.get("x-ratelimit-limit"),
        null
    );

    assert.equal(
        response.headers.get("x-ratelimit-remaining"),
        null
    );

    assert.equal(
        response.headers.get("x-ratelimit-reset"),
        null
    );

    console.log("Legacy headers disabled successfully");
});


/**
 * Test 7: Retry-After header
 */

test("Blocked request returns Retry-After header", async () => {

    // Login limit has already been reached in Test 2
    const response = await sendRequest("/api/auth/login");

    assert.equal(response.status, 429);

    const retryAfter = response.headers.get("retry-after");

    assert.ok(retryAfter);

    assert.ok(Number(retryAfter) > 0);

    console.log("Retry-After:", retryAfter, "seconds");
});


/**
 * Test 8: Global API rate limiter
 */

test("Global API rate limit enforcement", async () => {

    // Previous tests have already sent 47 API requests
    const previousRequests = 47;

    const globalLimit = 100;

    const remainingRequests = globalLimit - previousRequests;

    for (let i = 1; i <= remainingRequests; i++) {

        const response = await sendRequest(
            "/api/rate-limit-test",
            "GET"
        );

        assert.equal(response.status, 404);
    }

    // Request number 101
    const blockedResponse = await sendRequest(
        "/api/rate-limit-test",
        "GET"
    );

    assert.equal(blockedResponse.status, 429);

    assert.equal(blockedResponse.data.success, false);

    assert.equal(blockedResponse.data.status, "fail");

    assert.equal(
        blockedResponse.data.message,
        "Too many requests. Please try again later."
    );

    console.log("Total allowed requests: 100");
    console.log("Request 101 blocked successfully");
});


/**
 * Test 9: Global rate limit reset
 */

test(
    "Global rate limiter resets after expiration",
    { timeout: 75000 },
    async () => {

        const blockedResponse = await sendRequest(
            "/api/rate-limit-test",
            "GET"
        );

        assert.equal(blockedResponse.status, 429);

        const retryAfter = Number(
            blockedResponse.headers.get("retry-after")
        );

        assert.ok(retryAfter > 0);
        assert.ok(retryAfter <= 60);

        console.log(
            `Waiting ${retryAfter} seconds for rate limit reset`
        );

        // Wait for rate limit window to expire
        await delay((retryAfter + 1) * 1000);

        const response = await sendRequest(
            "/api/rate-limit-test",
            "GET"
        );

        assert.equal(response.status, 404);

        console.log("Rate limiter reset successfully");
    }
);