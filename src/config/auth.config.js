// Authentication security configuration

const AUTH_CONFIG = Object.freeze({

    // Maximum consecutive failed login attempts
    MAX_LOGIN_ATTEMPTS: 5,

    // Temporary account lock duration (15 minutes)
    LOGIN_LOCK_DURATION: 15 * 60 * 1000,

    // JWT access token expiration
    ACCESS_TOKEN_EXPIRY: "15m",

    // Authentication cookie expiration
    COOKIE_MAX_AGE: 15 * 60 * 1000

});

module.exports = AUTH_CONFIG;