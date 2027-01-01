const bcrypt = require("bcryptjs");

// OTP configuration
const OTP_EXPIRY_TIME = 5 * 60 * 1000;
const OTP_RESEND_COOLDOWN = 60 * 1000;
const MAX_OTP_ATTEMPTS = 5;


// Hash OTP
async function hashOTP(otp) {

    const hashedOTP = await bcrypt.hash(otp, 10);

    return hashedOTP;
}


// Compare OTP
async function compareOTP(enteredOTP, hashedOTP) {

    if (
        typeof enteredOTP !== "string" ||
        !/^[0-9]{6}$/.test(enteredOTP) ||
        !hashedOTP
    ) {
        return false;
    }

    return bcrypt.compare(enteredOTP, hashedOTP);
}


// Generate OTP expiration time
function generateOTPExpiry() {

    return new Date(Date.now() + OTP_EXPIRY_TIME);
}


// Check whether OTP is expired
function isOTPExpired(expiryTime) {

    if (!expiryTime) {
        return true;
    }

    const expiry = new Date(expiryTime).getTime();

    return !Number.isFinite(expiry) || Date.now() >= expiry;
}


// Check whether OTP can be resent
function canResendOTP(lastSentAt) {

    if (!lastSentAt) {
        return true;
    }

    const timePassed =
        Date.now() - new Date(lastSentAt).getTime();

    return timePassed >= OTP_RESEND_COOLDOWN;
}


module.exports = {
    hashOTP,
    compareOTP,
    generateOTPExpiry,
    isOTPExpired,
    canResendOTP,
    MAX_OTP_ATTEMPTS,
    OTP_EXPIRY_TIME,
    OTP_RESEND_COOLDOWN
};