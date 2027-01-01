const crypto = require("node:crypto");

function generateOTP() {

    const otp = crypto.randomInt(100000, 1000000);

    return otp.toString();
}

module.exports = generateOTP;