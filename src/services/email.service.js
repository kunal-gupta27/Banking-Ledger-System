const nodemailer = require("nodemailer");

// Check whether email service is enabled
const EMAIL_ENABLED = process.env.EMAIL_ENABLED === "true";

let transporter = null;

// Create transporter only when email is enabled
if (EMAIL_ENABLED) {

    transporter = nodemailer.createTransport({
        service: "gmail",
        auth: {
            type: "OAuth2",
            user: process.env.EMAIL_USER,
            clientId: process.env.CLIENT_ID,
            clientSecret: process.env.CLIENT_SECRET,
            refreshToken: process.env.REFRESH_TOKEN,
        },
    });

    // Verify email connection
    transporter.verify((error) => {
        if (error) {
            console.error("Email connection failed:", error.message);
        } else {
            console.log("Email service is ready");
        }
    });

} else {
    console.log("Email service is disabled");
}


// Common function to send emails
const sendEmail = async (to, subject, text, html) => {

    // Skip sending email when disabled
    if (!EMAIL_ENABLED) {
        return;
    }

    try {

        const info = await transporter.sendMail({
            from: `"Backend Ledger" <${process.env.EMAIL_USER}>`,
            to,
            subject,
            text,
            html,
        });

        console.log("Email sent successfully:", info.messageId);

    } catch (error) {
        console.error("Email sending failed:", error.message);
    }
};


// Registration email
async function sendRegistrationEmail(userEmail, name) {

    const subject = "Welcome to Backend Ledger!";

    const text = `Hello ${name},

Thank you for registering at Backend Ledger.
We're excited to have you on board!

Best regards,
The Backend Ledger Team`;

    const html = `
        <p>Hello ${name},</p>

        <p>Welcome to Backend Ledger!</p>

        <p>Your registration has been completed successfully.</p>

        <p>Thank you for joining us.</p>

        <p>Best regards,<br>The Backend Ledger Team</p>
    `;

    await sendEmail(userEmail, subject, text, html);
}


// Successful transaction email
async function sendTransactionEmail(
    userEmail,
    name,
    amount,
    toAccount
) {

    const subject = "Transaction Successful!";

    const text = `Hello ${name},

Your transaction of ₹${amount} to account ${toAccount}
was successful.

Best regards,
The Backend Ledger Team`;

    const html = `
        <p>Hello ${name},</p>

        <p>Your transaction has been completed successfully.</p>

        <p><strong>Amount:</strong> ₹${amount}</p>

        <p><strong>Receiver Account:</strong> ${toAccount}</p>

        <p>If you did not authorize this transaction,
        please contact our support team immediately.</p>

        <p>Best regards,<br>The Backend Ledger Team</p>
    `;

    await sendEmail(userEmail, subject, text, html);
}


// Failed transaction email
async function sendTransactionFailureEmail(
    userEmail,
    name,
    amount,
    toAccount
) {

    const subject = "Transaction Failed";

    const text = `Hello ${name},

Your transaction of ₹${amount} to account ${toAccount}
has failed.

Please check your account details and try again.

Best regards,
The Backend Ledger Team`;

    const html = `
        <p>Hello ${name},</p>

        <p>Your transaction has failed.</p>

        <p><strong>Amount:</strong> ₹${amount}</p>

        <p><strong>Receiver Account:</strong> ${toAccount}</p>

        <p>Please check your account details and try again.</p>

        <p>Best regards,<br>The Backend Ledger Team</p>
    `;

    await sendEmail(userEmail, subject, text, html);
}


// Export email services
module.exports = {
    sendRegistrationEmail,
    sendTransactionEmail,
    sendTransactionFailureEmail
};