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
            refreshToken: process.env.REFRESH_TOKEN
        }
    });

    // Verify email connection
    transporter.verify((error) => {

        if (error) {
            console.error(
                "Email connection failed:",
                error.message
            );
        } else {
            console.log("Email service is ready");
        }

    });

} else {

    console.log("Email service is disabled");

}


// Escape dynamic values used in HTML emails
function escapeHTML(value) {

    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}


// Common function to send emails
const sendEmail = async (to, subject, text, html) => {

    if (!EMAIL_ENABLED) {

        return {
            success: false,
            message: "Email service is disabled"
        };

    }

    try {

        const info = await transporter.sendMail({
            from: `"Banking Ledger System" <${process.env.EMAIL_USER}>`,
            to,
            subject,
            text,
            html
        });

        if (!info.accepted || info.accepted.length === 0) {

            return {
                success: false,
                message: "Email recipient was not accepted"
            };

        }

        console.log(
            "Email sent successfully:",
            info.messageId
        );

        return {
            success: true,
            messageId: info.messageId
        };

    } catch (error) {

        console.error(
            "Email sending failed:",
            error.code || "UNKNOWN_ERROR"
        );

        return {
            success: false,
            message: "Failed to send email"
        };

    }

};


// Registration welcome email
async function sendRegistrationEmail(userEmail, name) {

    const subject = "Welcome to Banking Ledger System!";

    const text = `Hello ${name},

Welcome to Banking Ledger System!

Your registration has been completed successfully.

Thank you for joining us.

Best regards,
Banking Ledger Team`;

    const html = `
        <div style="
            font-family: Arial, sans-serif;
            max-width: 550px;
            margin: auto;
            padding: 25px;
            border: 1px solid #e2e8f0;
            border-radius: 10px;
        ">

            <h2 style="color: #1d4ed8;">
                Welcome to Banking Ledger System!
            </h2>

            <p>Hello ${escapeHTML(name)},</p>

            <p>
                Your registration has been completed
                successfully.
            </p>

            <p>
                Thank you for joining us.
            </p>

            <p>
                We are committed to providing you with
                a secure and reliable experience.
            </p>

            <p>
                Best regards,<br>
                Banking Ledger Team
            </p>

        </div>
    `;

    return sendEmail(userEmail, subject, text, html);

}


// Successful transaction email
async function sendTransactionEmail(
    userEmail,
    name,
    amount,
    toAccount
) {

    const subject = "Transaction Successful";

    const text = `Hello ${name},

Your transaction has been completed successfully.

Amount: ₹${amount}
Receiver Account: ${toAccount}

If you did not authorize this transaction,
please contact our support team immediately.

Best regards,
Banking Ledger Team`;

    const html = `
        <div style="
            font-family: Arial, sans-serif;
            max-width: 550px;
            margin: auto;
            padding: 25px;
            border: 1px solid #e2e8f0;
            border-radius: 10px;
        ">

            <h2 style="color: #16a34a;">
                Transaction Successful
            </h2>

            <p>Hello ${escapeHTML(name)},</p>

            <p>
                Your transaction has been completed
                successfully.
            </p>

            <div style="
                background-color: #f0fdf4;
                padding: 15px;
                border-radius: 8px;
            ">

                <p>
                    <strong>Amount:</strong>
                    ₹${escapeHTML(amount)}
                </p>

                <p>
                    <strong>Receiver Account:</strong>
                    ${escapeHTML(toAccount)}
                </p>

                <p>
                    <strong>Status:</strong>
                    COMPLETED
                </p>

            </div>

            <p style="color: #64748b;">
                If you did not authorize this transaction,
                please contact our support team immediately.
            </p>

            <p>
                Best regards,<br>
                Banking Ledger Team
            </p>

        </div>
    `;

    return sendEmail(userEmail, subject, text, html);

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

Your transaction has failed.

Amount: ₹${amount}
Receiver Account: ${toAccount}

Please check your account details and transaction status.

Best regards,
Banking Ledger Team`;

    const html = `
        <div style="
            font-family: Arial, sans-serif;
            max-width: 550px;
            margin: auto;
            padding: 25px;
            border: 1px solid #e2e8f0;
            border-radius: 10px;
        ">

            <h2 style="color: #dc2626;">
                Transaction Failed
            </h2>

            <p>Hello ${escapeHTML(name)},</p>

            <p>
                We regret to inform you that your
                transaction has failed.
            </p>

            <div style="
                background-color: #fef2f2;
                padding: 15px;
                border-radius: 8px;
            ">

                <p>
                    <strong>Amount:</strong>
                    ₹${escapeHTML(amount)}
                </p>

                <p>
                    <strong>Receiver Account:</strong>
                    ${escapeHTML(toAccount)}
                </p>

                <p>
                    <strong>Status:</strong>
                    FAILED
                </p>

            </div>

            <p>
                Please check your account details
                and transaction status.
            </p>

            <p>
                Best regards,<br>
                Banking Ledger Team
            </p>

        </div>
    `;

    return sendEmail(userEmail, subject, text, html);

}


// Email verification OTP
async function sendOTPEmail(userEmail, otp) {

    // Validate OTP format
    if (
        typeof otp !== "string" ||
        !/^[0-9]{6}$/.test(otp)
    ) {

        throw new Error("Invalid OTP format");

    }

    const subject = "Verify Your Email - Banking Ledger System";

    const text = `Welcome to Banking Ledger System!

Your email verification OTP is ${otp}.

This OTP is valid for 5 minutes.

Do not share this OTP with anyone.

If you did not request this verification,
please ignore this email.

Regards,
Banking Ledger Team`;

    const html = `
        <div style="
            background-color: #f1f5f9;
            padding: 30px 12px;
            font-family: Arial, sans-serif;
        ">

            <div style="
                max-width: 520px;
                margin: auto;
                background-color: #ffffff;
                border-radius: 12px;
                overflow: hidden;
            ">

                <div style="
                    background-color: #0f172a;
                    padding: 24px;
                    text-align: center;
                ">

                    <h2 style="color: white; margin: 0;">
                        Banking Ledger System
                    </h2>

                </div>

                <div style="padding: 30px;">

                    <h2 style="color: #0f172a;">
                        Verify your email
                    </h2>

                    <p style="
                        color: #475569;
                        line-height: 1.6;
                    ">
                        Use the verification code below to
                        complete your registration.
                    </p>

                    <div style="
                        background-color: #eff6ff;
                        padding: 20px;
                        border-radius: 8px;
                        text-align: center;
                        margin: 25px 0;
                    ">

                        <span style="
                            font-size: 32px;
                            font-weight: bold;
                            letter-spacing: 6px;
                            color: #1d4ed8;
                        ">
                            ${otp}
                        </span>

                    </div>

                    <p style="color: #475569;">
                        This code is valid for
                        <strong>5 minutes</strong>.
                    </p>

                    <div style="
                        background-color: #fef2f2;
                        padding: 15px;
                        border-radius: 8px;
                        margin-top: 20px;
                    ">

                        <p style="
                            color: #b91c1c;
                            margin: 0;
                            font-size: 14px;
                        ">
                            Never share your OTP with anyone,
                            including our support team.
                        </p>

                    </div>

                    <p style="
                        color: #64748b;
                        font-size: 13px;
                        margin-top: 25px;
                    ">
                        If you did not request this verification,
                        you can safely ignore this email.
                    </p>

                </div>

                <div style="
                    background-color: #f8fafc;
                    text-align: center;
                    padding: 16px;
                    color: #64748b;
                    font-size: 12px;
                ">
                    &copy; ${new Date().getFullYear()}
                    Banking Ledger System
                </div>

            </div>

        </div>
    `;

    return sendEmail(userEmail, subject, text, html);

}


// Export email services
module.exports = {
    sendRegistrationEmail,
    sendTransactionEmail,
    sendTransactionFailureEmail,
    sendOTPEmail
};