const nodemailer = require('nodemailer');

const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    type: 'OAuth2',
    user: process.env.EMAIL_USER,
    clientId: process.env.CLIENT_ID,
    clientSecret: process.env.CLIENT_SECRET,
    refreshToken: process.env.REFRESH_TOKEN,
  },
});

// Verify the connection configuration
transporter.verify((error, success) => {
  if (error) {
    console.error('Error connecting to email server:', error);
  } else {
    console.log('Email server is ready to send messages');
  }
});

// Function to send email
const sendEmail = async (to, subject, text, html) => {
  try {
    const info = await transporter.sendMail({
      from: `"Backend Ledger" <${process.env.EMAIL_USER}>`, // sender address
      to, // list of receivers
      subject, // Subject line
      text, // plain text body
      html, // html body
    });

    console.log('Message sent: %s', info.messageId);
    console.log('Preview URL: %s', nodemailer.getTestMessageUrl(info));
  } catch (error) {
    console.error('Error sending email:', error);
  }
};

async function sendRegistrationEmail(userEmail, name) {
    const subject = "Welcome to Backend Ledger!";
    
    const text = `Hello ${name},\n\nThank you for registering at Backend Ledger.
We're excited to have you on board!\n\nBest regards,\nThe Backend Ledger Team`;

    const html = `<p>Hello ${name},</p>
            <p>🎉 Welcome to Backend Ledger! Your registration has been completed successfully. We're excited to have you on board!</p>
            <p>Thank you for joining us. We're committed to providing you with a secure and reliable experience.</p>
            <p>Best regards,<br>The Backend Ledger Team</p>`;

    await sendEmail(userEmail, subject, text, html);
}


async function sendTransactionEmail(userEmail, name, amount, toAccount) {
    const subject = 'Transaction Successful!';
    const text = `Hello ${name},\n\nYour transaction of $${amount} to account ${toAccount} was successful.`;

    const html = `<p>Hello ${name},</p>
              <p>🎉 Great news! Your transaction of ₹${amount} to account ${toAccount} has been completed successfully.</p>
              <p>Thank you for choosing Backend Ledger. We appreciate your trust in our secure and reliable transaction system.</p>
              <p>If you did not authorize this transaction, please contact our support team immediately.</p>
              <p>Best regards,<br>The Backend Ledger Team</p>`;


    await sendEmail(userEmail, subject, text, html);              
}

async function sendTransactionFailureEmail(userEmail, name, amount, toAccount) {
    const subject = 'Transaction Failed';

    const text = `Hello ${name},\n\nWe regret to inform you that your transaction of $${amount} to account ${toAccount} has failed.`;

    const html = `<p>Hello ${name},</p>
    <p>We regret to inform you that your transaction of ₹${amount} to account ${toAccount} has failed.</p>
    <p>Please check your account details and try again.</p>
    <p>Best regards,<br>The Backend Ledger Team</p>`;

    await sendEmail(userEmail, subject, text, html);
}
module.exports = {
    sendRegistrationEmail,
    sendTransactionEmail,
    sendTransactionFailureEmail
};