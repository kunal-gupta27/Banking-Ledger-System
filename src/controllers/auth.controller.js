const userModel = require("../models/user.model");
const jwt = require("jsonwebtoken");
const emailService = require("../services/email.service");
const AppError = require("../utils/AppError");


/**
 * User Registration Controller
 * POST /api/auth/register
 */

async function userRegisterController(req, res) {

    const { email, password, name } = req.body;

    // Step 1: Check whether user already exists
    const existingUser = await userModel.exists({ email });

    if (existingUser) {
        throw new AppError(
            "User already exists with this email",
            409
        );
    }

    // Step 2: Create new user
    const user = await userModel.create({
        name,
        email,
        password
    });

    // Step 3: Generate JWT access token
    const token = jwt.sign(
        {
            userId: user._id
        },
        process.env.JWT_SECRET,
        {
            expiresIn: "15m"
        }
    );

    // Step 4: Store token in secure cookie
    res.cookie("token", token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict",
        maxAge: 15 * 60 * 1000,
        path: "/"
    });

    // Step 5: Send registration response
    res.status(201).json({
        success: true,
        message: "User registered successfully",
        user: {
            _id: user._id,
            name: user.name,
            email: user.email,
            isEmailVerified: user.isEmailVerified
        }
    });

    // Step 6: Send welcome email
    try {

        await emailService.sendRegistrationEmail(
            user.email,
            user.name
        );

    } catch (error) {

        console.error("Registration email failed");

    }
}


/**
 * User Login Controller
 * POST /api/auth/login
 */

async function userLoginController(req, res) {

    const { email, password } = req.body;

    const user = await userModel
        .findOne({ email })
        .select("+password");

    if (!user) {
        return res.status(401).json({
            message: "Email or password is INVALID"
        });
    }

    const isValidPassword = await user.comparePassword(password);

    if (!isValidPassword) {
        return res.status(401).json({
            message: "Email or password is INVALID"
        });
    }

    const token = jwt.sign(
        {
            userId: user._id
        },
        process.env.JWT_SECRET,
        {
            expiresIn: "3d"
        }
    );

    res.cookie("token", token);

    res.status(200).json({
        user: {
            _id: user._id,
            email: user.email,
            name: user.name
        },
        token
    });
}


module.exports = {
    userRegisterController,
    userLoginController
};