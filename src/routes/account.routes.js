const express = require("express");

const {
    authMiddleware,
    requireVerifiedEmail
} = require("../middleware/auth.middleware");

const accountController = require("../controllers/account.controller");

const router = express.Router();


/**
 * Create a new bank account
 * POST /api/accounts
 * Access: Authenticated and verified users
 */

router.post(
    "/",
    authMiddleware,
    requireVerifiedEmail,
    accountController.createAccountController
);


/**
 * Get all accounts of the logged-in user
 * GET /api/accounts
 * Access: Authenticated and verified users
 */

router.get(
    "/",
    authMiddleware,
    requireVerifiedEmail,
    accountController.getUserAccountsController
);


module.exports = router;