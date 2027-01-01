const { Router } = require("express");

const {
    authMiddleware,
    requireVerifiedEmail,
    requireSystemUser
} = require("../middleware/auth.middleware");

const transactionController = require(
    "../controllers/transaction.controller"
);

const transactionRoutes = Router();


/**
 * Create a money transfer transaction
 * POST /api/transactions
 * Access: Active and verified users
 */

transactionRoutes.post(
    "/",
    authMiddleware,
    requireVerifiedEmail,
    transactionController.createTransaction
);


/**
 * Create initial funds transaction
 * POST /api/transactions/system/initial-funds
 * Access: Active and verified system users only
 */

transactionRoutes.post(
    "/system/initial-funds",
    authMiddleware,
    requireVerifiedEmail,
    requireSystemUser,
    transactionController.createInitialFundsTransaction
);


module.exports = transactionRoutes;