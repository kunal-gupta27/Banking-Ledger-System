const express = require("express");
const cookieParser = require("cookie-parser");

// Import utilities and middleware
const AppError = require("./utils/AppError");
const errorMiddleware = require("./middleware/error.middleware");

const {
    generalLimiter
} = require("./middleware/rateLimit.middleware");


// Initialize Express application
const app = express();


// Global API rate limiter
// Maximum 100 requests per minute per IP
app.use("/api", generalLimiter);


// Built-in middleware
app.use(express.json());
app.use(cookieParser());


// Import routes
const authRouter = require("./routes/auth.routes");
const accountRouter = require("./routes/account.routes");
const transactionRoutes = require("./routes/transaction.routes");


// Register routes
app.use("/api/auth", authRouter);
app.use("/api/accounts", accountRouter);
app.use("/api/transactions", transactionRoutes);


// Handle undefined routes
app.use((req, res, next) => {

    next(
        new AppError(
            `Route ${req.method} ${req.path} not found`,
            404
        )
    );

});


// Global error handling middleware
app.use(errorMiddleware);


module.exports = app;