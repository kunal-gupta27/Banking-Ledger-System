const AppError = require("../utils/AppError");

function errorMiddleware(err, req, res, next) {

    // Forward error if response already started
    if (res.headersSent) {
        return next(err);
    }

    // Default error values
    let statusCode = 500;
    let message = "Internal server error";
    let status = "error";

    // Handle custom application errors
    if (err instanceof AppError && err.isOperational) {

        statusCode = err.statusCode;
        message = err.message;
        status = err.status;

    }

    // Handle invalid MongoDB ObjectId
    else if (err.name === "CastError") {

        statusCode = 400;
        message = "Invalid resource identifier";
        status = "fail";

    }

    // Handle duplicate database entries
    else if (err.code === 11000) {

        statusCode = 409;
        message = "Duplicate entry detected";
        status = "fail";

    }

    // Handle Mongoose validation errors
    else if (err.name === "ValidationError") {

        statusCode = 400;
        message = "Database validation failed";
        status = "fail";

    }

    // Handle expired JWT
    else if (err.name === "TokenExpiredError") {

        statusCode = 401;
        message = "Token expired. Please login again";
        status = "fail";

    }

    // Handle invalid JWT
    else if (err.name === "JsonWebTokenError") {

        statusCode = 401;
        message = "Invalid authentication token";
        status = "fail";

    }

    // Handle invalid JSON request
    else if (err.type === "entity.parse.failed") {

        statusCode = 400;
        message = "Invalid JSON request body";
        status = "fail";

    }

    // Log unexpected server errors
    if (statusCode >= 500) {

        console.error("Server Error:", {
            name: err.name,
            method: req.method,
            path: req.path
        });

    }

    // Send standardized error response
    return res.status(statusCode).json({
        success: false,
        status,
        message
    });
}

module.exports = errorMiddleware;