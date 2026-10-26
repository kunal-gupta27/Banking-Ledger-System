
const accountModel = require("../models/account.model");

async function createAccountController(req, res) {
  try {
    const user = req.user;

    if (!user) {
      return res.status(401).json({
        message: "Unauthorized: User not found",
      });
    }

    const account = await accountModel.create({
      user: user._id,
      currency: req.body?.currency || "INR",
    });

    return res.status(201).json({
      message: "Account created successfully",
      account,
    });
  } catch (error) {
    console.error("Create account error:", error);

    return res.status(500).json({
      message: "Failed to create account",
    });
  }
}


async function getUserAccountsController(req, res){

   const accounts = await accountModel.find({user: req.user._id});

   res.status(200).json({
        accounts
   })
}


module.exports = {
  createAccountController,
  getUserAccountsController
};
