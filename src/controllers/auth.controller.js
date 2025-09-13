import bcrypt from "bcryptjs";
import crypto from "crypto";
import { User } from "../models/userModel.js";
import { transporter } from "../config/mailer.js";

// REGISTER
export const register = async (req, res, next) => {
  try {
    const { email, password } = req.body;

    // Already user irukka check pannum
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ message: "User already exists" });
    }

    // Hash password
    const hashed = await bcrypt.hash(password, 10);

    // Save new user
    const user = await User.create({ email, password: hashed });

    res.json({ message: "User registered successfully", userId: user._id });
  } catch (err) {
    next(err);
  }
};

// LOGIN
export const login = async (req, res, next) => {
  try {
    const { email, password } = req.body;

    // User check
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: "Invalid credentials" });

    // Password check
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ message: "Invalid credentials" });

    res.json({ message: "Login successful", userId: user._id });
  } catch (err) {
    next(err);
  }
};

// FORGOT PASSWORD
export const forgotPassword = async (req, res, next) => {
  try {
    const { email } = req.body;

    // User check
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: "User not found" });

    // Generate reset token
    const resetToken = crypto.randomBytes(32).toString("hex");
    const tokenHash = await bcrypt.hash(resetToken, 10);

    // Save token + expiry
    user.resetPasswordTokenHash = tokenHash;
    user.resetPasswordExpiresAt =
      Date.now() + process.env.RESET_TOKEN_EXP_MIN * 60 * 1000;
    await user.save();

    // Reset link
    const resetLink = `${process.env.CLIENT_BASE_URL}/reset-password/${resetToken}`;

    // Send email
    await transporter.sendMail({
      from: process.env.SMTP_FROM,
      to: user.email,
      subject: "Password Reset Request",
      html: `
        <p>Hi,</p>
        <p>You requested to reset your password.</p>
        <p>Click <a href="${resetLink}">here</a> to reset your password.</p>
        <p>This link will expire in ${process.env.RESET_TOKEN_EXP_MIN} minutes.</p>
      `,
    });

    res.json({ message: "Password reset email sent successfully" });
  } catch (err) {
    next(err);
  }
};

// RESET PASSWORD
export const resetPassword = async (req, res, next) => {
  try {
    const { token } = req.params;
    const { newPassword } = req.body;

    // User la reset token irukka check
    const user = await User.findOne({
      resetPasswordExpiresAt: { $gt: Date.now() }, // Expiry check
    });

    if (!user) {
      return res.status(400).json({ message: "Invalid or expired token" });
    }

    // Compare token
    const isValid = await bcrypt.compare(token, user.resetPasswordTokenHash);
    if (!isValid) {
      return res.status(400).json({ message: "Invalid or expired token" });
    }

    // Update password
    user.password = await bcrypt.hash(newPassword, 10);
    user.resetPasswordTokenHash = null;
    user.resetPasswordExpiresAt = null;
    await user.save();

    res.json({ message: "Password reset successful" });
  } catch (err) {
    next(err);
  }
};
