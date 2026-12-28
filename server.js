
const express = require("express");
const mysql = require("mysql2/promise");
const bcrypt = require("bcrypt");
const session = require("express-session");
const dotenv = require("dotenv");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");
const path = require("path");

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;

// Basic configuration
app.use(helmet());
app.use(express.json({ limit: "10kb" }));
app.use(express.urlencoded({ extended: false }));

app.use(express.static(path.join(__dirname, "public")));

// MySQL connection
const db = mysql.createPool({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    waitForConnections: true,
    connectionLimit: 10
});

// Session configuration
if (!process.env.SESSION_SECRET) {
    throw new Error("SESSION_SECRET is missing in .env");
}

app.use(session({
    name: "secure.sid",
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "lax",
        maxAge: 30 * 60 * 1000
    }
}));

// Login rate limiter
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: {
        message: "Too many attempts. Please try again later."
    }
});

// Email validation
function validEmail(email) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

// Registration API
app.post("/api/register", async (req, res) => {
    try {
        const { username, email, password } = req.body;

        if (
            typeof username !== "string" ||
            typeof email !== "string" ||
            typeof password !== "string"
        ) {
            return res.status(400).json({
                message: "Invalid input."
            });
        }

        const cleanUsername = username.trim();
        const cleanEmail = email.trim().toLowerCase();

        if (
            cleanUsername.length < 3 ||
            cleanUsername.length > 50 ||
            !/^[a-zA-Z0-9_]+$/.test(cleanUsername)
        ) {
            return res.status(400).json({
                message: "Username must be 3-50 characters and contain only letters, numbers or underscores."
            });
        }

        if (
            cleanEmail.length > 100 ||
            !validEmail(cleanEmail)
        ) {
            return res.status(400).json({
                message: "Enter a valid email address."
            });
        }

        if (
            password.length < 12 ||
            Buffer.byteLength(password, "utf8") > 72
        ) {
            return res.status(400).json({
                message: "Password must be at least 12 characters and no more than 72 UTF-8 bytes."
            });
        }

        // Check duplicate email
        const [existing] = await db.execute(
            "SELECT id FROM users WHERE email = ?",
            [cleanEmail]
        );

        if (existing.length > 0) {
            return res.status(409).json({
                message: "Email is already registered."
            });
        }

        // Hash password using bcrypt
        const hashedPassword = await bcrypt.hash(password, 12);

        // Insert user into database
        const [result] = await db.execute(
            "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
            [cleanUsername, cleanEmail, hashedPassword]
        );

        // Prevent session fixation
        req.session.regenerate((err) => {
            if (err) {
                return res.status(500).json({
                    message: "Session creation failed."
                });
            }

            req.session.userId = result.insertId;
            req.session.username = cleanUsername;

            req.session.save((saveErr) => {
                if (saveErr) {
                    return res.status(500).json({
                        message: "Could not save session."
                    });
                }

                res.status(201).json({
                    message: "Registration successful!",
                    redirect: "/dashboard.html"
                });
            });
        });

    } catch (error) {
        console.error("Registration error:", error.message);

        if (error.code === "ER_DUP_ENTRY") {
            return res.status(409).json({
                message: "Email is already registered."
            });
        }

        res.status(500).json({
            message: "Something went wrong."
        });
    }
});

// Login API
app.post("/api/login", loginLimiter, async (req, res) => {
    try {
        const { email, password } = req.body;

        if (
            typeof email !== "string" ||
            typeof password !== "string" ||
            email.length > 100 ||
            Buffer.byteLength(password, "utf8") > 72
        ) {
            return res.status(400).json({
                message: "Invalid email or password."
            });
        }

        const cleanEmail = email.trim().toLowerCase();

        // Parameterized query prevents SQL injection
        const [users] = await db.execute(
            "SELECT id, username, email, password FROM users WHERE email = ?",
            [cleanEmail]
        );

        if (users.length === 0) {
            return res.status(401).json({
                message: "Invalid email or password."
            });
        }

        const user = users[0];

        // Compare password with bcrypt hash
        const passwordMatch = await bcrypt.compare(
            password,
            user.password
        );

        if (!passwordMatch) {
            return res.status(401).json({
                message: "Invalid email or password."
            });
        }

        // Regenerate session after successful login
        req.session.regenerate((err) => {
            if (err) {
                return res.status(500).json({
                    message: "Session creation failed."
                });
            }

            req.session.userId = user.id;
            req.session.username = user.username;

            req.session.save((saveErr) => {
                if (saveErr) {
                    return res.status(500).json({
                        message: "Could not save session."
                    });
                }

                res.json({
                    message: "Login successful!",
                    redirect: "/dashboard.html"
                });
            });
        });

    } catch (error) {
        console.error("Login error:", error.message);

        res.status(500).json({
            message: "Something went wrong."
        });
    }
});

// Check logged-in user
app.get("/api/me", async (req, res) => {
    try {
        if (!req.session.userId) {
            return res.status(401).json({
                message: "Please login first."
            });
        }

        const [users] = await db.execute(
            "SELECT id, username, email FROM users WHERE id = ?",
            [req.session.userId]
        );

        if (users.length === 0) {
            return res.status(401).json({
                message: "User not found."
            });
        }

        res.json({ user: users[0] });

    } catch (error) {
        console.error("User error:", error.message);

        res.status(500).json({
            message: "Something went wrong."
        });
    }
});

// Logout API
app.post("/api/logout", (req, res) => {
    req.session.destroy((err) => {
        if (err) {
            return res.status(500).json({
                message: "Logout failed."
            });
        }

        res.clearCookie("secure.sid", {
            httpOnly: true,
            sameSite: "lax",
            secure: process.env.NODE_ENV === "production"
        });

        res.json({
            message: "Logged out successfully!",
            redirect: "/"
        });
    });
});

// Start server
async function startServer() {
    try {
        await db.query("SELECT 1");

        app.listen(PORT, () => {
            console.log("--------------------------------");
            console.log(" Secure Login System Started!");
            console.log("--------------------------------");
            console.log(`Server: http://localhost:${PORT}`);
            console.log("Database connected successfully!");
        });

    } catch (error) {
        console.error("Database connection failed:", error.message);
        process.exit(1);
    }
}

startServer();