import express, { Express, Response } from "express";
import {
    hashPassword,
    signAccessToken,
    signRefreshToken,
    verifyPassword,
    verifyRefreshToken,
} from "./auth";
import { AuthRequest, requireAuth, requireRole } from "./middleware";
import { UserRole, UserStore } from "./userStore";

export interface AppOptions {
    storePath?: string;
    adminSignupKey?: string;
}

export function createApp(options: AppOptions = {}): {
    app: Express;
    store: UserStore;
} {
    const app = express();
    const store = new UserStore(options.storePath);
    const adminSignupKey =
        options.adminSignupKey ?? process.env.ADMIN_SIGNUP_KEY ?? "vault-admin-key";
    const activeRefreshTokens = new Set<string>();

    app.use(express.json());

    app.get("/health", (_req, res: Response) => {
        res.json({ status: "ok" });
    });

    app.post("/auth/register", async (req, res: Response) => {
        const email =
            typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
        const password =
            typeof req.body?.password === "string" ? req.body.password : "";
        const requestedRole = req.body?.role;
        const providedAdminKey = req.body?.adminKey;

        if (!email || !email.includes("@")) {
            res.status(400).json({ error: "Provide a valid email address." });
            return;
        }
        if (password.length < 6) {
            res.status(400).json({ error: "Password must be at least 6 characters." });
            return;
        }
        if (store.findByEmail(email)) {
            res.status(409).json({ error: "Email already registered." });
            return;
        }

        let role: UserRole = "user";
        if (requestedRole === "admin") {
            if (providedAdminKey !== adminSignupKey) {
                res.status(403).json({ error: "Valid adminKey is required to register as admin." });
                return;
            }
            role = "admin";
        }

        const passwordHash = await hashPassword(password);
        const user = store.create(email, passwordHash, role);

        res.status(201).json({
            id: user.id,
            email: user.email,
            role: user.role,
            createdAt: user.createdAt,
        });
    });

    app.post("/auth/login", async (req, res: Response) => {
        const email =
            typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
        const password =
            typeof req.body?.password === "string" ? req.body.password : "";

        const user = store.findByEmail(email);
        if (!user) {
            res.status(401).json({ error: "Invalid email or password." });
            return;
        }

        const valid = await verifyPassword(password, user.passwordHash);
        if (!valid) {
            res.status(401).json({ error: "Invalid email or password." });
            return;
        }

        const accessToken = signAccessToken(user);
        const refreshToken = signRefreshToken(user);
        activeRefreshTokens.add(refreshToken);

        res.json({
            accessToken,
            refreshToken,
            user: {
                id: user.id,
                email: user.email,
                role: user.role,
            },
        });
    });

    app.post("/auth/refresh", (req, res: Response) => {
        const token =
            typeof req.body?.refreshToken === "string" ? req.body.refreshToken : "";

        if (!token || !activeRefreshTokens.has(token)) {
            res.status(401).json({ error: "Refresh token is missing or revoked." });
            return;
        }

        try {
            const payload = verifyRefreshToken(token);
            const user = store.findById(payload.userId);
            if (!user) {
                activeRefreshTokens.delete(token);
                res.status(401).json({ error: "User no longer exists." });
                return;
            }

            const accessToken = signAccessToken(user);
            res.json({ accessToken });
        } catch {
            activeRefreshTokens.delete(token);
            res.status(401).json({ error: "Refresh token is invalid or expired." });
        }
    });

    app.post("/auth/logout", (req, res: Response) => {
        const token =
            typeof req.body?.refreshToken === "string" ? req.body.refreshToken : "";
        if (token) {
            activeRefreshTokens.delete(token);
        }
        res.json({ message: "Logged out." });
    });

    app.get("/api/profile", requireAuth, (req: AuthRequest, res: Response) => {
        res.json({
            message: "Authenticated profile data.",
            user: req.user,
        });
    });

    app.get(
        "/api/admin/stats",
        requireAuth,
        requireRole("admin"),
        (req: AuthRequest, res: Response) => {
            res.json({
                message: "Admin access granted.",
                adminEmail: req.user?.email,
                accessLevel: "full",
            });
        }
    );

    return { app, store };
}