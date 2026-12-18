import { NextFunction, Request, Response } from "express";
import { TokenPayload, verifyAccessToken } from "./auth";
import { UserRole } from "./userStore";

export interface AuthRequest extends Request {
    user?: TokenPayload;
}

export function requireAuth(req: AuthRequest, res: Response, next: NextFunction): void {
    const header = req.headers.authorization;
    if (!header || !header.startsWith("Bearer ")) {
        res.status(401).json({ error: "Missing or invalid Authorization header." });
        return;
    }

    const token = header.slice("Bearer ".length).trim();
    try {
        req.user = verifyAccessToken(token);
        next();
    } catch {
        res.status(401).json({ error: "Access token is invalid or expired." });
    }
}

export function requireRole(role: UserRole) {
    return (req: AuthRequest, res: Response, next: NextFunction): void => {
        if (!req.user) {
            res.status(401).json({ error: "Authentication required." });
            return;
        }
        if (req.user.role !== role) {
            res.status(403).json({ error: "Forbidden: insufficient permissions." });
            return;
        }
        next();
    };
}