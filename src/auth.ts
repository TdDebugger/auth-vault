import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { UserRole } from "./userStore";

const ACCESS_SECRET = process.env.JWT_ACCESS_SECRET ?? "dev-access-secret-change-me";
const REFRESH_SECRET = process.env.JWT_REFRESH_SECRET ?? "dev-refresh-secret-change-me";

export interface TokenPayload {
    userId: string;
    email: string;
    role: UserRole;
    type: "access" | "refresh";
}

export async function hashPassword(plainPassword: string): Promise<string> {
    return bcrypt.hash(plainPassword, 10);
}

export async function verifyPassword(
    plainPassword: string,
    passwordHash: string
): Promise<boolean> {
    return bcrypt.compare(plainPassword, passwordHash);
}

export function signAccessToken(user: {
    id: string;
    email: string;
    role: UserRole;
}): string {
    const payload: TokenPayload = {
        userId: user.id,
        email: user.email,
        role: user.role,
        type: "access",
    };
    return jwt.sign(payload, ACCESS_SECRET, { expiresIn: 900 }); // 15 minutes
}

export function signRefreshToken(user: {
    id: string;
    email: string;
    role: UserRole;
}): string {
    const payload: TokenPayload = {
        userId: user.id,
        email: user.email,
        role: user.role,
        type: "refresh",
    };
    return jwt.sign(payload, REFRESH_SECRET, { expiresIn: 604800 }); // 7 days
}

export function verifyAccessToken(token: string): TokenPayload {
    const decoded = jwt.verify(token, ACCESS_SECRET);
    if (typeof decoded === "string" || decoded.type !== "access") {
        throw new Error("Invalid access token");
    }
    return {
        userId: String(decoded.userId),
        email: String(decoded.email),
        role: decoded.role as UserRole,
        type: "access",
    };
}

export function verifyRefreshToken(token: string): TokenPayload {
    const decoded = jwt.verify(token, REFRESH_SECRET);
    if (typeof decoded === "string" || decoded.type !== "refresh") {
        throw new Error("Invalid refresh token");
    }
    return {
        userId: String(decoded.userId),
        email: String(decoded.email),
        role: decoded.role as UserRole,
        type: "refresh",
    };
}