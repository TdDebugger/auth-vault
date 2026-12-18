import crypto from "crypto";
import fs from "fs";
import path from "path";

export type UserRole = "user" | "admin";

export interface UserRecord {
    id: string;
    email: string;
    passwordHash: string;
    role: UserRole;
    createdAt: string;
}

export class UserStore {
    private filePath: string;
    private users: Record<string, UserRecord>;

    constructor(filePath = path.join(process.cwd(), "users.json")) {
        this.filePath = filePath;
        this.users = this.load();
    }

    private load(): Record<string, UserRecord> {
        if (fs.existsSync(this.filePath)) {
            const raw = fs.readFileSync(this.filePath, "utf-8");
            return JSON.parse(raw) as Record<string, UserRecord>;
        }
        return {};
    }

    private save(): void {
        fs.writeFileSync(this.filePath, JSON.stringify(this.users, null, 2), "utf-8");
    }

    findByEmail(email: string): UserRecord | null {
        const key = email.trim().toLowerCase();
        return this.users[key] ?? null;
    }

    findById(id: string): UserRecord | null {
        for (const user of Object.values(this.users)) {
            if (user.id === id) return user;
        }
        return null;
    }

    create(email: string, passwordHash: string, role: UserRole = "user"): UserRecord {
        const normalizedEmail = email.trim().toLowerCase();
        if (this.users[normalizedEmail]) {
            throw new Error("Email already registered");
        }

        const record: UserRecord = {
            id: crypto.randomUUID(),
            email: normalizedEmail,
            passwordHash,
            role,
            createdAt: new Date().toISOString(),
        };

        this.users[normalizedEmail] = record;
        this.save();
        return record;
    }
}