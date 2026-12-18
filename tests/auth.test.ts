import fs from "fs";
import path from "path";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app";

const TEST_DB = path.join(process.cwd(), "test-users.json");
const ADMIN_KEY = "test-admin-secret";

describe("Auth-Vault API", () => {
    let app: ReturnType<typeof createApp>["app"];
    let store: ReturnType<typeof createApp>["store"];

    beforeAll(() => {
        if (fs.existsSync(TEST_DB)) fs.unlinkSync(TEST_DB);
        ({ app, store } = createApp({
            storePath: TEST_DB,
            adminSignupKey: ADMIN_KEY,
        }));
    });

    afterAll(() => {
        if (fs.existsSync(TEST_DB)) fs.unlinkSync(TEST_DB);
    });

    it("registers a user, hashes the password, and blocks duplicate emails", async () => {
        const res = await request(app)
            .post("/auth/register")
            .send({ email: "dev@example.com", password: "password123" });

        expect(res.status).toBe(201);
        expect(res.body.email).toBe("dev@example.com");
        expect(res.body.role).toBe("user");
        expect(res.body.passwordHash).toBeUndefined();

        const stored = store.findByEmail("dev@example.com");
        expect(stored?.passwordHash).not.toBe("password123");

        const duplicate = await request(app)
            .post("/auth/register")
            .send({ email: "dev@example.com", password: "password123" });

        expect(duplicate.status).toBe(409);
    });

    it("rejects wrong passwords and protects /api/profile with JWT auth", async () => {
        const noToken = await request(app).get("/api/profile");
        expect(noToken.status).toBe(401);

        const badLogin = await request(app)
            .post("/auth/login")
            .send({ email: "dev@example.com", password: "wrongpassword" });
        expect(badLogin.status).toBe(401);

        const login = await request(app)
            .post("/auth/login")
            .send({ email: "dev@example.com", password: "password123" });
        expect(login.status).toBe(200);
        expect(login.body.accessToken).toBeTruthy();

        const profile = await request(app)
            .get("/api/profile")
            .set("Authorization", `Bearer ${login.body.accessToken}`);
        expect(profile.status).toBe(200);
        expect(profile.body.user.email).toBe("dev@example.com");
    });

    it("enforces admin role checks on /api/admin/stats", async () => {
        const badAdminSignup = await request(app)
            .post("/auth/register")
            .send({
                email: "fakeadmin@example.com",
                password: "password123",
                role: "admin",
                adminKey: "wrong-key",
            });
        expect(badAdminSignup.status).toBe(403);

        const userLogin = await request(app)
            .post("/auth/login")
            .send({ email: "dev@example.com", password: "password123" });
        const forbidden = await request(app)
            .get("/api/admin/stats")
            .set("Authorization", `Bearer ${userLogin.body.accessToken}`);
        expect(forbidden.status).toBe(403);

        const adminSignup = await request(app)
            .post("/auth/register")
            .send({
                email: "admin@example.com",
                password: "password123",
                role: "admin",
                adminKey: ADMIN_KEY,
            });
        expect(adminSignup.status).toBe(201);

        const adminLogin = await request(app)
            .post("/auth/login")
            .send({ email: "admin@example.com", password: "password123" });
        const allowed = await request(app)
            .get("/api/admin/stats")
            .set("Authorization", `Bearer ${adminLogin.body.accessToken}`);
        expect(allowed.status).toBe(200);
        expect(allowed.body.accessLevel).toBe("full");
    });

    it("issues a new access token on refresh and revokes it after logout", async () => {
        const login = await request(app)
            .post("/auth/login")
            .send({ email: "dev@example.com", password: "password123" });
        const { refreshToken } = login.body;

        const refreshed = await request(app)
            .post("/auth/refresh")
            .send({ refreshToken });
        expect(refreshed.status).toBe(200);
        expect(refreshed.body.accessToken).toBeTruthy();

        const logout = await request(app)
            .post("/auth/logout")
            .send({ refreshToken });
        expect(logout.status).toBe(200);

        const afterLogout = await request(app)
            .post("/auth/refresh")
            .send({ refreshToken });
        expect(afterLogout.status).toBe(401);
    });
});