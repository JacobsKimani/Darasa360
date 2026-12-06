import { randomUUID } from "node:crypto";
import { hash } from "@node-rs/argon2";
import express from "express";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { createAuthRouter } from "../src/modules/auth/auth.routes.js";
import type {
  AuthInvitationRecord,
  AuthRepository,
  AuthUserRecord,
} from "../src/modules/auth/auth.repository.js";

const clientOrigin = "http://localhost:3000";
const password = "correct horse battery staple";
const tenantId = randomUUID();
const otherTenantId = randomUUID();

function createUser(
  overrides: Partial<AuthUserRecord> = {},
): AuthUserRecord {
  const now = new Date();
  return {
    id: randomUUID(),
    email: "admin@example.test",
    passwordHash: "",
    firstName: "School",
    lastName: "Admin",
    tenantId,
    role: "admin",
    isPlatformAdmin: false,
    isActive: true,
    lastLoginAt: null,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

class InMemoryAuthRepository implements AuthRepository {
  users: AuthUserRecord[] = [];
  invitations: AuthInvitationRecord[] = [];
  sessions = new Map<string, { userId: string; expiresAt: Date }>();

  async findUserByEmail(email: string) {
    return this.users.find((user) => user.email.toLowerCase() === email) ?? null;
  }

  async findUserBySessionHash(tokenHash: string, now: Date) {
    const session = this.sessions.get(tokenHash);
    if (!session || session.expiresAt <= now) return null;
    return this.users.find((user) => user.id === session.userId && user.isActive) ?? null;
  }

  async createSession(userId: string, tokenHash: string, expiresAt: Date) {
    this.sessions.set(tokenHash, { userId, expiresAt });
  }

  async deleteSession(tokenHash: string) {
    this.sessions.delete(tokenHash);
  }

  async listUsers(scopedTenantId?: string) {
    return this.users.filter(
      (user) => !scopedTenantId || user.tenantId === scopedTenantId,
    );
  }

  async createInvitation(
    invitation: typeof import("../src/db/schema.js").authInvitations.$inferInsert,
  ) {
    const record = {
      id: randomUUID(),
      email: invitation.email,
      firstName: invitation.firstName,
      lastName: invitation.lastName,
      tenantId: invitation.tenantId,
      role: invitation.role ?? "user",
      tokenHash: invitation.tokenHash,
      invitedBy: invitation.invitedBy,
      expiresAt: invitation.expiresAt,
      acceptedAt: null,
      revokedAt: null,
      createdAt: new Date(),
    } satisfies AuthInvitationRecord;
    this.invitations.push(record);
    return record;
  }

  async findInvitation(tokenHash: string, now: Date) {
    return (
      this.invitations.find(
        (invitation) =>
          invitation.tokenHash === tokenHash &&
          invitation.expiresAt > now &&
          invitation.acceptedAt === null &&
          invitation.revokedAt === null,
      ) ?? null
    );
  }

  async acceptInvitation(invitationId: string, passwordHash: string, now: Date) {
    const invitation = this.invitations.find((item) => item.id === invitationId);
    if (!invitation || invitation.expiresAt <= now || invitation.acceptedAt) {
      throw new Error("Invitation unavailable");
    }
    invitation.acceptedAt = now;
    const user = createUser({
      email: invitation.email,
      passwordHash,
      firstName: invitation.firstName,
      lastName: invitation.lastName,
      tenantId: invitation.tenantId,
      role: invitation.role,
      isActive: true,
    });
    this.users.push(user);
    return user;
  }

  async updateUser(
    userId: string,
    scopedTenantId: string | null,
    patch: Partial<Pick<AuthUserRecord, "firstName" | "lastName" | "role" | "isActive">>,
  ) {
    const user = this.users.find(
      (item) =>
        item.id === userId && (!scopedTenantId || item.tenantId === scopedTenantId),
    );
    if (!user) return null;
    Object.assign(user, patch);
    if (patch.isActive === false) {
      for (const [hash, session] of this.sessions) {
        if (session.userId === userId) this.sessions.delete(hash);
      }
    }
    return user;
  }

  async updatePassword(userId: string, passwordHash: string, currentSessionHash: string) {
    const user = this.users.find((item) => item.id === userId);
    if (user) user.passwordHash = passwordHash;
    for (const [hash, session] of this.sessions) {
      if (session.userId === userId && hash !== currentSessionHash) {
        this.sessions.delete(hash);
      }
    }
  }

  async updateLastLogin(userId: string, at: Date) {
    const user = this.users.find((item) => item.id === userId);
    if (user) user.lastLoginAt = at;
  }
}

function createTestApp(repository: InMemoryAuthRepository) {
  const app = express();
  app.use(express.json());
  app.use("/api/v1/auth", createAuthRouter({ repository }));
  return app;
}

describe("authentication routes", () => {
  it("uses a generic login error and refuses untrusted origins", async () => {
    const repository = new InMemoryAuthRepository();
    repository.users.push(createUser({ passwordHash: await hash(password) }));
    const app = createTestApp(repository);

    const deniedOrigin = await request(app)
      .post("/api/v1/auth/login")
      .set("Origin", "https://untrusted.example")
      .send({ email: "admin@example.test", password });
    expect(deniedOrigin.status).toBe(403);

    const invalidCredentials = await request(app)
      .post("/api/v1/auth/login")
      .set("Origin", clientOrigin)
      .send({ email: "missing@example.test", password });
    expect(invalidCredentials.status).toBe(401);
    expect(invalidCredentials.body.error.message).toBe(
      "Email or password is incorrect.",
    );
  });

  it("creates an HttpOnly session cookie and revokes it on logout", async () => {
    const repository = new InMemoryAuthRepository();
    repository.users.push(createUser({ passwordHash: await hash(password) }));
    const app = createTestApp(repository);
    const login = await request(app)
      .post("/api/v1/auth/login")
      .set("Origin", clientOrigin)
      .send({ email: "admin@example.test", password });
    const cookie = login.headers["set-cookie"][0] as string;
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Lax");

    const session = await request(app)
      .get("/api/v1/auth/session")
      .set("Cookie", cookie.split(";")[0] as string);
    expect(session.body.session.profile.email).toBe("admin@example.test");

    const logout = await request(app)
      .post("/api/v1/auth/logout")
      .set("Origin", clientOrigin)
      .set("Cookie", cookie.split(";")[0] as string);
    expect(logout.status).toBe(204);
    const afterLogout = await request(app)
      .get("/api/v1/auth/session")
      .set("Cookie", cookie.split(";")[0] as string);
    expect(afterLogout.body.session).toBeNull();
  });

  it("prevents cross-tenant invitations and accepts a valid invitation once", async () => {
    const repository = new InMemoryAuthRepository();
    repository.users.push(createUser({ passwordHash: await hash(password) }));
    const app = createTestApp(repository);
    const login = await request(app)
      .post("/api/v1/auth/login")
      .set("Origin", clientOrigin)
      .send({ email: "admin@example.test", password });
    const cookie = login.headers["set-cookie"][0] as string;

    const crossTenant = await request(app)
      .post("/api/v1/auth/invitations")
      .set("Origin", clientOrigin)
      .set("Cookie", cookie.split(";")[0] as string)
      .send({
        email: "staff@example.test",
        firstName: "Staff",
        lastName: "Member",
        tenantId: otherTenantId,
      });
    expect(crossTenant.status).toBe(403);

    const created = await request(app)
      .post("/api/v1/auth/invitations")
      .set("Origin", clientOrigin)
      .set("Cookie", cookie.split(";")[0] as string)
      .send({
        email: "staff@example.test",
        firstName: "Staff",
        lastName: "Member",
        tenantId,
      });
    expect(created.status).toBe(201);
    const token = created.body.invitation.token as string;

    const accepted = await request(app)
      .post("/api/v1/auth/invitations/accept")
      .set("Origin", clientOrigin)
      .send({ token, password: "a secure invitation password" });
    expect(accepted.status).toBe(201);
    expect(accepted.body.session.profile.email).toBe("staff@example.test");

    const reused = await request(app)
      .post("/api/v1/auth/invitations/accept")
      .set("Origin", clientOrigin)
      .send({ token, password: "a secure invitation password" });
    expect(reused.status).toBe(400);
  });

  it("scopes user updates to the administrator tenant and revokes sessions on deactivation", async () => {
    const repository = new InMemoryAuthRepository();
    const passwordHash = await hash(password);
    const admin = createUser({ passwordHash });
    const staff = createUser({
      email: "staff@example.test",
      role: "user",
      passwordHash,
    });
    const otherTenantUser = createUser({
      email: "other@example.test",
      tenantId: otherTenantId,
      role: "user",
      passwordHash,
    });
    repository.users.push(admin, staff, otherTenantUser);
    const app = createTestApp(repository);
    const adminLogin = await request(app)
      .post("/api/v1/auth/login")
      .set("Origin", clientOrigin)
      .send({ email: admin.email, password });
    const adminCookie = adminLogin.headers["set-cookie"][0] as string;
    const staffLogin = await request(app)
      .post("/api/v1/auth/login")
      .set("Origin", clientOrigin)
      .send({ email: staff.email, password });
    const staffCookie = staffLogin.headers["set-cookie"][0] as string;

    const crossTenantUpdate = await request(app)
      .patch(`/api/v1/auth/users/${otherTenantUser.id}`)
      .set("Origin", clientOrigin)
      .set("Cookie", adminCookie.split(";")[0] as string)
      .send({ isActive: false });
    expect(crossTenantUpdate.status).toBe(404);

    const deactivated = await request(app)
      .patch(`/api/v1/auth/users/${staff.id}`)
      .set("Origin", clientOrigin)
      .set("Cookie", adminCookie.split(";")[0] as string)
      .send({ isActive: false, role: "admin" });
    expect(deactivated.status).toBe(200);
    expect(deactivated.body.user.profile.is_active).toBe(false);
    expect(deactivated.body.user.profile.role).toBe("admin");

    const revokedSession = await request(app)
      .get("/api/v1/auth/session")
      .set("Cookie", staffCookie.split(";")[0] as string);
    expect(revokedSession.body.session).toBeNull();
  });

  it("changes passwords and keeps the current session while revoking other sessions", async () => {
    const repository = new InMemoryAuthRepository();
    repository.users.push(createUser({ passwordHash: await hash(password) }));
    const app = createTestApp(repository);
    const firstLogin = await request(app)
      .post("/api/v1/auth/login")
      .set("Origin", clientOrigin)
      .send({ email: "admin@example.test", password });
    const firstCookie = firstLogin.headers["set-cookie"][0] as string;
    const secondLogin = await request(app)
      .post("/api/v1/auth/login")
      .set("Origin", clientOrigin)
      .send({ email: "admin@example.test", password });
    const secondCookie = secondLogin.headers["set-cookie"][0] as string;

    const changed = await request(app)
      .patch("/api/v1/auth/password")
      .set("Origin", clientOrigin)
      .set("Cookie", secondCookie.split(";")[0] as string)
      .send({
        currentPassword: password,
        newPassword: "a new secure password",
      });
    expect(changed.status).toBe(204);

    const firstSession = await request(app)
      .get("/api/v1/auth/session")
      .set("Cookie", firstCookie.split(";")[0] as string);
    expect(firstSession.body.session).toBeNull();

    const currentSession = await request(app)
      .get("/api/v1/auth/session")
      .set("Cookie", secondCookie.split(";")[0] as string);
    expect(currentSession.body.session.profile.email).toBe("admin@example.test");

    const oldPassword = await request(app)
      .post("/api/v1/auth/login")
      .set("Origin", clientOrigin)
      .send({ email: "admin@example.test", password });
    expect(oldPassword.status).toBe(401);
  });
});
