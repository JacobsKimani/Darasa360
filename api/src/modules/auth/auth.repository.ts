import { and, eq, gt, isNull, ne, sql } from "drizzle-orm";
import { getDatabase } from "../../config/database.js";
import {
  authInvitations,
  authSessions,
  authUsers,
} from "../../db/schema.js";
import { AuthError } from "./auth.errors.js";

export type AuthUserRecord = typeof authUsers.$inferSelect;
export type AuthInvitationRecord = typeof authInvitations.$inferSelect;

export interface AuthRepository {
  findUserByEmail(email: string): Promise<AuthUserRecord | null>;
  findUserBySessionHash(
    tokenHash: string,
    now: Date,
  ): Promise<AuthUserRecord | null>;
  createSession(
    userId: string,
    tokenHash: string,
    expiresAt: Date,
  ): Promise<void>;
  deleteSession(tokenHash: string): Promise<void>;
  listUsers(tenantId?: string): Promise<AuthUserRecord[]>;
  createInvitation(
    invitation: typeof authInvitations.$inferInsert,
  ): Promise<AuthInvitationRecord>;
  findInvitation(tokenHash: string, now: Date): Promise<AuthInvitationRecord | null>;
  acceptInvitation(
    invitationId: string,
    passwordHash: string,
    now: Date,
  ): Promise<AuthUserRecord>;
  updateUser(
    userId: string,
    tenantId: string | null,
    patch: Partial<Pick<AuthUserRecord, "firstName" | "lastName" | "role" | "isActive">>,
  ): Promise<AuthUserRecord | null>;
  updatePassword(
    userId: string,
    passwordHash: string,
    currentSessionHash: string,
  ): Promise<void>;
  updateLastLogin(userId: string, at: Date): Promise<void>;
}

export class DrizzleAuthRepository implements AuthRepository {
  async findUserByEmail(email: string): Promise<AuthUserRecord | null> {
    const [user] = await getDatabase()
      .select()
      .from(authUsers)
      .where(sql`lower(${authUsers.email}) = ${email}`)
      .limit(1);
    return user ?? null;
  }

  async findUserBySessionHash(
    tokenHash: string,
    now: Date,
  ): Promise<AuthUserRecord | null> {
    const [session] = await getDatabase()
      .select({ userId: authSessions.userId })
      .from(authSessions)
      .where(
        and(
          eq(authSessions.tokenHash, tokenHash),
          gt(authSessions.expiresAt, now),
        ),
      )
      .limit(1);
    if (!session) return null;

    const [user] = await getDatabase()
      .select()
      .from(authUsers)
      .where(and(eq(authUsers.id, session.userId), eq(authUsers.isActive, true)))
      .limit(1);
    return user ?? null;
  }

  async createSession(
    userId: string,
    tokenHash: string,
    expiresAt: Date,
  ): Promise<void> {
    await getDatabase().insert(authSessions).values({
      userId,
      tokenHash,
      expiresAt,
    });
  }

  async deleteSession(tokenHash: string): Promise<void> {
    await getDatabase()
      .delete(authSessions)
      .where(eq(authSessions.tokenHash, tokenHash));
  }

  async listUsers(tenantId?: string): Promise<AuthUserRecord[]> {
    const query = getDatabase().select().from(authUsers);
    const scopedQuery = tenantId
      ? query.where(eq(authUsers.tenantId, tenantId))
      : query;
    return scopedQuery.orderBy(authUsers.email);
  }

  async createInvitation(
    invitation: typeof authInvitations.$inferInsert,
  ): Promise<AuthInvitationRecord> {
    return getDatabase().transaction(async (transaction) => {
      await transaction
        .update(authInvitations)
        .set({ revokedAt: new Date() })
        .where(
          and(
            sql`lower(${authInvitations.email}) = ${invitation.email}`,
            eq(authInvitations.tenantId, invitation.tenantId!),
            isNull(authInvitations.acceptedAt),
            isNull(authInvitations.revokedAt),
          ),
        );

      const [created] = await transaction
        .insert(authInvitations)
        .values(invitation)
        .returning();
      return created;
    });
  }

  async findInvitation(
    tokenHash: string,
    now: Date,
  ): Promise<AuthInvitationRecord | null> {
    const [invitation] = await getDatabase()
      .select()
      .from(authInvitations)
      .where(
        and(
          eq(authInvitations.tokenHash, tokenHash),
          gt(authInvitations.expiresAt, now),
          isNull(authInvitations.acceptedAt),
          isNull(authInvitations.revokedAt),
        ),
      )
      .limit(1);
    return invitation ?? null;
  }

  async acceptInvitation(
    invitationId: string,
    passwordHash: string,
    now: Date,
  ): Promise<AuthUserRecord> {
    return getDatabase().transaction(async (transaction) => {
      const [invitation] = await transaction
        .update(authInvitations)
        .set({ acceptedAt: now })
        .where(
          and(
            eq(authInvitations.id, invitationId),
            gt(authInvitations.expiresAt, now),
            isNull(authInvitations.acceptedAt),
            isNull(authInvitations.revokedAt),
          ),
        )
        .returning();
      if (!invitation) {
        throw new AuthError(
          "This invitation is invalid, expired, or already used.",
          400,
          "INVITATION_INVALID",
        );
      }

      const [user] = await transaction
        .insert(authUsers)
        .values({
          email: invitation.email,
          passwordHash,
          firstName: invitation.firstName,
          lastName: invitation.lastName,
          tenantId: invitation.tenantId,
          role: invitation.role,
          isPlatformAdmin: false,
          isActive: true,
        })
        .returning();
      return user;
    });
  }

  async updateUser(
    userId: string,
    tenantId: string | null,
    patch: Partial<Pick<AuthUserRecord, "firstName" | "lastName" | "role" | "isActive">>,
  ): Promise<AuthUserRecord | null> {
    const userScope = tenantId
      ? and(eq(authUsers.id, userId), eq(authUsers.tenantId, tenantId))
      : eq(authUsers.id, userId);
    return getDatabase().transaction(async (transaction) => {
      const [updated] = await transaction
        .update(authUsers)
        .set({ ...patch, updatedAt: new Date() })
        .where(userScope)
        .returning();
      if (updated && patch.isActive === false) {
        await transaction
          .delete(authSessions)
          .where(eq(authSessions.userId, updated.id));
      }
      return updated ?? null;
    });
  }

  async updatePassword(
    userId: string,
    passwordHash: string,
    currentSessionHash: string,
  ): Promise<void> {
    await getDatabase().transaction(async (transaction) => {
      await transaction
        .update(authUsers)
        .set({ passwordHash, updatedAt: new Date() })
        .where(eq(authUsers.id, userId));
      await transaction
        .delete(authSessions)
        .where(
          and(
            eq(authSessions.userId, userId),
            ne(authSessions.tokenHash, currentSessionHash),
          ),
        );
    });
  }

  async updateLastLogin(userId: string, at: Date): Promise<void> {
    await getDatabase()
      .update(authUsers)
      .set({ lastLoginAt: at, updatedAt: at })
      .where(eq(authUsers.id, userId));
  }
}

export function isUniqueViolation(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "23505"
  );
}
