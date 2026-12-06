import {
  boolean,
  check,
  index,
  jsonb,
  numeric,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from "drizzle-orm/pg-core";
import { sql } from "drizzle-orm";

export const authUsers = pgTable(
  "auth_users",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    email: text("email").notNull(),
    passwordHash: text("password_hash").notNull(),
    firstName: text("first_name").notNull(),
    lastName: text("last_name").notNull(),
    tenantId: uuid("tenant_id"),
    role: text("role").default("user").notNull(),
    isPlatformAdmin: boolean("is_platform_admin").default(false).notNull(),
    isActive: boolean("is_active").default(true).notNull(),
    lastLoginAt: timestamp("last_login_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true })
      .defaultNow()
      .notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true })
      .defaultNow()
      .notNull(),
  },
  (table) => [
    uniqueIndex("auth_users_email_lower_key").on(sql`lower(${table.email})`),
    uniqueIndex("auth_users_single_platform_admin_key")
      .on(table.isPlatformAdmin)
      .where(sql`${table.isPlatformAdmin} = true`),
    index("auth_users_tenant_id_idx").on(table.tenantId),
    check("auth_users_role_check", sql`${table.role} IN ('admin', 'user')`),
    check(
      "auth_users_platform_admin_tenant_check",
      sql`${table.isPlatformAdmin} = false OR ${table.tenantId} IS NULL`,
    ),
  ],
);

export const authSessions = pgTable(
  "auth_sessions",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => authUsers.id, { onDelete: "cascade" }),
    tokenHash: text("token_hash").notNull(),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    createdAt: timestamp("created_at", { withTimezone: true })
      .defaultNow()
      .notNull(),
  },
  (table) => [
    uniqueIndex("auth_sessions_token_hash_key").on(table.tokenHash),
    index("auth_sessions_user_id_idx").on(table.userId),
    index("auth_sessions_expires_at_idx").on(table.expiresAt),
  ],
);

export const authInvitations = pgTable(
  "auth_invitations",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    email: text("email").notNull(),
    firstName: text("first_name").notNull(),
    lastName: text("last_name").notNull(),
    tenantId: uuid("tenant_id").notNull(),
    role: text("role").default("user").notNull(),
    tokenHash: text("token_hash").notNull(),
    invitedBy: uuid("invited_by")
      .notNull()
      .references(() => authUsers.id, { onDelete: "cascade" }),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    acceptedAt: timestamp("accepted_at", { withTimezone: true }),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true })
      .defaultNow()
      .notNull(),
  },
  (table) => [
    uniqueIndex("auth_invitations_token_hash_key").on(table.tokenHash),
    index("auth_invitations_email_idx").on(table.email),
    check("auth_invitations_role_check", sql`${table.role} IN ('admin', 'user')`),
  ],
);

export const mpesaTransactions = pgTable(
  "mpesa_transactions",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    operation: text("operation").notNull(),
    status: text("status").default("PENDING").notNull(),
    amount: numeric("amount", { precision: 14, scale: 2 }),
    phone: text("phone"),
    externalReference: text("external_reference"),
    idempotencyKey: text("idempotency_key"),
    requestFingerprint: text("request_fingerprint"),
    merchantRequestId: text("merchant_request_id"),
    checkoutRequestId: text("checkout_request_id"),
    conversationId: text("conversation_id"),
    originatorConversationId: text("originator_conversation_id"),
    mpesaReceipt: text("mpesa_receipt"),
    resultCode: text("result_code"),
    resultDescription: text("result_description"),
    balanceDetails:
      jsonb("balance_details").$type<
        Array<{ key: string; value: string | number }>
      >(),
    createdAt: timestamp("created_at", { withTimezone: true })
      .defaultNow()
      .notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true })
      .defaultNow()
      .notNull(),
  },
  (table) => [
    index("mpesa_transactions_external_reference_idx").on(
      table.externalReference,
    ),
    uniqueIndex("mpesa_transactions_idempotency_key_key").on(
      table.idempotencyKey,
    ),
    uniqueIndex("mpesa_transactions_merchant_request_id_key").on(
      table.merchantRequestId,
    ),
    uniqueIndex("mpesa_transactions_checkout_request_id_key").on(
      table.checkoutRequestId,
    ),
    uniqueIndex("mpesa_transactions_conversation_id_key").on(
      table.conversationId,
    ),
    uniqueIndex("mpesa_transactions_originator_conversation_id_key").on(
      table.originatorConversationId,
    ),
    uniqueIndex("mpesa_transactions_mpesa_receipt_key").on(table.mpesaReceipt),
    uniqueIndex("mpesa_transactions_pending_c2b_reference_idx")
      .on(table.externalReference)
      .where(
        sql`${table.operation} = 'C2B_INTENT' AND ${table.status} = 'PENDING'`,
      ),
    check(
      "mpesa_transactions_amount_nonnegative",
      sql`${table.amount} IS NULL OR ${table.amount} > 0`,
    ),
  ],
);
