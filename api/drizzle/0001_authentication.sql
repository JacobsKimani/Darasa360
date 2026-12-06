CREATE TABLE "auth_users" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"email" text NOT NULL,
	"password_hash" text NOT NULL,
	"first_name" text NOT NULL,
	"last_name" text NOT NULL,
	"tenant_id" uuid,
	"role" text DEFAULT 'user' NOT NULL,
	"is_platform_admin" boolean DEFAULT false NOT NULL,
	"is_active" boolean DEFAULT true NOT NULL,
	"last_login_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "auth_users_role_check" CHECK ("role" IN ('admin', 'user')),
	CONSTRAINT "auth_users_platform_admin_tenant_check" CHECK ("is_platform_admin" = false OR "tenant_id" IS NULL)
);
--> statement-breakpoint
CREATE UNIQUE INDEX "auth_users_email_lower_key" ON "auth_users" USING btree (lower("email"));
--> statement-breakpoint
CREATE UNIQUE INDEX "auth_users_single_platform_admin_key" ON "auth_users" USING btree ("is_platform_admin") WHERE "is_platform_admin" = true;
--> statement-breakpoint
CREATE INDEX "auth_users_tenant_id_idx" ON "auth_users" USING btree ("tenant_id");
--> statement-breakpoint
CREATE TABLE "auth_sessions" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid NOT NULL REFERENCES "auth_users"("id") ON DELETE CASCADE,
	"token_hash" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX "auth_sessions_token_hash_key" ON "auth_sessions" USING btree ("token_hash");
--> statement-breakpoint
CREATE INDEX "auth_sessions_user_id_idx" ON "auth_sessions" USING btree ("user_id");
--> statement-breakpoint
CREATE INDEX "auth_sessions_expires_at_idx" ON "auth_sessions" USING btree ("expires_at");
--> statement-breakpoint
CREATE TABLE "auth_invitations" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"email" text NOT NULL,
	"first_name" text NOT NULL,
	"last_name" text NOT NULL,
	"tenant_id" uuid NOT NULL,
	"role" text DEFAULT 'user' NOT NULL,
	"token_hash" text NOT NULL,
	"invited_by" uuid NOT NULL REFERENCES "auth_users"("id") ON DELETE CASCADE,
	"expires_at" timestamp with time zone NOT NULL,
	"accepted_at" timestamp with time zone,
	"revoked_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "auth_invitations_role_check" CHECK ("role" IN ('admin', 'user'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX "auth_invitations_token_hash_key" ON "auth_invitations" USING btree ("token_hash");
--> statement-breakpoint
CREATE INDEX "auth_invitations_email_idx" ON "auth_invitations" USING btree ("email");
