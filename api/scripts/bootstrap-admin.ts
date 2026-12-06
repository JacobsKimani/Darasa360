import { hash } from "@node-rs/argon2";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { closeDatabase, getDatabase } from "../src/config/database.js";
import { authUsers } from "../src/db/schema.js";

const bootstrapInput = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(12).max(256),
  firstName: z.string().trim().min(1).max(100),
  lastName: z.string().trim().min(1).max(100),
});

async function main(): Promise<void> {
  const parsed = bootstrapInput.safeParse({
    email: process.env.AUTH_BOOTSTRAP_EMAIL,
    password: process.env.AUTH_BOOTSTRAP_PASSWORD,
    firstName: process.env.AUTH_BOOTSTRAP_FIRST_NAME,
    lastName: process.env.AUTH_BOOTSTRAP_LAST_NAME,
  });
  if (!parsed.success) {
    throw new Error(
      "Set valid AUTH_BOOTSTRAP_EMAIL, AUTH_BOOTSTRAP_PASSWORD (12+ characters), AUTH_BOOTSTRAP_FIRST_NAME, and AUTH_BOOTSTRAP_LAST_NAME values.",
    );
  }

  const db = getDatabase();
  const [existingAdmin] = await db
    .select({ id: authUsers.id })
    .from(authUsers)
    .where(eq(authUsers.isPlatformAdmin, true))
    .limit(1);
  if (existingAdmin) {
    throw new Error("A platform administrator already exists; bootstrap is disabled.");
  }

  await db.insert(authUsers).values({
    email: parsed.data.email.toLowerCase(),
    passwordHash: await hash(parsed.data.password),
    firstName: parsed.data.firstName,
    lastName: parsed.data.lastName,
    tenantId: null,
    role: "admin",
    isPlatformAdmin: true,
    isActive: true,
  });
  console.info("Initial platform administrator created.");
}

try {
  await main();
} catch (error) {
  console.error(
    error instanceof Error ? error.message : "Admin bootstrap failed.",
  );
  process.exitCode = 1;
} finally {
  await closeDatabase();
}
