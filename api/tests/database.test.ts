import { afterEach, describe, expect, it, vi } from "vitest";
import { closeDatabase, getDatabase } from "../src/config/database.js";
import { mpesaTransactions } from "../src/db/schema.js";

describe("database mock", () => {
  afterEach(async () => {
    await closeDatabase();
    vi.unstubAllEnvs();
  });

  it("builds schema-aware queries without requiring a database URL", () => {
    vi.stubEnv("DATABASE_URL", "");

    const db = getDatabase(undefined, { mock: true });
    const query = db
      .select({ id: mpesaTransactions.id })
      .from(mpesaTransactions)
      .toSQL();

    expect(query.sql).toContain('"mpesa_transactions"');
    expect(query.params).toEqual([]);
  });

  it("still requires a database URL for a live connection", () => {
    vi.stubEnv("DATABASE_URL", "");

    expect(() => getDatabase()).toThrow("DATABASE_URL is not configured.");
  });
});
