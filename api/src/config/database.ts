import "./load-env.js";
import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import { logger } from "./logger.js";
import * as schema from "../db/schema.js";

type DatabaseConnection = {
  pool?: Pool;
  db: NodePgDatabase<typeof schema>;
};

const connections = new Map<string, DatabaseConnection>();

export function getDatabase(
  connectionString = process.env.DATABASE_URL,
  options: { mock?: boolean } = {},
): NodePgDatabase<typeof schema> {
  if (!options.mock && !connectionString) {
    throw new Error("DATABASE_URL is not configured.");
  }

  const cacheKey = options.mock
    ? "mock:default"
    : `postgres:${connectionString}`;
  let connection = connections.get(cacheKey);
  if (!connection) {
    if (options.mock) {
      connection = { db: drizzle.mock({ schema }) };
    } else {
      const pool = new Pool({ connectionString });
      pool.on("error", (error) => {
        logger.error({ err: error }, "Postgres pool error");
      });
      connection = { pool, db: drizzle(pool, { schema }) };
    }
    connections.set(cacheKey, connection);
  }

  return connection.db;
}

export async function closeDatabase(): Promise<void> {
  const pools = Array.from(connections.values())
    .map(({ pool }) => pool)
    .filter((pool): pool is Pool => pool !== undefined);
  connections.clear();
  await Promise.all(pools.map((pool) => pool.end()));
}
