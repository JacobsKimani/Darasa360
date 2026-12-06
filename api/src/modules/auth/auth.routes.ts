import { createHash, randomBytes } from "node:crypto";
import { hash, verify } from "@node-rs/argon2";
import cookieParser from "cookie-parser";
import { rateLimit } from "express-rate-limit";
import { Router, type Request, type RequestHandler, type Response } from "express";
import { logger } from "../../config/logger.js";
import { config } from "../../config/env.js";
import {
  acceptInvitationSchema,
  changePasswordSchema,
  invitationSchema,
  loginSchema,
  updateUserSchema,
} from "./auth.schema.js";
import { AuthError } from "./auth.errors.js";
import {
  DrizzleAuthRepository,
  isUniqueViolation,
  type AuthRepository,
  type AuthUserRecord,
} from "./auth.repository.js";

const SESSION_COOKIE = "darasa360_session";
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const INVITATION_TTL_MS = 48 * 60 * 60 * 1000;
const dummyPasswordHash = hash("darasa360-invalid-login-padding");

export interface AuthRouterOptions {
  repository?: AuthRepository;
  now?: () => Date;
}

function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

function publicUser(user: AuthUserRecord) {
  return {
    id: user.id,
    email: user.email,
    profile: {
      id: user.id,
      tenant_id: user.tenantId,
      email: user.email,
      first_name: user.firstName,
      last_name: user.lastName,
      role: user.role,
      is_platform_admin: user.isPlatformAdmin,
      is_active: user.isActive,
      last_login_at: user.lastLoginAt,
      created_at: user.createdAt,
      updated_at: user.updatedAt,
    },
  };
}

function setSessionCookie(response: Response, token: string): void {
  response.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: config.secureCookies,
    sameSite: "lax",
    path: "/api/v1/auth",
    maxAge: SESSION_TTL_MS,
  });
}

function clearSessionCookie(response: Response): void {
  response.clearCookie(SESSION_COOKIE, {
    httpOnly: true,
    secure: config.secureCookies,
    sameSite: "lax",
    path: "/api/v1/auth",
  });
}

function requireTrustedOrigin(
  request: Request,
  response: Response,
): boolean {
  if (request.get("origin") === config.clientOrigin) return true;
  response.status(403).json({
    error: {
      code: "ORIGIN_NOT_ALLOWED",
      message: "This request origin is not allowed.",
    },
  });
  return false;
}

function validateBody<T>(
  schema: { safeParse: (input: unknown) => { success: true; data: T } | { success: false; error: { issues: unknown[] } } },
  request: Request,
  response: Response,
): T | null {
  const parsed = schema.safeParse(request.body);
  if (parsed.success) return parsed.data;
  response.status(400).json({
    error: {
      code: "INVALID_REQUEST",
      message: "Request data is invalid.",
      details: parsed.error.issues,
    },
  });
  return null;
}

function asyncRoute(
  handler: (request: Request, response: Response) => Promise<void>,
): RequestHandler {
  return (request, response, next) => {
    void handler(request, response).catch(next);
  };
}

export function createAuthRouter(options: AuthRouterOptions = {}): Router {
  const router = Router();
  router.use(cookieParser());

  const repository = options.repository ?? new DrizzleAuthRepository();
  const now = options.now ?? (() => new Date());
  const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: true,
    legacyHeaders: false,
  });
  const invitationLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: true,
    legacyHeaders: false,
  });

  const currentUser = async (request: Request): Promise<AuthUserRecord | null> => {
    const token = request.cookies?.[SESSION_COOKIE];
    if (typeof token !== "string" || token.length === 0) return null;
    return repository.findUserBySessionHash(hashToken(token), now());
  };

  router.get(
    "/session",
    asyncRoute(async (request, response) => {
      const user = await currentUser(request);
      response.json({ session: user ? publicUser(user) : null });
    }),
  );

  router.post(
    "/login",
    loginLimiter,
    (request, response, next) => {
      if (requireTrustedOrigin(request, response)) next();
    },
    asyncRoute(async (request, response) => {
      const input = validateBody(loginSchema, request, response);
      if (!input) return;

      const email = input.email.toLowerCase();
      const user = await repository.findUserByEmail(email);
      const passwordHash = user?.passwordHash ?? (await dummyPasswordHash);
      const passwordIsValid = await verify(passwordHash, input.password);
      if (!user || !user.isActive || !passwordIsValid) {
        throw new AuthError(
          "Email or password is incorrect.",
          401,
          "INVALID_CREDENTIALS",
        );
      }

      const issuedAt = now();
      const token = randomBytes(32).toString("base64url");
      const tokenHash = hashToken(token);
      await repository.updateLastLogin(user.id, issuedAt);
      await repository.createSession(
        user.id,
        tokenHash,
        new Date(issuedAt.getTime() + SESSION_TTL_MS),
      );
      setSessionCookie(response, token);
      response.json({ session: publicUser({ ...user, lastLoginAt: issuedAt }) });
    }),
  );

  router.patch(
    "/users/:userId",
    (request, response, next) => {
      if (requireTrustedOrigin(request, response)) next();
    },
    asyncRoute(async (request, response) => {
      const user = await currentUser(request);
      if (!user) {
        throw new AuthError("Authentication is required.", 401, "UNAUTHENTICATED");
      }
      if (!user.isPlatformAdmin && user.role !== "admin") {
        throw new AuthError("Administrator access is required.", 403, "FORBIDDEN");
      }
      if (!user.isPlatformAdmin && !user.tenantId) {
        throw new AuthError("This account has no school scope.", 403, "FORBIDDEN");
      }
      const userId = request.params.userId;
      if (typeof userId !== "string") {
        throw new AuthError("A valid user ID is required.", 400, "INVALID_USER_ID");
      }
      if (userId === user.id) {
        throw new AuthError(
          "Administrators cannot change their own account through this endpoint.",
          400,
          "SELF_EDIT_NOT_ALLOWED",
        );
      }
      const parsed = validateBody(updateUserSchema, request, response);
      if (!parsed) return;
      const target = await repository.updateUser(
        userId,
        user.isPlatformAdmin ? null : user.tenantId,
        {
          ...(parsed.firstName !== undefined && { firstName: parsed.firstName }),
          ...(parsed.lastName !== undefined && { lastName: parsed.lastName }),
          ...(parsed.role !== undefined && { role: parsed.role }),
          ...(parsed.isActive !== undefined && { isActive: parsed.isActive }),
        },
      );
      if (!target) {
        throw new AuthError("The user was not found in your scope.", 404, "USER_NOT_FOUND");
      }
      response.json({ user: publicUser(target) });
    }),
  );

  router.post(
    "/logout",
    (request, response, next) => {
      if (requireTrustedOrigin(request, response)) next();
    },
    asyncRoute(async (request, response) => {
      const token = request.cookies?.[SESSION_COOKIE];
      if (typeof token === "string" && token.length > 0) {
        await repository.deleteSession(hashToken(token));
      }
      clearSessionCookie(response);
      response.status(204).end();
    }),
  );

  router.get(
    "/users",
    asyncRoute(async (request, response) => {
      const user = await currentUser(request);
      if (!user) {
        throw new AuthError("Authentication is required.", 401, "UNAUTHENTICATED");
      }
      if (!user.isPlatformAdmin && user.role !== "admin") {
        throw new AuthError("Administrator access is required.", 403, "FORBIDDEN");
      }
      if (!user.isPlatformAdmin && !user.tenantId) {
        throw new AuthError("This account has no school scope.", 403, "FORBIDDEN");
      }
      const users = await repository.listUsers(
        user.isPlatformAdmin ? undefined : (user.tenantId ?? undefined),
      );
      response.json({ users: users.map(publicUser) });
    }),
  );

  router.post(
    "/invitations",
    (request, response, next) => {
      if (requireTrustedOrigin(request, response)) next();
    },
    asyncRoute(async (request, response) => {
      const user = await currentUser(request);
      if (!user) {
        throw new AuthError("Authentication is required.", 401, "UNAUTHENTICATED");
      }
      if (!user.isPlatformAdmin && user.role !== "admin") {
        throw new AuthError("Administrator access is required.", 403, "FORBIDDEN");
      }

      const input = validateBody(invitationSchema, request, response);
      if (!input) return;
      if (
        !user.isPlatformAdmin &&
        (!user.tenantId || input.tenantId !== user.tenantId)
      ) {
        throw new AuthError(
          "You can only invite users to your own school.",
          403,
          "TENANT_SCOPE_VIOLATION",
        );
      }

      const token = randomBytes(32).toString("base64url");
      const expiresAt = new Date(now().getTime() + INVITATION_TTL_MS);
      const invitation = await repository.createInvitation({
        email: input.email.toLowerCase(),
        firstName: input.firstName,
        lastName: input.lastName,
        tenantId: input.tenantId,
        role: input.role,
        tokenHash: hashToken(token),
        invitedBy: user.id,
        expiresAt,
      });

      response.status(201).json({
        invitation: {
          id: invitation.id,
          email: invitation.email,
          token,
          expires_at: invitation.expiresAt,
        },
      });
    }),
  );

  router.post(
    "/invitations/accept",
    invitationLimiter,
    (request, response, next) => {
      if (requireTrustedOrigin(request, response)) next();
    },
    asyncRoute(async (request, response) => {
      const input = validateBody(acceptInvitationSchema, request, response);
      if (!input) return;

      const invitation = await repository.findInvitation(
        hashToken(input.token),
        now(),
      );
      if (!invitation) {
        throw new AuthError(
          "This invitation is invalid, expired, or already used.",
          400,
          "INVITATION_INVALID",
        );
      }

      const user = await repository.acceptInvitation(
        invitation.id,
        await hash(input.password),
        now(),
      );
      const token = randomBytes(32).toString("base64url");
      const issuedAt = now();
      await repository.updateLastLogin(user.id, issuedAt);
      await repository.createSession(
        user.id,
        hashToken(token),
        new Date(issuedAt.getTime() + SESSION_TTL_MS),
      );
      setSessionCookie(response, token);
      response.status(201).json({
        session: publicUser({ ...user, lastLoginAt: issuedAt }),
      });
    }),
  );

  router.patch(
    "/password",
    (request, response, next) => {
      if (requireTrustedOrigin(request, response)) next();
    },
    asyncRoute(async (request, response) => {
      const user = await currentUser(request);
      if (!user) {
        throw new AuthError("Authentication is required.", 401, "UNAUTHENTICATED");
      }
      const input = validateBody(changePasswordSchema, request, response);
      if (!input) return;
      if (!(await verify(user.passwordHash, input.currentPassword))) {
        throw new AuthError(
          "The current password is incorrect.",
          400,
          "CURRENT_PASSWORD_INVALID",
        );
      }

      const token = request.cookies?.[SESSION_COOKIE];
      if (typeof token !== "string") {
        throw new AuthError("Authentication is required.", 401, "UNAUTHENTICATED");
      }
      await repository.updatePassword(
        user.id,
        await hash(input.newPassword),
        hashToken(token),
      );
      response.status(204).end();
    }),
  );

  router.use(
    (
      error: unknown,
      request: Request,
      response: Response,
      _next: (error?: unknown) => void,
    ) => {
      if (error instanceof AuthError) {
        response.status(error.statusCode).json({
          error: { code: error.code, message: error.message },
          request_id: request.get("x-request-id") ?? null,
        });
        return;
      }
      if (isUniqueViolation(error)) {
        response.status(409).json({
          error: {
            code: "EMAIL_ALREADY_EXISTS",
            message: "An account with this email already exists.",
          },
          request_id: request.get("x-request-id") ?? null,
        });
        return;
      }

      logger.error({ err: error }, "Authentication request failed");
      response.status(500).json({
        error: {
          code: "INTERNAL_ERROR",
          message: "The authentication request could not be completed.",
        },
        request_id: request.get("x-request-id") ?? null,
      });
    },
  );

  return router;
}
