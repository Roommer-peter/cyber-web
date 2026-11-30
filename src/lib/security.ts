import { cookies, headers } from 'next/headers';
import { NextResponse } from 'next/server';
import { SignJWT, jwtVerify } from 'jose';
import { z, ZodError, type ZodType } from 'zod';
import { dbGet, dbRun, type AuditStatus, type User, type UserRole } from '@/lib/db';

export const SESSION_COOKIE = 'account_session';
const sessionLifetimeSeconds = 15 * 60;
const sessionIssuer = 'account-data-management';
const sessionAudience = 'account-dashboard';

export const usernameSchema = z
  .string()
  .trim()
  .min(3)
  .max(30)
  .regex(/^[A-Za-z0-9_]+$/, 'Use 3-30 letters, numbers, or underscores.')
  .transform((value) => value.toLowerCase());

export const emailSchema = z
  .string()
  .trim()
  .email()
  .max(254)
  .transform((value) => value.toLowerCase());

export const passwordSchema = z
  .string()
  .min(12)
  .max(72)
  .refine((value) => new TextEncoder().encode(value).length <= 72, 'Password must be at most 72 UTF-8 bytes.')
  .regex(/[a-z]/, 'Include a lowercase letter.')
  .regex(/[A-Z]/, 'Include an uppercase letter.')
  .regex(/[0-9]/, 'Include a number.')
  .regex(/[^A-Za-z0-9]/, 'Include a symbol.');

export const idSchema = z
  .string()
  .regex(/^[1-9]\d{0,9}$/)
  .transform(Number)
  .pipe(z.number().int().positive().max(2_147_483_647));

export interface PublicUser {
  id: number;
  username: string;
  email: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
}

export class RequestValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RequestValidationError';
  }
}

export function publicUser(user: User): PublicUser {
  return {
    id: user.id,
    username: user.username,
    email: user.email,
    role: user.role,
    is_active: user.is_active === 1,
    created_at: user.created_at,
  };
}

export async function parseBody<T>(request: Request, schema: ZodType<T>): Promise<T> {
  const declaredLength = Number(request.headers.get('content-length') ?? 0);
  if (declaredLength > 16_384) {
    throw new RequestValidationError('Request body is too large.');
  }
  let rawBody: string;
  try {
    rawBody = await request.text();
  } catch {
    throw new RequestValidationError('Invalid JSON request body.');
  }
  if (new TextEncoder().encode(rawBody).length > 16_384) {
    throw new RequestValidationError('Request body is too large.');
  }
  let value: unknown;
  try {
    value = JSON.parse(rawBody) as unknown;
  } catch {
    throw new RequestValidationError('Invalid JSON request body.');
  }
  const parsed = schema.safeParse(value);
  if (!parsed.success) {
    const message = parsed.error.issues[0]?.message ?? 'Invalid request body.';
    throw new RequestValidationError(message);
  }
  return parsed.data;
}

export function apiError(error: unknown): NextResponse {
  if (error instanceof RequestValidationError || error instanceof ZodError) {
    return NextResponse.json({ error: error.message }, { status: 400 });
  }
  console.error('Request failed:', error);
  return NextResponse.json({ error: 'The request could not be completed.' }, { status: 500 });
}

export function authSecret(): Uint8Array {
  const configured = process.env.AUTH_SECRET;
  if (!configured && process.env.NODE_ENV === 'production') {
    throw new Error('AUTH_SECRET must be set in production.');
  }
  const secret = configured ?? 'local-development-secret-change-before-deploy-2026';
  if (new TextEncoder().encode(secret).length < 32) {
    throw new Error('AUTH_SECRET must contain at least 32 bytes.');
  }
  return new TextEncoder().encode(secret);
}

export async function createSessionToken(user: Pick<User, 'id' | 'role'>): Promise<string> {
  return new SignJWT({ role: user.role })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(String(user.id))
    .setIssuer(sessionIssuer)
    .setAudience(sessionAudience)
    .setIssuedAt()
    .setExpirationTime(`${sessionLifetimeSeconds}s`)
    .sign(authSecret());
}

export async function verifySessionToken(token: string): Promise<{ id: number; role: UserRole } | null> {
  try {
    const { payload } = await jwtVerify(token, authSecret(), {
      algorithms: ['HS256'],
      issuer: sessionIssuer,
      audience: sessionAudience,
    });
    const id = idSchema.safeParse(payload.sub);
    const role = z.enum(['admin', 'user']).safeParse(payload.role);
    if (!id.success || !role.success) return null;
    return { id: id.data, role: role.data };
  } catch {
    return null;
  }
}

export async function getCurrentUser(): Promise<User | null> {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!token) return null;
  const claims = await verifySessionToken(token);
  if (!claims) return null;
  const user = await dbGet<User>(
    `SELECT id, username, email, password_hash, role, is_active, created_at, updated_at
     FROM users WHERE id = ? AND is_active = 1`,
    [claims.id]
  );
  if (!user || user.role !== claims.role) return null;
  return user;
}

export function setSessionCookie(response: NextResponse, token: string): void {
  response.cookies.set(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    path: '/',
    maxAge: sessionLifetimeSeconds,
  });
}

export function clearSessionCookie(response: NextResponse): void {
  response.cookies.set(SESSION_COOKIE, '', {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    path: '/',
    maxAge: 0,
  });
}

export function originIsAllowed(request: Request): boolean {
  const origin = request.headers.get('origin');
  if (origin) {
    let parsedOrigin: URL;
    try {
      parsedOrigin = new URL(origin);
    } catch {
      return false;
    }
    const forwardedHost = request.headers.get('x-forwarded-host')?.split(',')[0]?.trim();
    const requestHost = forwardedHost ?? request.headers.get('host') ?? new URL(request.url).host;
    const forwardedProtocol = request.headers.get('x-forwarded-proto')?.split(',')[0]?.trim();
    const requestProtocol = forwardedProtocol
      ? `${forwardedProtocol}:`
      : new URL(request.url).protocol;
    if (
      parsedOrigin.host.toLowerCase() !== requestHost.toLowerCase() ||
      parsedOrigin.protocol !== requestProtocol
    ) {
      return false;
    }
  }
  return request.headers.get('sec-fetch-site') !== 'cross-site';
}

export async function getRequestIp(): Promise<string> {
  const requestHeaders = await headers();
  const candidate = requestHeaders.get('x-real-ip') ??
    requestHeaders.get('x-forwarded-for')?.split(',')[0]?.trim() ??
    '';
  return /^[A-Fa-f0-9:.]{1,64}$/.test(candidate) ? candidate : 'unknown';
}

export async function writeAuditLog(
  userId: number | null,
  action: string,
  ipAddress: string,
  status: AuditStatus
): Promise<void> {
  await dbRun(
    `INSERT INTO audit_logs (user_id, action, ip_address, status)
     VALUES (?, ?, ?, ?)`,
    [userId, action.slice(0, 80), ipAddress.slice(0, 64), status]
  );
}

export function roleSchema(): ZodType<UserRole> {
  return z.enum(['admin', 'user']);
}
