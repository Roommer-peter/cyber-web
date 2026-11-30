import bcrypt from 'bcryptjs';
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { dbGet, type User } from '@/lib/db';
import {
  apiError,
  createSessionToken,
  getRequestIp,
  originIsAllowed,
  parseBody,
  publicUser,
  RequestValidationError,
  setSessionCookie,
  usernameSchema,
  writeAuditLog,
} from '@/lib/security';
import {
  clearAuthFailures,
  rateLimitRemaining,
  recordAuthFailure,
} from '@/lib/rate-limit';

const loginSchema = z.object({
  username: usernameSchema,
  password: z.string().min(1).max(72)
    .refine((value) => new TextEncoder().encode(value).length <= 72),
}).strict();
const dummyHash = bcrypt.hash('not-a-real-account-password', 12);

export async function POST(request: NextRequest) {
  if (!originIsAllowed(request)) {
    return NextResponse.json({ error: 'Request origin is not allowed.' }, { status: 403 });
  }
  const ip = await getRequestIp();
  let username = 'invalid';
  try {
    const body = await parseBody(request, loginSchema);
    username = body.username;
    const wait = rateLimitRemaining(request, username);
    if (wait > 0) {
      await writeAuditLog(null, 'auth.login', ip, 'FAILED');
      return NextResponse.json(
        { error: 'Too many attempts. Try again later.', retryAfter: wait },
        { status: 429, headers: { 'Retry-After': String(wait) } }
      );
    }

    const user = await dbGet<User>(
      `SELECT id, username, email, password_hash, role, is_active, created_at, updated_at
       FROM users WHERE username = ?`,
      [username]
    );
    const passwordMatches = await bcrypt.compare(body.password, user?.password_hash ?? await dummyHash);
    if (!user || !passwordMatches || user.is_active !== 1) {
      recordAuthFailure(request, username);
      await writeAuditLog(user?.id ?? null, 'auth.login', ip, 'FAILED');
      return NextResponse.json(
        { error: 'Username or password is incorrect.' },
        { status: 401 }
      );
    }

    clearAuthFailures(request, username);
    await writeAuditLog(user.id, 'auth.login', ip, 'SUCCESS');
    const response = NextResponse.json({ user: publicUser(user) });
    setSessionCookie(response, await createSessionToken(user));
    return response;
  } catch (error) {
    if (error instanceof z.ZodError || error instanceof RequestValidationError) {
      recordAuthFailure(request, username);
      await writeAuditLog(null, 'auth.login', ip, 'FAILED');
    }
    return apiError(error);
  }
}
