import bcrypt from 'bcryptjs';
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { dbGet, dbRun, type User } from '@/lib/db';
import {
  apiError,
  createSessionToken,
  emailSchema,
  getRequestIp,
  originIsAllowed,
  parseBody,
  passwordSchema,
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

const registerSchema = z.object({
  username: usernameSchema,
  email: emailSchema,
  password: passwordSchema,
}).strict();

export async function POST(request: NextRequest) {
  if (!originIsAllowed(request)) {
    return NextResponse.json({ error: 'Request origin is not allowed.' }, { status: 403 });
  }
  const ip = await getRequestIp();
  let identifier = 'invalid';
  try {
    const body = await parseBody(request, registerSchema);
    identifier = `${body.username}:${body.email}`;
    const wait = rateLimitRemaining(request, identifier);
    if (wait > 0) {
      await writeAuditLog(null, 'account.register', ip, 'FAILED');
      return NextResponse.json(
        { error: 'Too many attempts. Try again later.', retryAfter: wait },
        { status: 429, headers: { 'Retry-After': String(wait) } }
      );
    }

    const passwordHash = await bcrypt.hash(body.password, 12);
    const result = await dbRun(
      `INSERT INTO users (username, email, password_hash, role)
       VALUES (?, ?, ?, 'user')`,
      [body.username, body.email, passwordHash]
    );
    const user = await dbGet<User>(
      `SELECT id, username, email, password_hash, role, is_active, created_at, updated_at
       FROM users WHERE id = ?`,
      [result.lastID]
    );
    if (!user) throw new Error('Registered account could not be loaded.');

    clearAuthFailures(request, identifier);
    await writeAuditLog(user.id, 'account.register', ip, 'SUCCESS');
    const response = NextResponse.json({ user: publicUser(user) }, { status: 201 });
    setSessionCookie(response, await createSessionToken(user));
    return response;
  } catch (error) {
    if (error instanceof z.ZodError || error instanceof RequestValidationError) {
      recordAuthFailure(request, identifier);
      await writeAuditLog(null, 'account.register', ip, 'FAILED');
      return apiError(error);
    }
    if (
      error instanceof Error &&
      (error.message.includes('UNIQUE constraint failed: users.username') ||
        error.message.includes('UNIQUE constraint failed: users.email'))
    ) {
      recordAuthFailure(request, identifier);
      await writeAuditLog(null, 'account.register', ip, 'FAILED');
      return NextResponse.json(
        { error: 'Unable to create an account with those details.' },
        { status: 409 }
      );
    }
    return apiError(error);
  }
}
