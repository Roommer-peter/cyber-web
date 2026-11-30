import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { dbGet, dbRun, type User } from '@/lib/db';
import {
  apiError,
  emailSchema,
  getCurrentUser,
  getRequestIp,
  originIsAllowed,
  parseBody,
  publicUser,
  usernameSchema,
  writeAuditLog,
} from '@/lib/security';

const profileSchema = z.object({
  username: usernameSchema.optional(),
  email: emailSchema.optional(),
}).strict().refine((value) => value.username !== undefined || value.email !== undefined);

export async function GET() {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  return NextResponse.json({ user: publicUser(user) });
}

export async function PATCH(request: NextRequest) {
  if (!originIsAllowed(request)) {
    return NextResponse.json({ error: 'Request origin is not allowed.' }, { status: 403 });
  }
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  const ip = await getRequestIp();
  try {
    const body = await parseBody(request, profileSchema);
    await dbRun(
      `UPDATE users
       SET username = COALESCE(?, username),
           email = COALESCE(?, email),
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ?`,
      [body.username ?? null, body.email ?? null, user.id]
    );
    const updatedUser = await dbGet<User>(
      `SELECT id, username, email, password_hash, role, is_active, created_at, updated_at
       FROM users WHERE id = ?`,
      [user.id]
    );
    if (!updatedUser) throw new Error('Updated account could not be loaded.');
    await writeAuditLog(user.id, 'profile.update', ip, 'SUCCESS');
    return NextResponse.json({ user: publicUser(updatedUser) });
  } catch (error) {
    if (error instanceof Error && error.message.includes('UNIQUE constraint failed')) {
      await writeAuditLog(user.id, 'profile.update', ip, 'FAILED');
      return NextResponse.json({ error: 'That username or email is already in use.' }, { status: 409 });
    }
    if (error instanceof z.ZodError || error instanceof Error && error.name === 'RequestValidationError') {
      await writeAuditLog(user.id, 'profile.update', ip, 'FAILED');
    }
    return apiError(error);
  }
}
