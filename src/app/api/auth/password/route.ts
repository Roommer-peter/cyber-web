import bcrypt from 'bcryptjs';
import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { dbRun } from '@/lib/db';
import {
  apiError,
  getCurrentUser,
  getRequestIp,
  originIsAllowed,
  parseBody,
  passwordSchema,
  writeAuditLog,
} from '@/lib/security';

const passwordChangeSchema = z.object({
  currentPassword: z.string().min(1).max(72)
    .refine((value) => new TextEncoder().encode(value).length <= 72),
  newPassword: passwordSchema,
}).strict();

export async function POST(request: NextRequest) {
  if (!originIsAllowed(request)) {
    return NextResponse.json({ error: 'Request origin is not allowed.' }, { status: 403 });
  }
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  const ip = await getRequestIp();
  try {
    const body = await parseBody(request, passwordChangeSchema);
    if (!(await bcrypt.compare(body.currentPassword, user.password_hash))) {
      await writeAuditLog(user.id, 'password.change', ip, 'FAILED');
      return NextResponse.json({ error: 'Current password is incorrect.' }, { status: 400 });
    }
    if (body.currentPassword === body.newPassword) {
      await writeAuditLog(user.id, 'password.change', ip, 'FAILED');
      return NextResponse.json({ error: 'Choose a new password different from your current one.' }, { status: 400 });
    }
    const passwordHash = await bcrypt.hash(body.newPassword, 12);
    await dbRun(
      'UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
      [passwordHash, user.id]
    );
    await writeAuditLog(user.id, 'password.change', ip, 'SUCCESS');
    return NextResponse.json({ success: true });
  } catch (error) {
    if (error instanceof z.ZodError || error instanceof Error && error.name === 'RequestValidationError') {
      await writeAuditLog(user.id, 'password.change', ip, 'FAILED');
    }
    return apiError(error);
  }
}
