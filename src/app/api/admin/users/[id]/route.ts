import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { dbGet, dbRun } from '@/lib/db';
import {
  apiError,
  getCurrentUser,
  getRequestIp,
  idSchema,
  originIsAllowed,
  parseBody,
  roleSchema,
  writeAuditLog,
} from '@/lib/security';

interface RouteContext {
  params: Promise<{ id: string }>;
}

const userUpdateSchema = z.object({
  role: roleSchema().optional(),
  is_active: z.boolean().optional(),
}).strict().refine((value) => value.role !== undefined || value.is_active !== undefined);

interface AdminTarget {
  id: number;
}

export async function PATCH(request: NextRequest, context: RouteContext) {
  if (!originIsAllowed(request)) {
    return NextResponse.json({ error: 'Request origin is not allowed.' }, { status: 403 });
  }
  const actor = await getCurrentUser();
  if (!actor) return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  if (actor.role !== 'admin') return NextResponse.json({ error: 'Administrator access required.' }, { status: 403 });
  const parsedId = idSchema.safeParse((await context.params).id);
  if (!parsedId.success) return NextResponse.json({ error: 'Invalid account ID.' }, { status: 400 });
  const ip = await getRequestIp();

  try {
    const body = await parseBody(request, userUpdateSchema);
    if (parsedId.data === actor.id && (body.role === 'user' || body.is_active === false)) {
      await writeAuditLog(actor.id, 'admin.user.update', ip, 'FAILED');
      return NextResponse.json({ error: 'You cannot remove your own administrator access.' }, { status: 400 });
    }

    const target = await dbGet<AdminTarget>(
      'SELECT id FROM users WHERE id = ?',
      [parsedId.data]
    );
    if (!target) {
      await writeAuditLog(actor.id, 'admin.user.update', ip, 'FAILED');
      return NextResponse.json({ error: 'Account not found.' }, { status: 404 });
    }
    const role = body.role ?? null;
    const isActive = body.is_active === undefined ? null : body.is_active ? 1 : 0;
    const result = await dbRun(
      `UPDATE users
       SET role = COALESCE(?, role),
           is_active = COALESCE(?, is_active),
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ?
         AND (
           (COALESCE(?, role) = 'admin' AND COALESCE(?, is_active) = 1)
           OR EXISTS (
             SELECT 1 FROM users AS other_admin
             WHERE other_admin.role = 'admin'
               AND other_admin.is_active = 1
               AND other_admin.id != users.id
           )
         )`,
      [role, isActive, target.id, role, isActive]
    );
    if (result.changes === 0) {
      await writeAuditLog(actor.id, 'admin.user.update', ip, 'FAILED');
      return NextResponse.json({ error: 'At least one active administrator must remain.' }, { status: 409 });
    }
    await writeAuditLog(actor.id, 'admin.user.update', ip, 'SUCCESS');
    return NextResponse.json({ success: true });
  } catch (error) {
    if (error instanceof z.ZodError || error instanceof Error && error.name === 'RequestValidationError') {
      await writeAuditLog(actor.id, 'admin.user.update', ip, 'FAILED');
    }
    return apiError(error);
  }
}
