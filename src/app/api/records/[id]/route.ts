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
  writeAuditLog,
} from '@/lib/security';

interface RouteContext {
  params: Promise<{ id: string }>;
}

interface PersonalRecord {
  id: number;
  title: string;
  category: string;
  confidential_data: string;
  created_at: string;
}

const recordSchema = z.object({
  title: z.string().trim().min(1).max(120),
  category: z.string().trim().min(1).max(60),
  confidential_data: z.string().trim().min(1).max(10000),
}).strict();

async function getRecordId(context: RouteContext): Promise<number | null> {
  const { id } = await context.params;
  const parsed = idSchema.safeParse(id);
  return parsed.success ? parsed.data : null;
}

export async function GET(_request: NextRequest, context: RouteContext) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  const id = await getRecordId(context);
  if (id === null) return NextResponse.json({ error: 'Invalid record ID.' }, { status: 400 });
  const record = await dbGet<PersonalRecord>(
    `SELECT id, title, category, confidential_data, created_at
     FROM user_records WHERE id = ? AND user_id = ?`,
    [id, user.id]
  );
  if (!record) return NextResponse.json({ error: 'Record not found.' }, { status: 404 });
  return NextResponse.json({ record });
}

export async function PUT(request: NextRequest, context: RouteContext) {
  if (!originIsAllowed(request)) {
    return NextResponse.json({ error: 'Request origin is not allowed.' }, { status: 403 });
  }
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  const id = await getRecordId(context);
  if (id === null) return NextResponse.json({ error: 'Invalid record ID.' }, { status: 400 });
  const ip = await getRequestIp();
  try {
    const body = await parseBody(request, recordSchema);
    const result = await dbRun(
      `UPDATE user_records
       SET title = ?, category = ?, confidential_data = ?
       WHERE id = ? AND user_id = ?`,
      [body.title, body.category, body.confidential_data, id, user.id]
    );
    if (result.changes === 0) {
      await writeAuditLog(user.id, 'record.update', ip, 'FAILED');
      return NextResponse.json({ error: 'Record not found.' }, { status: 404 });
    }
    const record = await dbGet<PersonalRecord>(
      `SELECT id, title, category, confidential_data, created_at
       FROM user_records WHERE id = ? AND user_id = ?`,
      [id, user.id]
    );
    await writeAuditLog(user.id, 'record.update', ip, 'SUCCESS');
    return NextResponse.json({ record });
  } catch (error) {
    if (error instanceof z.ZodError || error instanceof Error && error.name === 'RequestValidationError') {
      await writeAuditLog(user.id, 'record.update', ip, 'FAILED');
    }
    return apiError(error);
  }
}

export async function DELETE(request: NextRequest, context: RouteContext) {
  if (!originIsAllowed(request)) {
    return NextResponse.json({ error: 'Request origin is not allowed.' }, { status: 403 });
  }
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  const id = await getRecordId(context);
  if (id === null) return NextResponse.json({ error: 'Invalid record ID.' }, { status: 400 });
  const ip = await getRequestIp();
  const result = await dbRun(
    'DELETE FROM user_records WHERE id = ? AND user_id = ?',
    [id, user.id]
  );
  const status = result.changes > 0 ? 'SUCCESS' : 'FAILED';
  await writeAuditLog(user.id, 'record.delete', ip, status);
  if (result.changes === 0) return NextResponse.json({ error: 'Record not found.' }, { status: 404 });
  return NextResponse.json({ success: true });
}
