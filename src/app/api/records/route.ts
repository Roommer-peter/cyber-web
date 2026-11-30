import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { dbAll, dbRun } from '@/lib/db';
import {
  apiError,
  getCurrentUser,
  getRequestIp,
  originIsAllowed,
  parseBody,
  writeAuditLog,
} from '@/lib/security';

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

export async function GET() {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  const records = await dbAll<PersonalRecord>(
    `SELECT id, title, category, confidential_data, created_at
     FROM user_records WHERE user_id = ? ORDER BY created_at DESC, id DESC`,
    [user.id]
  );
  return NextResponse.json({ records });
}

export async function POST(request: NextRequest) {
  if (!originIsAllowed(request)) {
    return NextResponse.json({ error: 'Request origin is not allowed.' }, { status: 403 });
  }
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  const ip = await getRequestIp();
  try {
    const body = await parseBody(request, recordSchema);
    const result = await dbRun(
      `INSERT INTO user_records (user_id, title, category, confidential_data)
       VALUES (?, ?, ?, ?)`,
      [user.id, body.title, body.category, body.confidential_data]
    );
    const records = await dbAll<PersonalRecord>(
      `SELECT id, title, category, confidential_data, created_at
       FROM user_records WHERE id = ? AND user_id = ?`,
      [result.lastID, user.id]
    );
    await writeAuditLog(user.id, 'record.create', ip, 'SUCCESS');
    return NextResponse.json({ record: records[0] }, { status: 201 });
  } catch (error) {
    if (error instanceof z.ZodError || error instanceof Error && error.name === 'RequestValidationError') {
      await writeAuditLog(user.id, 'record.create', ip, 'FAILED');
    }
    return apiError(error);
  }
}
