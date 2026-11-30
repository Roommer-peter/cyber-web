import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { dbAll } from '@/lib/db';
import { getCurrentUser } from '@/lib/security';

interface AuditLog {
  id: number;
  user_id: number | null;
  username: string | null;
  action: string;
  ip_address: string;
  status: 'SUCCESS' | 'FAILED';
  timestamp: string;
}

const querySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(100),
}).strict();

export async function GET(request: NextRequest) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  if (user.role !== 'admin') return NextResponse.json({ error: 'Administrator access required.' }, { status: 403 });

  const parsed = querySchema.safeParse(Object.fromEntries(request.nextUrl.searchParams.entries()));
  if (!parsed.success) return NextResponse.json({ error: 'Invalid query parameters.' }, { status: 400 });
  const logs = await dbAll<AuditLog>(
    `SELECT audit_logs.id, audit_logs.user_id, users.username, audit_logs.action,
            audit_logs.ip_address, audit_logs.status, audit_logs.timestamp
     FROM audit_logs
     LEFT JOIN users ON users.id = audit_logs.user_id
     ORDER BY audit_logs.id DESC LIMIT ?`,
    [parsed.data.limit]
  );
  return NextResponse.json({ logs });
}
