import { NextResponse } from 'next/server';
import { dbAll } from '@/lib/db';
import { getCurrentUser } from '@/lib/security';

interface AdminUser {
  id: number;
  username: string;
  email: string;
  role: 'admin' | 'user';
  is_active: number;
  created_at: string;
}

export async function GET() {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  if (user.role !== 'admin') return NextResponse.json({ error: 'Administrator access required.' }, { status: 403 });
  const users = await dbAll<AdminUser>(
    `SELECT id, username, email, role, is_active, created_at
     FROM users ORDER BY created_at DESC, id DESC`
  );
  return NextResponse.json({
    users: users.map((account) => ({ ...account, is_active: account.is_active === 1 })),
  });
}
