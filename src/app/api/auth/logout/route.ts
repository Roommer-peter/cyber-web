import { NextRequest, NextResponse } from 'next/server';
import {
  clearSessionCookie,
  getCurrentUser,
  getRequestIp,
  originIsAllowed,
  writeAuditLog,
} from '@/lib/security';

export async function POST(request: NextRequest) {
  if (!originIsAllowed(request)) {
    return NextResponse.json({ error: 'Request origin is not allowed.' }, { status: 403 });
  }
  const user = await getCurrentUser();
  if (user) {
    await writeAuditLog(user.id, 'auth.logout', await getRequestIp(), 'SUCCESS');
  }
  const response = NextResponse.json({ success: true });
  clearSessionCookie(response);
  return response;
}
