import { jwtVerify } from 'jose';
import { NextRequest, NextResponse } from 'next/server';

const issuer = 'account-data-management';
const audience = 'account-dashboard';

function getSecret(): Uint8Array {
  const configured = process.env.AUTH_SECRET;
  const secret = configured ?? 'local-development-secret-change-before-deploy-2026';
  return new TextEncoder().encode(secret);
}

async function isAdministrator(request: NextRequest): Promise<boolean> {
  const token = request.cookies.get('account_session')?.value;
  if (!process.env.AUTH_SECRET && process.env.NODE_ENV === 'production') return false;
  if (!token || getSecret().length < 32) return false;
  try {
    const { payload } = await jwtVerify(token, getSecret(), {
      algorithms: ['HS256'],
      issuer,
      audience,
    });
    return payload.role === 'admin';
  } catch {
    return false;
  }
}

function contentSecurityPolicy(nonce: string): string {
  const csp = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${process.env.NODE_ENV === 'development' ? " 'unsafe-eval'" : ''}`,
    `style-src 'self' 'nonce-${nonce}'`,
    "img-src 'self' data:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    'upgrade-insecure-requests',
  ].join('; ');
  return csp;
}

function applySecurityHeaders(
  response: NextResponse,
  nonce: string,
  isApiRequest: boolean
): NextResponse {
  response.headers.set('Content-Security-Policy', contentSecurityPolicy(nonce));
  response.headers.set('X-Frame-Options', 'DENY');
  response.headers.set('X-Content-Type-Options', 'nosniff');
  response.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  response.headers.set(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
  );
  if (isApiRequest) response.headers.set('Cache-Control', 'no-store');
  return response;
}

export async function proxy(request: NextRequest) {
  const nonceBytes = crypto.getRandomValues(new Uint8Array(16));
  const nonce = btoa(String.fromCharCode(...nonceBytes));
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set('x-nonce', nonce);
  requestHeaders.set('Content-Security-Policy', contentSecurityPolicy(nonce));
  const pathname = request.nextUrl.pathname;
  const isApiRequest = pathname.startsWith('/api/');

  if (pathname.startsWith('/api/admin/')) {
    const token = request.cookies.get('account_session')?.value;
    if (!token) {
      return applySecurityHeaders(
        NextResponse.json({ error: 'Authentication required.' }, { status: 401 }),
        nonce,
        isApiRequest
      );
    }
    if (!(await isAdministrator(request))) {
      return applySecurityHeaders(
        NextResponse.json({ error: 'Administrator access required.' }, { status: 403 }),
        nonce,
        isApiRequest
      );
    }
  }

  const response = NextResponse.next({ request: { headers: requestHeaders } });
  return applySecurityHeaders(response, nonce, isApiRequest);
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
