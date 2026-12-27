import { SignJWT, jwtVerify } from 'jose';
import type { Env } from '../types.ts';
import { APIError } from './http.ts';
import { secureResponse } from '../http-security.ts';
import { workspaceState } from './workspace.ts';
import { encryptionKeyBytes } from './crypto.ts';

const sessionCookie = '__Host-edgessh-session';
const sessionSeconds = 30 * 24 * 60 * 60;
const maxFailures = 5;
const lockSeconds = 15 * 60;
const encoder = new TextEncoder();
type PasswordConfig = Env & Required<Pick<Env, 'APP_ORIGIN' | 'ADMIN_USERNAME' | 'ADMIN_PASSWORD'>>;

function config(env: Env): PasswordConfig {
  if (!env.APP_ORIGIN || !env.ADMIN_USERNAME || !env.ADMIN_PASSWORD || !env.ENCRYPTION_KEY) {
    throw new APIError('管理员尚未配置账号密码登录。', 503);
  }
  return env as PasswordConfig;
}

function cookie(request: Request, name: string): string | undefined {
  return request.headers.get('Cookie')?.split(';').map((part) => part.trim())
    .find((part) => part.startsWith(`${name}=`))?.slice(name.length + 1);
}

async function signingKey(secret: string): Promise<Uint8Array> {
  const material = await crypto.subtle.importKey('raw', encryptionKeyBytes(secret), 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({
    name: 'HKDF', hash: 'SHA-256', salt: encoder.encode('edgessh:v1'),
    info: encoder.encode('password-session-cookie'),
  }, material, 256));
}

async function digest(value: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(value)));
}

async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const [da, db] = await Promise.all([digest(a), digest(b)]);
  let diff = 0;
  for (let i = 0; i < da.length; i++) diff |= da[i] ^ db[i];
  return diff === 0;
}

function loginPage(error = ''): Response {
  const message = error ? `<p class="err" role="alert">${error}</p>` : '';
  const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>EdgeSSH 登录</title>
<style>body{font-family:system-ui,sans-serif;background:#0b1220;color:#e5edf7;display:grid;place-items:center;min-height:100vh;margin:0}
main{width:min(92vw,360px);background:#121c2e;border:1px solid #24334d;border-radius:14px;padding:28px;box-sizing:border-box}
h1{font-size:20px;margin:0 0 6px}p{color:#93a4bb;font-size:14px}label{display:block;margin:16px 0 6px;font-size:14px}
input{width:100%;box-sizing:border-box;padding:11px 12px;border-radius:8px;border:1px solid #33465f;background:#0b1220;color:#fff}
button{width:100%;margin-top:20px;padding:12px;border:0;border-radius:8px;background:#2f7cf6;color:#fff;font-size:15px;cursor:pointer}
.err{color:#ff8f8f}</style></head><body><main><h1>EdgeSSH 登录</h1><p>请输入管理员账号和密码。</p>${message}
<form method="post" action="/auth/login"><label for="u">账号</label>
<input id="u" name="username" autocomplete="username" required autofocus>
<label for="p">密码</label><input id="p" name="password" type="password" autocomplete="current-password" required>
<button type="submit">登录</button></form></main></body></html>`;
  return secureResponse(new Response(html, {
    status: error ? 401 : 200,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
  }));
}

async function attemptKey(request: Request, username: string): Promise<string> {
  const ip = request.headers.get('CF-Connecting-IP') ?? 'local';
  const hash = await digest(`${ip}\n${username.toLowerCase()}`);
  return [...hash].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function passwordLogin(request: Request, env: Env): Promise<Response> {
  const settings = config(env);
  if (new URL(request.url).origin !== settings.APP_ORIGIN) throw new APIError('请从配置的正式入口登录。', 400);
  if (request.method === 'GET') return loginPage();
  if (request.method !== 'POST') throw new APIError('Method not allowed', 405);
  const origin = request.headers.get('Origin');
  if ((origin && origin !== settings.APP_ORIGIN) || request.headers.get('Sec-Fetch-Site') === 'cross-site') {
    throw new APIError('不允许跨站请求。', 403);
  }
  const form = await request.formData().catch(() => null);
  const username = String(form?.get('username') ?? '');
  const password = String(form?.get('password') ?? '');
  if (!username || username.length > 128 || !password || password.length > 1024) return loginPage('账号或密码不正确。');
  const key = await attemptKey(request, username);
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare('SELECT failures, locked_until FROM login_attempts WHERE attempt_key = ?')
    .bind(key).first<{ failures: number; locked_until: number }>();
  if (row && row.locked_until > now) {
    return secureResponse(new Response('登录尝试过多，请 15 分钟后再试。', {
      status: 429, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'Retry-After': String(row.locked_until - now) },
    }));
  }
  const [userOk, passOk] = await Promise.all([
    constantTimeEqual(username, settings.ADMIN_USERNAME),
    constantTimeEqual(password, settings.ADMIN_PASSWORD),
  ]);
  if (!userOk || !passOk) {
    const failures = (row && row.locked_until > now - lockSeconds ? row.failures : 0) + 1;
    const lockedUntil = failures >= maxFailures ? now + lockSeconds : 0;
    await env.DB.prepare(
      `INSERT INTO login_attempts (attempt_key, failures, locked_until, updated_at) VALUES (?, ?, ?, ?)
       ON CONFLICT(attempt_key) DO UPDATE SET failures = excluded.failures, locked_until = excluded.locked_until, updated_at = excluded.updated_at`,
    ).bind(key, failures, lockedUntil, now).run();
    await new Promise((resolve) => setTimeout(resolve, 500));
    return loginPage('账号或密码不正确。');
  }
  await env.DB.prepare('DELETE FROM login_attempts WHERE attempt_key = ?').bind(key).run();
  const workspace = await workspaceState(env);
  if (workspace.authProvider !== 'password') throw new APIError('当前未启用账号密码登录。', 503);
  const session = await new SignJWT({ sub: settings.ADMIN_USERNAME, username: settings.ADMIN_USERNAME, revision: workspace.authRevision })
    .setProtectedHeader({ alg: 'HS256' }).setIssuer(settings.APP_ORIGIN)
    .setAudience(`edgessh:password-session:${settings.ADMIN_USERNAME}`)
    .setIssuedAt().setExpirationTime(`${sessionSeconds}s`)
    .sign(await signingKey(settings.ENCRYPTION_KEY));
  return secureResponse(new Response(null, {
    status: 302,
    headers: {
      Location: '/', 'Cache-Control': 'no-store',
      'Set-Cookie': `${sessionCookie}=${session}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${sessionSeconds}`,
    },
  }));
}

export async function passwordAccount(request: Request, env: Env, authRevision: number): Promise<{ username: string }> {
  const settings = config(env);
  const token = cookie(request, sessionCookie);
  if (!token) throw new APIError('请先登录。', 401);
  try {
    const { payload } = await jwtVerify(token, await signingKey(settings.ENCRYPTION_KEY), {
      issuer: settings.APP_ORIGIN, audience: `edgessh:password-session:${settings.ADMIN_USERNAME}`,
      algorithms: ['HS256'], requiredClaims: ['exp', 'iat'],
    });
    if (payload.sub !== settings.ADMIN_USERNAME || payload.username !== settings.ADMIN_USERNAME
      || payload.revision !== authRevision) throw new Error('Invalid identity');
    return { username: settings.ADMIN_USERNAME };
  } catch {
    throw new APIError('登录已过期，请重新登录。', 401);
  }
}
