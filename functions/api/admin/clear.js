import { verifyAdminSecret, jsonResponse } from '../_crypto.js';

export async function onRequestPost(context) {
  const { request, env } = context;
  try {
    const body = await request.json();
    const secret = body.adminSecret || request.headers.get('X-Admin-Secret');

    if (!verifyAdminSecret(secret, env.ADMIN_SECRET)) {
      return jsonResponse({ ok: false, error: 'UNAUTHORIZED' }, 401);
    }

    const platform = body.platform;
    if (platform === 'alef') {
      await env.DB.prepare('DELETE FROM alef_accounts').run();
      await env.DB.prepare('DELETE FROM sync_meta WHERE platform = ?').bind('alef').run();
    } else if (platform === 'lms') {
      await env.DB.prepare('DELETE FROM lms_accounts').run();
      await env.DB.prepare('DELETE FROM sync_meta WHERE platform = ?').bind('lms').run();
    } else {
      return jsonResponse({ ok: false, error: 'Invalid platform' }, 400);
    }

    return jsonResponse({ ok: true });
  } catch (err) {
    return jsonResponse({ ok: false, error: err.message }, 500);
  }
}
