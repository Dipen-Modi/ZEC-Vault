import { verifyAdminSecret, jsonResponse } from '../_crypto.js';

export async function onRequestPost(context) {
  const { request, env } = context;
  try {
    const body = await request.json();
    const secret = body.adminSecret || request.headers.get('X-Admin-Secret');

    if (!verifyAdminSecret(secret, env.ADMIN_SECRET)) {
      return jsonResponse({ ok: false, error: 'UNAUTHORIZED' }, 401);
    }

    const alefCount = await env.DB.prepare('SELECT COUNT(*) AS cnt FROM alef_accounts').first();
    const lmsCount = await env.DB.prepare('SELECT COUNT(*) AS cnt FROM lms_accounts').first();
    const metaRows = await env.DB.prepare('SELECT platform, last_file, record_count, updated_at FROM sync_meta').all();

    return jsonResponse({
      ok: true,
      stats: {
        alef_total: alefCount ? alefCount.cnt : 0,
        lms_total: lmsCount ? lmsCount.cnt : 0,
        meta: metaRows && metaRows.results ? metaRows.results : [],
      },
    });
  } catch (err) {
    return jsonResponse({ ok: false, error: err.message }, 500);
  }
}
