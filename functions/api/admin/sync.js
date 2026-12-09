import { encryptPassword, verifyAdminSecret, extractStudentId, jsonResponse } from '../_crypto.js';

export async function onRequestPost(context) {
  const { request, env } = context;
  try {
    const body = await request.json();
    const secret = body.adminSecret || request.headers.get('X-Admin-Secret');

    if (!verifyAdminSecret(secret, env.ADMIN_SECRET)) {
      return jsonResponse({ ok: false, error: 'UNAUTHORIZED' }, 401);
    }

    if (!env.ENCRYPTION_SECRET_KEY) {
      return jsonResponse({ ok: false, error: 'ENCRYPTION_SECRET_KEY missing in Cloudflare settings.' }, 500);
    }

    const platform = body.platform; // 'alef' or 'lms'
    const records = Array.isArray(body.records) ? body.records : [];
    const fileName = String(body.fileName || '').slice(0, 160);
    const isFinalChunk = Boolean(body.isFinalChunk);
    const totalUploaded = Number(body.totalUploaded || records.length);

    if (platform !== 'alef' && platform !== 'lms') {
      return jsonResponse({ ok: false, error: 'Invalid platform target.' }, 400);
    }

    const now = new Date().toISOString();
    const stmts = [];

    if (platform === 'alef') {
      for (const rec of records) {
        const sid = extractStudentId(rec.student_id || rec.alef_email);
        const email = String(rec.alef_email || '').trim().toLowerCase();
        const pass = String(rec.password || '').trim();
        const name = String(rec.full_name_en || '').trim();
        const grade = String(rec.grade || '').trim();
        const section = String(rec.section_name || '').trim();

        if (!sid || !email || !pass) continue;

        const { cipherB64, ivB64 } = await encryptPassword(pass, env.ENCRYPTION_SECRET_KEY);
        stmts.push(
          env.DB.prepare(
            `INSERT INTO alef_accounts (student_id, full_name_en, grade, section_name, alef_email, alef_pass_enc, alef_iv, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(student_id) DO UPDATE SET
               full_name_en = excluded.full_name_en,
               grade = excluded.grade,
               section_name = excluded.section_name,
               alef_email = excluded.alef_email,
               alef_pass_enc = excluded.alef_pass_enc,
               alef_iv = excluded.alef_iv,
               updated_at = excluded.updated_at`
          ).bind(sid, name, grade, section, email, cipherB64, ivB64, now)
        );
      }
    } else if (platform === 'lms') {
      for (const rec of records) {
        const sid = extractStudentId(rec.student_id || rec.lms_email);
        const email = String(rec.lms_email || '').trim().toLowerCase();
        const pass = String(rec.password || '').trim();
        const name = String(rec.full_name_en || '').trim();
        const gradeSection = String(rec.grade_section || '').trim();

        if (!sid || !email || !pass) continue;

        const { cipherB64, ivB64 } = await encryptPassword(pass, env.ENCRYPTION_SECRET_KEY);
        stmts.push(
          env.DB.prepare(
            `INSERT INTO lms_accounts (student_id, full_name_en, grade_section, lms_email, lms_pass_enc, lms_iv, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(student_id) DO UPDATE SET
               full_name_en = excluded.full_name_en,
               grade_section = CASE WHEN excluded.grade_section != '' THEN excluded.grade_section ELSE lms_accounts.grade_section END,
               lms_email = excluded.lms_email,
               lms_pass_enc = excluded.lms_pass_enc,
               lms_iv = excluded.lms_iv,
               updated_at = excluded.updated_at`
          ).bind(sid, name, gradeSection, email, cipherB64, ivB64, now)
        );
      }
    }

    if (isFinalChunk) {
      stmts.push(
        env.DB.prepare(
          `INSERT INTO sync_meta (platform, last_file, record_count, updated_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(platform) DO UPDATE SET
             last_file = excluded.last_file,
             record_count = excluded.record_count,
             updated_at = excluded.updated_at`
        ).bind(platform, fileName, totalUploaded, now)
      );
    }

    if (stmts.length > 0) {
      await env.DB.batch(stmts);
    }

    return jsonResponse({ ok: true, processed: records.length });
  } catch (err) {
    return jsonResponse({ ok: false, error: err.message }, 500);
  }
}
