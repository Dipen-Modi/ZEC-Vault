import { decryptPassword, extractStudentId, jsonResponse } from './_crypto.js';

export async function onRequestPost(context) {
  const { request, env } = context;
  try {
    if (!env.DB) {
      return jsonResponse({ ok: false, error: 'Database binding DB is not configured.' }, 500);
    }
    if (!env.ENCRYPTION_SECRET_KEY) {
      return jsonResponse({ ok: false, error: 'Encryption key is not configured.' }, 500);
    }

    const body = await request.json();
    const rawQuery = (body.identifier || '').trim();
    const studentId = extractStudentId(rawQuery);

    if (!studentId || studentId.length < 6 || studentId.length > 15) {
      return jsonResponse({ ok: false, error: 'INVALID_INPUT' }, 400);
    }

    // Query both tables independently by primary key student_id
    const alefRow = await env.DB.prepare(
      'SELECT student_id, full_name_en, grade, section_name, alef_email, alef_pass_enc, alef_iv, updated_at FROM alef_accounts WHERE student_id = ?'
    ).bind(studentId).first();

    const lmsRow = await env.DB.prepare(
      'SELECT student_id, full_name_en, grade_section, lms_email, lms_pass_enc, lms_iv, updated_at FROM lms_accounts WHERE student_id = ?'
    ).bind(studentId).first();

    if (!alefRow && !lmsRow) {
      return jsonResponse({ ok: false, error: 'NOT_FOUND' }, 404);
    }

    const alefPassword = alefRow
      ? await decryptPassword(alefRow.alef_pass_enc, alefRow.alef_iv, env.ENCRYPTION_SECRET_KEY)
      : null;

    const lmsPassword = lmsRow
      ? await decryptPassword(lmsRow.lms_pass_enc, lmsRow.lms_iv, env.ENCRYPTION_SECRET_KEY)
      : null;

    const fullName = (alefRow && alefRow.full_name_en) || (lmsRow && lmsRow.full_name_en) || '';
    const grade = (alefRow && alefRow.grade) || '';
    const section = (alefRow && alefRow.section_name) || (lmsRow && lmsRow.grade_section) || '';

    return jsonResponse({
      ok: true,
      student: {
        student_id: studentId,
        full_name_en: fullName,
        grade,
        section,
        lms: lmsRow
          ? {
              available: true,
              portal_url: 'https://lms.moe.gov.ae/',
              email: lmsRow.lms_email,
              password: lmsPassword,
              grade_section: lmsRow.grade_section || '',
              updated_at: lmsRow.updated_at,
            }
          : { available: false, portal_url: 'https://lms.moe.gov.ae/' },
        alef: alefRow
          ? {
              available: true,
              portal_url: 'https://sso.alefed.com/login',
              email: alefRow.alef_email,
              password: alefPassword,
              grade: alefRow.grade || '',
              section_name: alefRow.section_name || '',
              updated_at: alefRow.updated_at,
            }
          : { available: false, portal_url: 'https://sso.alefed.com/login' },
      },
    });
  } catch (err) {
    return jsonResponse({ ok: false, error: 'SERVER_ERROR', detail: err.message }, 500);
  }
}
