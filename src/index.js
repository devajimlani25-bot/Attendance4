// Worker: JSON API + static pages (public/index.html, public/admin.html).
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
async function hash(pw, salt = rnd(16)) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return salt + ':' + hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 100000 }, k, 256));
}
const verify = async (pw, stored) => (await hash(pw, stored.split(':')[0])) === stored;
const fail = (code, msg) => Object.assign(new Error(msg), { code });
const q = (c, sql, ...a) => c.env.DB.prepare(sql).bind(...a);
const STATUSES = ['present', 'late', 'absent'];
const ADMIN = { id: 'admin', role: 'admin', name: 'Administrator', username: 'admin' };
const pub = u => ({ id: u.id, role: u.role, name: u.name, username: u.username });

async function startSession(c, user) {
  const sid = rnd(24);
  await q(c, 'INSERT INTO sessions(id,user_id,expires) VALUES(?,?,?)', sid, user.id, Date.now() + 6048e5).run();
  return { _body: pub(user), _headers: { 'Set-Cookie': `sid=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800${c.secure ? '; Secure' : ''}` } };
}
const ownClass = async (c, id) => (await q(c, 'SELECT * FROM classes WHERE id=? AND teacher_id=?', id, c.user.id).first()) || (() => { throw fail(404, 'Class not found.'); })();

const routes = [];
const route = (method, pattern, role, fn) => routes.push({ method, role, fn, re: new RegExp('^' + pattern.replace(/:\w+/g, '([^/]+)') + '$') });

// ---- Auth ----
route('POST', '/api/signup', null, async c => {
  const { role, name, username, password } = c.body;
  if (!['teacher', 'student'].includes(role)) throw fail(400, 'Choose teacher or student.');
  if (!name?.trim()) throw fail(400, 'Enter your full name.');
  if (!/^[a-z0-9_.]{3,20}$/i.test(username || '')) throw fail(400, 'Username must be 3-20 letters, numbers, dots or underscores.');
  if ((password || '').length < 6) throw fail(400, 'Password must be at least 6 characters.');
  const uname = username.toLowerCase();
  if (uname === 'admin' || await q(c, 'SELECT 1 AS x FROM users WHERE username=?', uname).first()) throw fail(409, 'That username is taken.');
  const u = { id: rnd(6), role, name: name.trim(), username: uname };
  await q(c, 'INSERT INTO users(id,role,name,username,pw) VALUES(?,?,?,?,?)', u.id, role, u.name, uname, await hash(password)).run();
  return startSession(c, u);
});
route('POST', '/api/login', null, async c => {
  const uname = (c.body.username || '').toLowerCase(), pw = c.body.password || '';
  if (uname === 'admin') {
    if (!c.env.ADMIN_PASSWORD || pw !== c.env.ADMIN_PASSWORD) throw fail(401, 'Wrong username or password.');
    return startSession(c, ADMIN);
  }
  const u = await q(c, 'SELECT * FROM users WHERE username=?', uname).first();
  if (!u || !(await verify(pw, u.pw))) throw fail(401, 'Wrong username or password.');
  return startSession(c, u);
});
route('POST', '/api/logout', null, async c => { if (c.sid) await q(c, 'DELETE FROM sessions WHERE id=?', c.sid).run(); return { ok: true }; });
route('GET', '/api/me', null, c => c.user ? pub(c.user) : null);

// ---- Teacher ----
route('GET', '/api/classes', 'teacher', async c => (await q(c,
  'SELECT c.id,c.name,c.code,(SELECT COUNT(*) FROM enrollments e WHERE e.class_id=c.id) AS count FROM classes c WHERE c.teacher_id=? ORDER BY c.name', c.user.id).all()).results);
route('POST', '/api/classes', 'teacher', async c => {
  if (!c.body.name?.trim()) throw fail(400, 'Enter a class name.');
  let code; do { code = rnd(3).toUpperCase(); } while (await q(c, 'SELECT 1 AS x FROM classes WHERE code=?', code).first());
  const id = rnd(6);
  await q(c, 'INSERT INTO classes(id,teacher_id,name,code) VALUES(?,?,?,?)', id, c.user.id, c.body.name.trim(), code).run();
  return { id };
});
route('GET', '/api/classes/:id', 'teacher', async c => {
  const cl = await ownClass(c, c.params[0]);
  const date = c.url.searchParams.get('date') || new Date().toISOString().slice(0, 10);
  const st = (await q(c, 'SELECT u.id,u.name,e.seat FROM enrollments e JOIN users u ON u.id=e.student_id WHERE e.class_id=? ORDER BY u.name', cl.id).all()).results;
  const rec = (await q(c, 'SELECT student_id,status FROM attendance WHERE class_id=? AND date=?', cl.id, date).all()).results;
  return {
    id: cl.id, name: cl.name, code: cl.code, rows: cl.seat_rows, cols: cl.seat_cols, date,
    students: st.map(s => ({ id: s.id, name: s.name })),
    seats: Object.fromEntries(st.filter(s => s.seat).map(s => [s.id, s.seat])),
    records: Object.fromEntries(rec.map(r => [r.student_id, r.status])),
  };
});
route('PUT', '/api/classes/:id/seating', 'teacher', async c => {
  const cl = await ownClass(c, c.params[0]);
  const rows = +c.body.rows, cols = +c.body.cols;
  if (!(rows >= 1 && rows <= 12 && cols >= 1 && cols <= 12)) throw fail(400, 'Rows and columns must be 1-12.');
  const ids = new Set((await q(c, 'SELECT student_id FROM enrollments WHERE class_id=?', cl.id).all()).results.map(r => r.student_id));
  const used = new Set();
  const ops = [q(c, 'UPDATE classes SET seat_rows=?,seat_cols=? WHERE id=?', rows, cols, cl.id), q(c, 'UPDATE enrollments SET seat=NULL WHERE class_id=?', cl.id)];
  for (const [sid, cell] of Object.entries(c.body.seats || {})) {
    const [r, k] = String(cell).split(',').map(Number);
    if (!ids.has(sid) || !(r >= 0 && r < rows && k >= 0 && k < cols) || used.has(cell)) continue;
    used.add(cell); ops.push(q(c, 'UPDATE enrollments SET seat=? WHERE class_id=? AND student_id=?', `${r},${k}`, cl.id, sid));
  }
  await c.env.DB.batch(ops); return { ok: true };
});
route('PUT', '/api/classes/:id/attendance', 'teacher', async c => {
  const cl = await ownClass(c, c.params[0]);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(c.body.date || '')) throw fail(400, 'Invalid date.');
  const ids = new Set((await q(c, 'SELECT student_id FROM enrollments WHERE class_id=?', cl.id).all()).results.map(r => r.student_id));
  const ops = [q(c, 'DELETE FROM attendance WHERE class_id=? AND date=?', cl.id, c.body.date)];
  for (const [sid, s] of Object.entries(c.body.records || {}))
    if (ids.has(sid) && STATUSES.includes(s)) ops.push(q(c, 'INSERT INTO attendance(class_id,student_id,date,status) VALUES(?,?,?,?)', cl.id, sid, c.body.date, s));
  await c.env.DB.batch(ops); return { ok: true };
});
route('DELETE', '/api/classes/:id/students/:sid', 'teacher', async c => {
  const cl = await ownClass(c, c.params[0]);
  await c.env.DB.batch([q(c, 'DELETE FROM attendance WHERE class_id=? AND student_id=?', cl.id, c.params[1]), q(c, 'DELETE FROM enrollments WHERE class_id=? AND student_id=?', cl.id, c.params[1])]);
  return { ok: true };
});

// ---- Student ----
route('POST', '/api/join', 'student', async c => {
  const cl = await q(c, 'SELECT id FROM classes WHERE code=?', (c.body.code || '').trim().toUpperCase()).first();
  if (!cl) throw fail(404, 'No class has that code.');
  await q(c, 'INSERT OR IGNORE INTO enrollments(class_id,student_id) VALUES(?,?)', cl.id, c.user.id).run();
  return { ok: true };
});
route('GET', '/api/my', 'student', async c => {
  const cls = (await q(c, 'SELECT c.id,c.name,u.name AS teacher,e.seat FROM enrollments e JOIN classes c ON c.id=e.class_id JOIN users u ON u.id=c.teacher_id WHERE e.student_id=? ORDER BY c.name', c.user.id).all()).results;
  return Promise.all(cls.map(async k => {
    const [r, s] = (k.seat || '').split(',').map(Number);
    return { id: k.id, name: k.name, teacher: k.teacher, seat: k.seat ? { row: r + 1, col: s + 1 } : null,
      history: (await q(c, 'SELECT date,status FROM attendance WHERE class_id=? AND student_id=? ORDER BY date DESC', k.id, c.user.id).all()).results };
  }));
});

// ---- Admin ----
route('GET', '/api/admin/stats', 'admin', async c => await q(c,
  "SELECT (SELECT COUNT(*) FROM users WHERE role='teacher') AS teachers,(SELECT COUNT(*) FROM users WHERE role='student') AS students,(SELECT COUNT(*) FROM classes) AS classes,(SELECT COUNT(*) FROM attendance) AS records").first());
route('GET', '/api/admin/users', 'admin', async c => (await q(c, 'SELECT id,role,name,username,created FROM users ORDER BY role,name').all()).results);
route('GET', '/api/admin/classes', 'admin', async c => (await q(c,
  'SELECT c.id,c.name,c.code,u.name AS teacher,(SELECT COUNT(*) FROM enrollments e WHERE e.class_id=c.id) AS count FROM classes c LEFT JOIN users u ON u.id=c.teacher_id ORDER BY c.name').all()).results);
route('POST', '/api/admin/users/:id/password', 'admin', async c => {
  if ((c.body.password || '').length < 6) throw fail(400, 'Password must be at least 6 characters.');
  await c.env.DB.batch([q(c, 'UPDATE users SET pw=? WHERE id=?', await hash(c.body.password), c.params[0]), q(c, 'DELETE FROM sessions WHERE user_id=?', c.params[0])]);
  return { ok: true };
});
route('DELETE', '/api/admin/users/:id', 'admin', async c => {
  const id = c.params[0], mine = '(SELECT id FROM classes WHERE teacher_id=?)';
  await c.env.DB.batch([
    q(c, 'DELETE FROM attendance WHERE student_id=?', id), q(c, 'DELETE FROM enrollments WHERE student_id=?', id),
    q(c, `DELETE FROM attendance WHERE class_id IN ${mine}`, id), q(c, `DELETE FROM enrollments WHERE class_id IN ${mine}`, id),
    q(c, 'DELETE FROM classes WHERE teacher_id=?', id), q(c, 'DELETE FROM sessions WHERE user_id=?', id), q(c, 'DELETE FROM users WHERE id=?', id)]);
  return { ok: true };
});
route('DELETE', '/api/admin/classes/:id', 'admin', async c => {
  await c.env.DB.batch([q(c, 'DELETE FROM attendance WHERE class_id=?', c.params[0]), q(c, 'DELETE FROM enrollments WHERE class_id=?', c.params[0]), q(c, 'DELETE FROM classes WHERE id=?', c.params[0])]);
  return { ok: true };
});

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
    const reply = (obj, code = 200, h = {}) => new Response(JSON.stringify(obj), { status: code, headers: { 'Content-Type': 'application/json', ...h } });
    try {
      const c = { env, url, secure: url.protocol === 'https:' };
      c.sid = (req.headers.get('Cookie') || '').match(/(?:^|; )sid=([a-f0-9]+)/)?.[1];
      if (c.sid) {
        const s = await q(c, 'SELECT user_id FROM sessions WHERE id=? AND expires>?', c.sid, Date.now()).first();
        c.user = !s ? null : s.user_id === 'admin' ? ADMIN : await q(c, 'SELECT * FROM users WHERE id=?', s.user_id).first();
      }
      const r = routes.find(r => r.method === req.method && r.re.test(url.pathname));
      if (!r) throw fail(404, 'Not found.');
      if (r.role && (!c.user || c.user.role !== r.role)) throw fail(c.user ? 403 : 401, 'Not allowed.');
      try { c.body = req.method === 'GET' || req.method === 'DELETE' ? {} : await req.json(); } catch { throw fail(400, 'Bad JSON.'); }
      c.params = url.pathname.match(r.re).slice(1);
      const out = await r.fn(c);
      return out?._headers ? reply(out._body, 200, out._headers) : reply(out);
    } catch (e) {
      if (!e.code) console.error(e);
      return reply({ error: e.code ? e.message : 'Server error.' }, e.code || 500);
    }
  },
};
