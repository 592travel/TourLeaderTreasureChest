// 排房系統：帳號密碼登入（Cloudflare Pages + D1 資料庫）
// - /login   登入頁         - /logout  登出
// - /admin   管理使用者（僅管理員）
// 需要的設定：D1 綁定 DB、環境變數 SESSION_SECRET、ADMIN_PASSWORD（可選 ADMIN_USER，預設 admin）

const enc = new TextEncoder();
const SESSION_DAYS = 30;
const PBKDF2_ITER = 100000;     // Cloudflare Workers 上限
const MAX_FAILS = 5;            // 10 分鐘內連續失敗上限
const FAIL_WINDOW_MS = 10 * 60 * 1000;
const IP_MAX_FAILS = 20;                 // 同一來源 10 分鐘內登入失敗上限
const REG_WINDOW_MS = 60 * 60 * 1000;    // 註冊限制的計算區間：1 小時
const REG_MAX_PER_IP = 10;               // 同一來源每小時註冊嘗試上限
const REG_MAX_GLOBAL = 60;               // 全站每小時註冊嘗試上限
const DEFAULT_MAX_PENDING = 200;         // 待審核帳號數量上限（可用環境變數 MAX_PENDING_USERS 調整）
const COOKIE = 'rp_session';

/* ---------- 編碼 / 密碼學工具 ---------- */
function b64(bytes) { let s = ''; bytes.forEach((b) => { s += String.fromCharCode(b); }); return btoa(s); }
function unb64(str) { return Uint8Array.from(atob(str), (c) => c.charCodeAt(0)); }
function b64url(bytes) { return b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function unb64url(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return unb64(s); }
function constEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
async function sha256(str) { return new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(str))); }
async function safeEqualStr(a, b) { return constEq(await sha256(String(a)), await sha256(String(b))); }
async function sha256hex8(str) { return Array.from(await sha256(str)).map((x) => x.toString(16).padStart(2, '0')).join('').slice(0, 8); }

async function pbkdf2(password, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITER }, key, 256));
}
async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return { salt: b64(salt), hash: b64(await pbkdf2(password, salt)) };
}
async function verifyPassword(password, saltB64, hashB64) {
  return constEq(await pbkdf2(password, unb64(saltB64)), unb64(hashB64));
}

async function ipKey(request, env) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  return (await hmac(env.SESSION_SECRET, 'ip:' + ip)).slice(0, 16);
}

/* ---------- 登入狀態（簽章 Cookie） ---------- */
async function hmac(secret, data) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64url(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(data))));
}
async function makeSession(env, payload) {
  const body = b64url(enc.encode(JSON.stringify(payload)));
  return body + '.' + (await hmac(env.SESSION_SECRET, body));
}
function getCookie(request, name) {
  const m = (request.headers.get('Cookie') || '').split(/;\s*/).find((c) => c.startsWith(name + '='));
  return m ? m.slice(name.length + 1) : '';
}
async function readSession(env, request) {
  const v = getCookie(request, COOKIE);
  const i = v.indexOf('.');
  if (i < 0) return null;
  const body = v.slice(0, i), sig = v.slice(i + 1);
  if (!(await safeEqualStr(sig, await hmac(env.SESSION_SECRET, body)))) return null;
  try {
    const p = JSON.parse(new TextDecoder().decode(unb64url(body)));
    return p && p.exp > Date.now() ? p : null;
  } catch (e) { return null; }
}
function cookieHeader(value, maxAge) {
  return COOKIE + '=' + value + '; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=' + maxAge;
}
// 取得目前登入者；停用、刪除或改過密碼的帳號，舊的登入狀態會立刻失效
async function getAuth(env, request) {
  const s = await readSession(env, request);
  if (!s) return null;
  if (s.r === 'admin') {
    if (!env.ADMIN_PASSWORD || s.h !== (await sha256hex8(env.ADMIN_PASSWORD))) return null;
    return { user: s.u, role: 'admin' };
  }
  const row = await env.DB.prepare('SELECT hash, status FROM users WHERE username = ?').bind(s.u).first();
  if (!row || row.status !== 'active' || row.hash.slice(0, 8) !== s.h) return null;   // 待審核、停用、刪除、改過密碼 → 舊登入立即失效
  return { user: s.u, role: 'user' };
}

/* ---------- 回應工具 ---------- */
const HTML_HEAD = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' };
function html(body, status = 200, extra = {}) { return new Response(body, { status, headers: { ...HTML_HEAD, ...extra } }); }
function json(obj, status = 200) { return new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } }); }
function redirect(to, extra = {}) { return new Response(null, { status: 303, headers: { Location: to, 'Cache-Control': 'no-store', ...extra } }); }
function esc(s) { return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

const STYLE = `<style>
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,"PingFang TC","Noto Sans TC","Microsoft JhengHei",sans-serif;background:#f1f5f9;color:#1e293b;font-size:17px}
.wrap{max-width:420px;margin:0 auto;padding:24px 16px}.card{background:#fff;border-radius:16px;box-shadow:0 1px 4px rgba(0,0,0,.08);padding:20px}
h1{font-size:22px;margin:0 0 4px}p.sub{margin:0 0 16px;color:#64748b;font-size:15px}label{display:block;font-weight:700;font-size:14px;color:#475569;margin:12px 0 4px}
a{color:#4f46e5}.hint{font-size:13px;color:#64748b;margin-top:4px}input{width:100%;padding:12px;border:1px solid #cbd5e1;border-radius:10px;font-size:17px}button{cursor:pointer;border:0;border-radius:10px;padding:12px 16px;font-size:16px;font-weight:700}
.primary{background:#4f46e5;color:#fff;width:100%;margin-top:16px}.err{background:#fee2e2;color:#b91c1c;padding:10px 12px;border-radius:10px;margin-bottom:8px;font-size:15px}
.ok{background:#dcfce7;color:#166534;padding:10px 12px;border-radius:10px;margin:8px 0;font-size:15px}
</style>`;

function loginPage(error = '', info = '') {
  return html(`<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>登入｜智慧排房系統</title>${STYLE}</head><body><div class="wrap">
<div class="card"><h1>🏨 智慧排房系統</h1><p class="sub">請輸入帳號與密碼</p>${error ? `<div class="err">${esc(error)}</div>` : ''}${info ? `<div class="ok">${esc(info)}</div>` : ''}
<form method="POST" action="/login"><label for="u">帳號</label><input id="u" name="username" autocomplete="username" autocapitalize="none" required>
<label for="p">密碼</label><input id="p" name="password" type="password" autocomplete="current-password" required>
<button class="primary" type="submit">登入</button></form>
<p class="sub" style="margin:16px 0 0;text-align:center">還沒有帳號？<a href="/register">註冊帳號</a></p></div></div></body></html>`, error ? 401 : 200);
}
function registerPage(error = '', v = {}, status = null) {
  return html(`<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>註冊帳號｜智慧排房系統</title>${STYLE}</head><body><div class="wrap">
<div class="card"><h1>📝 註冊帳號</h1><p class="sub">送出後需等待管理員審核，核准後才能登入</p>${error ? `<div class="err">${esc(error)}</div>` : ''}
<form method="POST" action="/register" id="f">
<label for="u">使用者帳號</label><input id="u" name="username" value="${esc(v.username || '')}" autocomplete="username" autocapitalize="none" maxlength="32" required>
<div class="hint">可用文字、數字與 . _ @ -，最多 32 字，不分大小寫</div>
<label for="p">密碼（至少 6 個字元）</label><input id="p" name="password" type="password" autocomplete="new-password" minlength="6" maxlength="128" required>
<label for="p2">確認密碼</label><input id="p2" name="confirm" type="password" autocomplete="new-password" minlength="6" maxlength="128" required>
<label for="d">姓名或暱稱（選填）</label><input id="d" name="display" value="${esc(v.display || '')}" maxlength="30">
<input name="website" tabindex="-1" autocomplete="off" aria-hidden="true" style="position:absolute;left:-9999px;width:1px;height:1px;opacity:0">
<button class="primary" type="submit">送出註冊</button></form>
<p class="sub" style="margin:16px 0 0;text-align:center"><a href="/login">已經有帳號？回登入</a></p></div></div>
<script>document.getElementById('f').addEventListener('submit',function(e){if(document.getElementById('p').value!==document.getElementById('p2').value){e.preventDefault();alert('兩次輸入的密碼不一致');}});</script></body></html>`, status || (error ? 400 : 200));
}
function registerDonePage() {
  return html(`<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>註冊成功</title>${STYLE}</head><body><div class="wrap">
<div class="card"><h1>✅ 註冊成功</h1><div class="ok">您的帳號已送出，目前狀態為「待審核」。</div><p class="sub">請等待管理員核准，核准後即可使用帳號密碼登入。審核期間無法登入。</p>
<p class="sub" style="text-align:center;margin:12px 0 0"><a href="/login">回登入頁</a></p></div></div></body></html>`);
}
function messagePage(msg, status = 500) {
  return html(`<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">${STYLE}</head><body><div class="wrap"><div class="card"><h1>設定尚未完成</h1><p class="sub">${esc(msg)}</p></div></div></body></html>`, status);
}

function adminPage(auth) {
  return html(`<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>使用者管理</title>${STYLE}
<style>.wrap{max-width:860px}.urow{border-top:1px solid #e2e8f0;padding:12px 0}.urow:first-of-type{border-top:0}.urow .h{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px;font-size:17px}
.btn{padding:6px 10px;font-size:14px;margin:2px 2px 2px 0;white-space:nowrap;background:#e2e8f0;color:#334155}.danger{background:#fee2e2;color:#b91c1c}.good{background:#4f46e5;color:#fff}.tag{display:inline-block;border-radius:999px;padding:2px 8px;font-size:13px;font-weight:700;white-space:nowrap}
.on{background:#dcfce7;color:#166534}.off{background:#e2e8f0;color:#64748b}.wait{background:#fef3c7;color:#b45309}.row{display:flex;gap:8px;flex-wrap:wrap}.row>div{flex:1;min-width:140px}.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px}
.sm{font-size:13px;color:#64748b}.banner{background:#fef3c7;color:#92400e;padding:10px 12px;border-radius:10px;margin-bottom:12px;font-weight:700}</style></head><body><div class="wrap">
<div class="top"><h1>👥 使用者管理</h1><div><a href="/">回排房系統</a>　<a href="/logout">登出</a></div></div>
<div id="banner"></div>
<div class="card" style="margin-bottom:16px"><b>新增使用者（直接啟用）</b><div class="row"><div><label>帳號</label><input id="nu" autocapitalize="none" placeholder="英數、中文、. _ @ -"></div>
<div><label>密碼（至少 6 碼）</label><input id="np" type="password" autocomplete="new-password"></div><div><label>備註（選填）</label><input id="nn" placeholder="例：王小明"></div></div>
<button class="primary" id="add">新增</button><div id="msg"></div></div>
<div class="card"><b>使用者清單</b><div id="tb"></div>
<p class="sub" style="margin-top:12px">密碼以雜湊儲存，系統無法顯示明碼；忘記密碼請用「重設密碼」。目前登入：${esc(auth.user)}（管理員）</p></div></div>
<script>
function api(body){return fetch('/admin/api',{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'fetch'},body:JSON.stringify(body)}).then(function(r){return r.json().catch(function(){return{error:'伺服器錯誤'}}).then(function(j){if(!r.ok)throw new Error(j.error||'操作失敗');return j;});});}
function show(t,ok){var m=document.getElementById('msg');m.className=ok?'ok':'err';m.textContent=t;}
function fmt(s){if(!s)return '—';var d=new Date(String(s).replace(' ','T')+'Z');return isNaN(d)?s:d.toLocaleString('zh-TW',{hour12:false});}
var LABEL={pending:'待審核',active:'已啟用',disabled:'已停用'},CLS={pending:'wait',active:'on',disabled:'off'};
function load(){api({action:'list'}).then(function(j){var tb=document.getElementById('tb');tb.textContent='';
var pend=j.users.filter(function(u){return u.status==='pending';}).length;var bn=document.getElementById('banner');bn.textContent='';
if(pend){var bb=document.createElement('div');bb.className='banner';bb.textContent='有 '+pend+' 位新註冊帳號等待審核';bn.appendChild(bb);}
if(!j.users.length){tb.textContent='目前沒有使用者';return;}
j.users.forEach(function(u){
var row=document.createElement('div');row.className='urow';
var h=document.createElement('div');h.className='h';
var nm=document.createElement('b');nm.textContent=u.username;h.appendChild(nm);
var s=document.createElement('span');s.className='tag '+(CLS[u.status]||'off');s.textContent=LABEL[u.status]||u.status;h.appendChild(s);row.appendChild(h);
var parts=[];if(u.display_name)parts.push('姓名／暱稱：'+u.display_name);if(u.note)parts.push('備註：'+u.note);parts.push('註冊：'+fmt(u.created_at));parts.push('最近登入：'+fmt(u.last_login));
var info=document.createElement('div');info.className='sm';info.textContent=parts.join('　');row.appendChild(info);
var ops=document.createElement('div');ops.style.marginTop='6px';row.appendChild(ops);
function btn(label,cls,fn){var b=document.createElement('button');b.className='btn '+(cls||'');b.textContent=label;b.addEventListener('click',fn);ops.appendChild(b);}
function setStatus(st,done){return function(){api({action:'setstatus',username:u.username,status:st}).then(function(){show(done+' '+u.username,true);load();}).catch(function(e){show(e.message);});};}
if(u.status==='pending')btn('核准並啟用','good',setStatus('active','已核准'));
if(u.status==='active')btn('停用','',setStatus('disabled','已停用'));
if(u.status==='disabled')btn('啟用','',setStatus('active','已啟用'));
btn('重設密碼','',function(){var p=prompt('請輸入「'+u.username+'」的新密碼（至少 6 碼）');if(p===null)return;api({action:'setpw',username:u.username,password:p}).then(function(){show('已重設 '+u.username+' 的密碼',true);load();}).catch(function(e){show(e.message);});});
btn(u.status==='pending'?'拒絕並刪除':'刪除','danger',function(){if(!confirm('確定刪除「'+u.username+'」？'))return;api({action:'delete',username:u.username}).then(function(){show('已刪除 '+u.username,true);load();}).catch(function(e){show(e.message);});});
tb.appendChild(row);});}).catch(function(e){show(e.message);});}
document.getElementById('add').addEventListener('click',function(){var u=document.getElementById('nu'),p=document.getElementById('np'),n=document.getElementById('nn');
api({action:'add',username:u.value,password:p.value,note:n.value}).then(function(){show('已新增 '+u.value,true);u.value='';p.value='';n.value='';load();}).catch(function(e){show(e.message);});});
load();
</script></body></html>`);
}

/* ---------- 登入 / 管理 ---------- */
async function handleLogin(request, env) {
  if (!sameOriginPost(request)) return loginPage('請求來源不符，請重新開啟登入頁');
  let form;
  try { form = await request.formData(); } catch (e) { return loginPage('登入資料格式錯誤'); }
  const username = String(form.get('username') || '').trim();
  const password = String(form.get('password') || '');
  const key = username.toLowerCase();
  if (!username || !password) return loginPage('請輸入帳號與密碼');

  const ip = await ipKey(request, env);
  const since = Date.now() - FAIL_WINDOW_MS;
  const rec = await env.DB.prepare('SELECT COUNT(*) AS n FROM login_attempts WHERE username = ? AND ts > ?').bind(key, since).first();
  const recIp = await env.DB.prepare('SELECT COUNT(*) AS n FROM login_attempts WHERE ip = ? AND ts > ?').bind(ip, since).first();
  if ((rec && rec.n >= MAX_FAILS) || (recIp && recIp.n >= IP_MAX_FAILS)) return loginPage('嘗試次數過多，請 10 分鐘後再試');

  let session = null;
  const adminUser = (env.ADMIN_USER || 'admin').toLowerCase();
  if (env.ADMIN_PASSWORD && key === adminUser) {
    if (await safeEqualStr(password, env.ADMIN_PASSWORD)) {
      session = { u: username, r: 'admin', h: await sha256hex8(env.ADMIN_PASSWORD) };
    }
  } else {
    const row = await env.DB.prepare('SELECT username, salt, hash, status FROM users WHERE username = ? COLLATE NOCASE').bind(username).first();
    if (row) {
      const ok = await verifyPassword(password, row.salt, row.hash);
      if (ok && row.status === 'active') session = { u: row.username, r: 'user', h: row.hash.slice(0, 8) };
      else if (ok && row.status === 'pending') return loginPage('帳號正在等待管理員審核，核准後才能登入');   // 密碼正確才透露狀態
      else if (ok) return loginPage('帳號已停用，請聯絡管理員');
    } else {
      await pbkdf2(password, new Uint8Array(16));   // 帳號不存在也花同樣時間，避免被探測
    }
  }

  if (!session) {
    await env.DB.prepare('INSERT INTO login_attempts (username, ts, ip) VALUES (?, ?, ?)').bind(key, Date.now(), ip).run();
    await env.DB.prepare('DELETE FROM login_attempts WHERE ts < ?').bind(Date.now() - 24 * 3600 * 1000).run();
    return loginPage('帳號或密碼錯誤');
  }
  await env.DB.prepare('DELETE FROM login_attempts WHERE username = ?').bind(key).run();
  if (session.r === 'user') await env.DB.prepare("UPDATE users SET last_login = datetime('now') WHERE username = ?").bind(session.u).run();
  session.exp = Date.now() + SESSION_DAYS * 86400 * 1000;
  return redirect('/', { 'Set-Cookie': cookieHeader(await makeSession(env, session), SESSION_DAYS * 86400) });
}

const USER_RE = /^[\p{L}\p{N}._@-]{1,32}$/u;
function sameOriginPost(request) {
  const origin = request.headers.get('Origin');
  // Browser POSTs should carry Origin. Reject missing or mismatched origins for state-changing routes.
  return !!origin && origin === new URL(request.url).origin;
}

async function handleRegister(request, env) {
  if (String(env.ALLOW_REGISTER || '').toLowerCase() === 'false') return registerPage('目前未開放註冊，請聯絡管理員', {}, 403);
  if (!sameOriginPost(request)) return registerPage('請求來源不符，請重新開啟註冊頁', {}, 403);
  let form;
  try { form = await request.formData(); } catch (e) { return registerPage('資料格式錯誤'); }
  if (String(form.get('website') || '') !== '') return registerDonePage();   // 機器人填了隱藏欄位：假裝成功，不建立帳號

  // 1) 先限流（在做耗時的密碼雜湊之前）
  const now = Date.now(), since = now - REG_WINDOW_MS, ip = await ipKey(request, env);
  const a = await env.DB.prepare('SELECT COUNT(*) AS n FROM register_attempts WHERE ip = ? AND ts > ?').bind(ip, since).first();
  const g = await env.DB.prepare('SELECT COUNT(*) AS n FROM register_attempts WHERE ts > ?').bind(since).first();
  if ((a && a.n >= REG_MAX_PER_IP) || (g && g.n >= REG_MAX_GLOBAL)) return registerPage('註冊太頻繁，請稍後再試', {}, 429);
  await env.DB.prepare('INSERT INTO register_attempts (ip, ts) VALUES (?, ?)').bind(ip, now).run();
  await env.DB.prepare('DELETE FROM register_attempts WHERE ts < ?').bind(now - 2 * 24 * 3600 * 1000).run();

  // 2) 伺服器端驗證
  const username = String(form.get('username') || '').trim();
  const password = String(form.get('password') || '');
  const confirm = String(form.get('confirm') || '');
  const display = String(form.get('display') || '').trim().slice(0, 30);
  const keep = { username, display };
  if (!USER_RE.test(username)) return registerPage('帳號只能用文字、數字與 . _ @ -（最多 32 字）', keep);
  if (username.toLowerCase() === String(env.ADMIN_USER || 'admin').toLowerCase()) return registerPage('這個帳號名稱無法使用', keep);
  if (password.length < 6) return registerPage('密碼至少需要 6 個字元', keep);
  if (password.length > 128) return registerPage('密碼最多 128 個字元', keep);
  if (password !== confirm) return registerPage('兩次輸入的密碼不一致', keep);

  const maxPending = parseInt(env.MAX_PENDING_USERS, 10) || DEFAULT_MAX_PENDING;
  const pend = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE status = 'pending'").first();
  if (pend && pend.n >= maxPending) return registerPage('目前待審核名額已滿，請聯絡管理員', keep, 503);
  const exist = await env.DB.prepare('SELECT 1 AS x FROM users WHERE username = ? COLLATE NOCASE').bind(username).first();
  if (exist) return registerPage('這個帳號名稱已被使用，請換一個', keep, 409);

  // 3) 密碼雜湊後寫入，預設「待審核」；管理員身分只能由環境變數決定，註冊無法取得
  const h = await hashPassword(password);
  try {
    await env.DB.prepare("INSERT INTO users (username, salt, hash, active, status, display_name, source) VALUES (?, ?, ?, 0, 'pending', ?, 'self')")
      .bind(username, h.salt, h.hash, display).run();
  } catch (e) {
    return registerPage('這個帳號名稱已被使用，請換一個', keep, 409);   // 同時送出時由資料庫唯一鍵擋下
  }
  return registerDonePage();
}
async function handleAdminApi(request, env, auth) {
  if (auth.role !== 'admin') return json({ error: '沒有權限' }, 403);
  if (request.headers.get('X-Requested-With') !== 'fetch') return json({ error: '請求無效' }, 403);
  if (!sameOriginPost(request)) return json({ error: '請求來源不符' }, 403);
  let b;
  try { b = await request.json(); } catch (e) { return json({ error: '資料格式錯誤' }, 400); }
  const username = String(b.username || '').trim();
  const password = String(b.password || '');

  switch (b.action) {
    case 'list': {
      const r = await env.DB.prepare("SELECT username, status, display_name, source, note, created_at, last_login FROM users ORDER BY CASE status WHEN 'pending' THEN 0 WHEN 'active' THEN 1 ELSE 2 END, username COLLATE NOCASE").all();
      return json({ users: r.results || [] });
    }
    case 'add': {
      if (!USER_RE.test(username)) return json({ error: '帳號只能用文字、數字與 . _ @ -（最多 32 字）' }, 400);
      if (username.toLowerCase() === String(env.ADMIN_USER || 'admin').toLowerCase()) return json({ error: '這個帳號名稱保留給管理員' }, 400);
      if (password.length < 6 || password.length > 128) return json({ error: '密碼需 6～128 碼' }, 400);
      const exist = await env.DB.prepare('SELECT 1 AS x FROM users WHERE username = ? COLLATE NOCASE').bind(username).first();
      if (exist) return json({ error: '帳號已存在' }, 409);
      const h = await hashPassword(password);
      try {
        await env.DB.prepare("INSERT INTO users (username, salt, hash, active, status, note, source) VALUES (?, ?, ?, 1, 'active', ?, 'admin')").bind(username, h.salt, h.hash, String(b.note || '').slice(0, 60)).run();
      } catch (e) { return json({ error: '帳號已存在' }, 409); }
      return json({ ok: true });
    }
    case 'setpw': {
      if (password.length < 6 || password.length > 128) return json({ error: '密碼需 6～128 碼' }, 400);
      const h = await hashPassword(password);
      const r = await env.DB.prepare('UPDATE users SET salt = ?, hash = ? WHERE username = ? COLLATE NOCASE').bind(h.salt, h.hash, username).run();
      if (r.meta && r.meta.changes === 0) return json({ error: '找不到這個帳號' }, 404);
      await env.DB.prepare('DELETE FROM login_attempts WHERE username = ?').bind(username.toLowerCase()).run();
      return json({ ok: true });
    }
    case 'setstatus': {   // 核准（pending→active）、啟用（disabled→active）、停用（active→disabled）
      const st = String(b.status || '');
      if (st !== 'active' && st !== 'disabled') return json({ error: '狀態不正確' }, 400);
      const r = await env.DB.prepare('UPDATE users SET status = ?, active = ? WHERE username = ? COLLATE NOCASE').bind(st, st === 'active' ? 1 : 0, username).run();
      if (r.meta && r.meta.changes === 0) return json({ error: '找不到這個帳號' }, 404);
      return json({ ok: true });
    }
    case 'delete':
      await env.DB.prepare('DELETE FROM users WHERE username = ? COLLATE NOCASE').bind(username).run();
      return json({ ok: true });
    default:
      return json({ error: '未知的操作' }, 400);
  }
}

/* ---------- 入口 ---------- */
export default {
  async fetch(request, env) {
    if (!env.DB) return messagePage('尚未綁定資料庫：請在 Pages 專案的 Bindings 新增 D1 綁定，變數名稱為 DB。');
    if (!env.SESSION_SECRET) return messagePage('尚未設定環境變數 SESSION_SECRET。');
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === '/login') return request.method === 'POST' ? handleLogin(request, env) : loginPage();
    if (path === '/register') return request.method === 'POST' ? handleRegister(request, env) : (String(env.ALLOW_REGISTER || '').toLowerCase() === 'false' ? registerPage('目前未開放註冊，請聯絡管理員', {}, 403) : registerPage());
    if (path === '/logout') return redirect('/login', { 'Set-Cookie': cookieHeader('', 0) });

    const auth = await getAuth(env, request);
    if (!auth) {
      if (request.method === 'GET' || request.method === 'HEAD') return redirect('/login');
      return json({ error: '請先登入' }, 401);
    }
    if (path === '/admin') return auth.role === 'admin' ? adminPage(auth) : redirect('/');
    if (path === '/admin/api' && request.method === 'POST') return handleAdminApi(request, env, auth);

    const res = await env.ASSETS.fetch(request);
    const out = new Response(res.body, res);
    out.headers.set('Cache-Control', 'private, no-cache');
    return out;
  },
};
