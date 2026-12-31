// Billing Work Tool -- static page. All data arrives encrypted; it is unlocked in this browser
// with the tool password. Nothing here can change any consumer account (that is done only in CC&B).
(function () {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => (s === null || s === undefined ? '' : String(s)).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const N = (v, d = 0) => { const n = +v; return v === '' || v === null || v === undefined || isNaN(n) ? '—' : n.toLocaleString('en-IN', { minimumFractionDigits: d, maximumFractionDigits: d }); };
  const P = (v, d = 1) => (v === '' || v === null || isNaN(+v) ? '—' : (+v).toFixed(d) + '%');
  const pctCls = (v) => (+v < 60 ? 'bad' : +v < 85 ? 'warn' : 'good');
  const cleanNet = (x) => (x == null ? x : String(x).replace(/^(.*[A-Za-z].*?)\s*_[0-9A-Za-z]*\d[0-9A-Za-z]*\s*$/, '$1'));
  const shortSub = (s) => String(s || '').replace(/_\d+$/, '');
  function toast(m, ms) { return toast0(LANG === 'hi' ? trText(String(m)) : m, ms); }
  function toast0(m, ms = 2500) { const t = $('toast'); t.textContent = m; t.classList.add('show'); clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('show'), ms); }

  // ------------------------------------------------------------ crypto + data
  let META = null, KEYS = null, ROLE = '', USER = null, TOK = '';
  const groupOf = (name) => (name === 'mr' ? 'mr' : name.startsWith('stf-') || name === 'list-find' ? 'stf' : name === 'list-carry' || name === 'list-issues' || name === 'list-unbilled' || name === 'list-atrdone' || name === 'list-cleared' || name === 'list-billchk' || name === 'list-anom' || name === 'list-apv' || name === 'list-jrep' || name === 'list-pdgone' || name === 'list-pd' ? 'cl' : name === 'reports' ? 'rep' : name === 'commercial' ? 'com' : 'ext');
  const can = (g) => !!(KEYS && KEYS[g]);
  const cacheName = 'bwt-data';
  function b64(s) { return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); }
  async function derive(pw, meta) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: b64(meta.salt), iterations: meta.iterations, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  }
  async function decryptBytes(key, bytes) {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12) }, key, bytes.slice(12)));
  }
  async function keyWorks(key, meta) { try { const t = await decryptBytes(key, b64(meta.check)); return new TextDecoder().decode(t) === 'billing-work-tool-ok'; } catch (e) { return false; } }
  // Remember the unlocked key on this device (stored non-extractable in IndexedDB, never the password)
  function idb() { return new Promise((res, rej) => { const r = indexedDB.open('bwt', 1); r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); }
  async function idbGet(k) { try { const d = await idb(); return await new Promise((res) => { const q = d.transaction('k').objectStore('k').get(k); q.onsuccess = () => res(q.result); q.onerror = () => res(null); }); } catch (e) { return null; } }
  async function idbSet(k, v) { try { const d = await idb(); await new Promise((res) => { const tx = d.transaction('k', 'readwrite'); tx.objectStore('k').put(v, k); tx.oncomplete = res; tx.onerror = res; }); } catch (e) {} }
  async function idbDel(k) { try { const d = await idb(); await new Promise((res) => { const tx = d.transaction('k', 'readwrite'); tx.objectStore('k').delete(k); tx.oncomplete = res; tx.onerror = res; }); } catch (e) {} }

  const MEM = {};
  async function load(name) {
    if (MEM[name]) return MEM[name];
    const url = `data/${name}.bin?v=${encodeURIComponent(META.builtAt)}`;
    let bytes = null;
    try { const c = await caches.open(cacheName); const hit = await c.match(url); if (hit) bytes = new Uint8Array(await hit.arrayBuffer()); } catch (e) {}
    if (!bytes) {
      const r = await fetch(url); if (!r.ok) throw new Error('Could not download ' + name);
      const buf = await r.arrayBuffer(); bytes = new Uint8Array(buf);
      try { const c = await caches.open(cacheName); await c.put(url, new Response(buf)); } catch (e) {}
    }
    const gz = await decryptBytes(KEYS[groupOf(name)], bytes);
    const json = await new Response(new Blob([gz]).stream().pipeThrough(new DecompressionStream('gzip'))).json();
    MEM[name] = json;
    return json;
  }
  async function pruneCache() { // drop older days' files
    try { const c = await caches.open(cacheName); for (const req of await c.keys()) if (!req.url.includes('v=' + encodeURIComponent(META.builtAt))) c.delete(req); } catch (e) {}
  }
  const rowsOf = (t) => t.rows.map((r) => Object.fromEntries(t.cols.map((c, i) => [c, r[i]])));

  // ------------------------------------------------------------ start / login
  async function start() {
    try { META = await fetch('data/meta.json?t=' + Date.now(), { cache: 'no-store' }).then((r) => r.json()); }
    catch (e) { $('view').innerHTML = '<div class="empty">Could not reach the data. Check your internet connection and reload.</div>'; return; }
    const saved = await idbGet('login');
    if (saved && saved.salt === META.salt && saved.keys && saved.keys.mr && saved.kv === 3 && (await keyWorks(saved.keys.mr, META))) { KEYS = saved.keys; ROLE = saved.role; USER = saved.user || null; TOK = saved.tok || ''; return boot(); }
    loginView();
  }
  const ROLE_NAME = { admin: 'AE / EE (Admin)', je: 'JE / TG2', clerk: 'Billing Clerk', mr: 'Meter Reader / Supervisor' };
  // The password decides the login: it opens exactly one of the published keyrings.
  async function unlock(pw) {
    const key = await derive(pw, META);
    for (const role of META.roles || []) {
      try {
        const r = await fetch(`data/keyring-${role}.bin?v=${encodeURIComponent(META.builtAt)}`, { cache: 'no-store' }); if (!r.ok) continue;
        const ring = JSON.parse(new TextDecoder().decode(await decryptBytes(key, new Uint8Array(await r.arrayBuffer()))));
        const keys = {};
        for (const [g, k] of Object.entries(ring.keys)) keys[g] = await crypto.subtle.importKey('raw', b64(k), { name: 'AES-GCM' }, false, ['decrypt']);
        return { role: ring.role, keys, tok: ring.tok || '' };
      } catch (e) { /* not this login */ }
    }
    return null;
  }
  // personal login: Login ID (the person's name) + Login Code
  const idKey = (id) => String(id || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  async function unlockUser(id, code) {
    const k = idKey(id); let c = String(code || '').toLowerCase().replace(/[^a-z0-9]/g, '');
    if (/^\d+$/.test(c)) c = c.replace(/^0+(?=\d)/, '');
    const h = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(META.salt + '|' + k)))].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 20);
    const r = await fetch(`data/u/${h}.bin?v=${encodeURIComponent(META.builtAt)}`, { cache: 'no-store' });
    if (!r.ok) return { err: 'This Login ID is not known. Type your name as given by the office.' };
    let secret = c;
    if (META.pinLogin) {
      // the Google script turns ID + PIN into the real key and allows only a few tries
      try {
        const lr = await fetch(META.loginUrl, { method: 'POST', headers: { 'Content-Type': 'text/plain;charset=utf-8' }, body: JSON.stringify({ action: 'login', uid: k, pin: c }) });
        const lj = JSON.parse(await lr.text());
        if (!lj.ok) return { err: lj.error || 'Login not possible right now' };
        secret = lj.s;
      } catch (e) { return { err: 'Cannot reach the login service — check the internet and try again.' }; }
    }
    try {
      const ring = JSON.parse(new TextDecoder().decode(await decryptBytes(await derive(k + ':' + secret, META), new Uint8Array(await r.arrayBuffer()))));
      const keys = {}; for (const [g, kk] of Object.entries(ring.keys)) keys[g] = await crypto.subtle.importKey('raw', b64(kk), { name: 'AES-GCM' }, false, ['decrypt']);
      return { role: ring.role === 'tg2' || ring.role === 'sup' ? 'je' : ring.role, keys, tok: ring.tok, user: ring.user };
    } catch (e) { return { err: META.pinLogin ? 'Wrong PIN' : 'Wrong Login Code' }; }
  }
  function loginView() {
    $('tabs').style.display = 'none'; $('sub').textContent = 'EUDC Jhansi'; $('div').style.display = 'none';
    { let lb = document.getElementById('langTop'); if (!lb) { lb = document.createElement('span'); lb.id = 'langTop'; document.querySelector('.topr').appendChild(lb); } lb.innerHTML = langBtn(); }
    $('view').innerHTML = `<div class="login card"><h2>EUDC Jhansi Billing App</h2><p class="muted">DIV233511 · DIV233512</p>
      <label class="muted">Login ID (name · meter readers: MR ID)</label><input id="uid" placeholder="e.g. GAURAV PATEL or DVTDS0389" autocomplete="username" autocapitalize="characters" style="margin-bottom:8px">
      <label class="muted">PIN / password</label><input type="password" id="pw" placeholder="PIN" autocomplete="current-password">
      <button class="btn primary block" id="go" style="margin-top:10px">Open</button>
      <p class="muted" style="margin:10px 0 0">Staff: type your Login ID and the PIN given by the office. Office logins: leave Login ID empty and type the password. This phone will remember you.</p></div>`;
    trNode($('view'));
    const go = async () => {
      const id = $('uid').value.trim(), pw = $('pw').value.trim(); if (!pw) return;
      $('go').disabled = true; $('go').textContent = 'Unlocking…';
      const u = id ? await unlockUser(id, pw) : await unlock(pw);
      if (u && !u.err) {
        KEYS = u.keys; ROLE = u.role; USER = u.user || null; TOK = u.tok || '';
        await idbSet('login', { keys: u.keys, role: u.role, salt: META.salt, user: USER, tok: TOK, kv: 3 });
        toast('Welcome ' + (USER ? USER.name : ROLE_NAME[ROLE] || ROLE)); boot();
      } else { toast((u && u.err) || 'Wrong password'); $('go').disabled = false; $('go').textContent = 'Open'; }
    };
    $('go').onclick = go; $('pw').onkeydown = (e) => { if (e.key === 'Enter') go(); };
  }

  // ------------------------------------------------------------ app shell
  let REP = null, MRD = null, COM = null; const S = { tab: 'dash', div: '' };
  const ALL_TABS = [['pdtrk', '🔌 PD tracker'], ['apv', '✅ Pending my approval'], ['mract', '👷 मीटर रीडर'], ['fsum', '📊 Field Work Summary'], ['kw59', '⚡ 5–9 kW bills'], ['kw59s', '⚡ 5–9 kW SBM'], ['staff', '👥 Staff pending'], ['bchk', '🧪 Bill check'], ['jhome', '📋 My work'], ['cmake', '🧾 Bills to make'], ['crev', '🛠 Bills to revise'], ['cwork', '📋 My Work'], ['find', '🔍 Search & Report'], ['mywork', '📋 My Work'], ['freps', '📋 Field Reports'], ['rc', 'RDF / CDF Work'], ['ub', 'Unbilled / PROV Work'], ['my', 'My Work'], ['dash', 'Dashboard'], ['mr', 'Meter Reader'], ['subwise', 'Substation-Wise'], ['commercial', 'Commercial'], ['quality', 'Billing Quality'], ['repeat', 'Repeat Cases'], ['smart', 'Smart Meter'], ['atr', 'ATR Progress'], ['unbilled', 'Unbilled Cases'], ['defective', 'Defective Bills'], ['mastererr', 'Master Errors'], ['search', 'Search'], ['anom', '⚠ Billing anomalies']];
  const ROLE_TABS = {
    admin: ['dash', 'apv', 'pdtrk', 'fsum', 'mract', 'staff', 'bchk', 'freps', 'anom', 'find', 'rc', 'ub', 'kw59s', 'my', 'mr', 'subwise', 'commercial', 'quality', 'repeat', 'smart', 'atr', 'unbilled', 'defective', 'mastererr', 'search'],
    je: ['my', 'anom', 'dash', 'mr', 'subwise', 'quality', 'repeat', 'smart', 'atr', 'unbilled', 'defective', 'mastererr', 'search'],
    clerk: ['my', 'dash', 'mr', 'quality', 'repeat', 'atr', 'unbilled', 'defective', 'mastererr', 'search'],
    mr: ['my', 'mr', 'subwise', 'defective', 'unbilled'],
  };
  const USER_TABS = {
    clerk: ['cmake', 'crev', 'cwork', 'pdtrk'],
    je: ['jhome', 'find', 'mywork', 'anom', 'pdtrk'],
    tg2: ['jhome', 'find', 'mywork', 'anom', 'pdtrk'],
    pd: ['pdtrk'],
    sup: ['find', 'rc', 'ub', 'kw59s', 'mract', 'freps'],
    mr: ['find', 'rc', 'ub', 'kw59', 'mywork'], // other sections will be switched on later
  };
  const USER_ROLE_NAME = { pd: 'PD Desk', clerk: 'Billing Clerk', je: 'JE', tg2: 'TG2', mr: 'Meter Reader', sup: 'Supervisor' };
  let TABS = ALL_TABS;
  const LOAD_ORDER = ['ABOVE 50KW', 'BTW 10 TO 49 KW', 'BTW 5 TO 9 KW', 'BELOW 5KW'];
  const AGE = [['0-1 Month', 0, 1], ['1-3 Months', 1, 3], ['3-6 Months', 3, 6], ['6-12 Months', 6, 12], ['12+ Months', 12, Infinity]];
  const ageOf = (m) => { if (m === '' || m === null || m === undefined) return 'Unknown'; const b = AGE.find((x) => +m >= x[1] && +m < x[2]); return b ? b[0] : '12+ Months'; };
  const lrOf = (l) => (l === '' || l === null || l === undefined ? 'OTHERS/BLANK' : +l > 50 ? 'ABOVE 50KW' : +l >= 10 ? 'BTW 10 TO 49 KW' : +l >= 5 ? 'BTW 5 TO 9 KW' : 'BELOW 5KW');
  const baseOf = (r) => { const rr = String(r.rr || '').trim().toUpperCase(), bb = String(r.bb || '').trim().toUpperCase(); return rr === 'RDF' ? 'RDF' : rr === 'IDF' ? 'IDF' : bb === 'CEIL' ? 'CDF' : bb === 'MU' ? 'MU' : bb === 'PROV' ? 'PROV' : 'UM'; };
  const U = (v) => String(v || '').trim().toUpperCase();
  const ddmmyyyy = (iso) => { const d = new Date(iso); return isNaN(d) ? '' : `${String(d.getDate()).padStart(2, '0')}/${String(d.getMonth() + 1).padStart(2, '0')}/${d.getFullYear()}`; };

  async function boot() {
    inappBar();
    $('view').innerHTML = '<div class="spinner"></div>';
    TABS = ((USER && USER_TABS[USER.role]) || ROLE_TABS[ROLE] || ROLE_TABS.admin).map((k) => ALL_TABS.find((t) => t[0] === k));
    if (USER && (USER.role === 'je' || USER.role === 'tg2')) TABS = TABS.map((t) => (t[0] === 'mywork' ? ['mywork', '🗂 My reports'] : t));
    if (USER) ME = USER.role === 'mr' ? { type: 'mr', name: USER.mr } : USER.role === 'clerk' ? { type: 'clerk', name: USER.name } : USER.role === 'je' ? { type: 'je', name: USER.name } : {};
    MRD = await load('mr');
    REP = can('rep') ? await load('reports') : { reportDate: MRD.reportDate, reports: { knownSubs: MRD.knownSubs } };
    COM = can('com') ? await load('commercial') : null;
    S.tab = TABS[0][0];
    { const qt = new URLSearchParams(location.search).get('tab'); if (qt && TABS.some((t) => t[0] === qt)) S.tab = qt; } // opened from a notification
    pruneCache();
    const d = new Date(REP.reportDate);
    $('sub').textContent = `Data of ${d.toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' })} · ${USER ? esc(USER.name) + ' (' + USER_ROLE_NAME[USER.role] + ')' : ROLE_NAME[ROLE] || ''}`;
    $('tabs').style.display = 'flex';
    $('div').onchange = () => { S.div = $('div').value; S.drill = null; render(); };
    if (!boot.done) {
      boot.done = true;
      window.addEventListener('hashchange', () => { if (!KEYS) return; const t = location.hash.slice(1); if (t === 'list' && S.drill) { S.tab = 'list'; render(); } else if (TABS.some((x) => x[0] === t)) { S.tab = t; render(); } });
      $('view').addEventListener('click', onViewClick);
      $('view').addEventListener('change', (e) => { if (e.target.id === 'subsel') { S.sub = e.target.value; render(); } if (e.target.id === 'metype') { ME = { type: e.target.value, name: '' }; saveMe(); render(); } if (e.target.id === 'mename') { ME.name = e.target.value; saveMe(); render(); } });
    }
    const t = location.hash.slice(1); if (TABS.some((x) => x[0] === t)) S.tab = t;
    render();
    setTimeout(pushBar, 1500);
  }

  // ---- HINDI / ENGLISH: app words are translated on screen; consumer data stays as it is. A reason keeps its English
  // value when saved (option value), so the office sheet and downloads stay in English.
  let LANG = (() => { try { return localStorage.getItem('bwt-lang') || 'en'; } catch (e) { return 'en'; } })();
  const HI = {
    '⚠ Billing anomalies': '⚠ बिलिंग गड़बड़ी', 'Irregularity found?': 'कोई अनियमितता मिली?', 'Meter defective': 'मीटर खराब', 'Meter OK – reading taken': 'मीटर ठीक – रीडिंग ली', 'House lock': 'घर बंद', 'Meter not found at site': 'साइट पर मीटर नहीं मिला', 'Not traceable': 'पता नहीं मिला', 'Bypass / theft found': 'बाईपास / चोरी मिली', 'Load more than sanctioned': 'स्वीकृत भार से अधिक लोड', 'Seal not OK / meter tampered': 'सील ठीक नहीं / मीटर से छेड़छाड़', 'Wrong tariff / category': 'गलत टैरिफ / श्रेणी', 'Store reading': 'स्टोर रीडिंग', 'Meter output cable not connected': 'मीटर आउटपुट केबल नहीं जुड़ी', 'Other connection on this meter': 'इस मीटर पर दूसरा कनेक्शन', 'Service cable faulty': 'सर्विस केबल खराब', 'Tick the irregularity found': 'मिली अनियमितता पर टिक करें', 'Fill site ATR': 'साइट ATR भरें', 'Update ATR': 'ATR बदलें', 'Site finding': 'साइट पर क्या मिला', 'No site ATR yet': 'अभी साइट ATR नहीं', 'ATR filled': 'ATR भरा', 'All meters': 'सभी मीटर',
    'Please upload meter / reading / site / error photo': 'कृपया मीटर / रीडिंग / साइट / त्रुटि की फोटो लगाएँ', 'Add at least one photo or video (meter / reading / site / error)': 'कम से कम एक फोटो या वीडियो लगाएँ (मीटर / रीडिंग / साइट / त्रुटि)',
    '✓ Verify': '✓ सत्यापित करें', '✏ Edit': '✏ सुधारें', 'Verified': 'सत्यापित', 'Correct the meter reader report': 'मीटर रीडर रिपोर्ट सुधारें', 'Corrected by supervisor': 'सुपरवाइज़र ने सुधारा', 'Verified by supervisor': 'सुपरवाइज़र ने सत्यापित किया', "Meter reader's original:": 'मीटर रीडर की मूल रिपोर्ट:',
    'Bill made ✓': 'बिल बन गया ✓', 'Bill revised ✓': 'बिल संशोधित ✓', 'No meter reader report yet.': 'अभी मीटर रीडर की रिपोर्ट नहीं है।',
    '👥 Staff pending': '👥 स्टाफ के बाकी काम', '🧪 Bill check': '🧪 बिल जाँच', 'To check': 'जाँचने हैं', 'Amount to check': 'जाँच की राशि', 'Sent to clerk': 'क्लर्क को भेजे', 'Marked correct': 'सही माने', '✓ Bill is correct': '✓ बिल सही है', 'Send to clerk': 'क्लर्क को भेजें', 'Undo': 'वापस लें',
    'This bill': 'यह बिल', 'His usual': 'सामान्य बिल', 'Category 95%': 'श्रेणी 95%', 'Clerks': 'क्लर्क', 'JE & TG2': 'JE व TG2', 'Bills to make': 'बिल बनाने हैं', 'Bills to revise': 'बिल संशोधन', 'WhatsApp list': 'WhatsApp सूची',
    'Ready to revise': 'संशोधन योग्य', 'Waiting for reading / meter change': 'रीडिंग / मीटर बदलने का इंतज़ार', 'Meter change needed': 'मीटर बदलना है', 'Reading not given': 'रीडिंग नहीं दी', 'waiting for the site report with reading': 'रीडिंग वाली साइट रिपोर्ट का इंतज़ार',
    'Already TD in CC&B': 'CC&B में पहले से TD', 'already TD in CC&B': 'CC&B में पहले से TD', '📷 Share as picture': '📷 फोटो के रूप में भेजें', '📞 Call': '📞 कॉल', 'No mobile in USERS sheet': 'USERS शीट में मोबाइल नहीं',
    '📋 My work': '📋 मेरा काम', '🗂 My reports': '🗂 मेरी रिपोर्ट', '1 · Unbilled / PROV': '1 · बिल नहीं बना / PROV', '2 · Defective bills (RDF / CDF)': '2 · गलत बिल (RDF / CDF)', '3 · TDC / PD to feed in CC&B': '3 · CC&B में TDC / PD फीड करें',
    'To verify': 'जाँच करनी है', 'Clerk rechecks': 'क्लर्क की दोबारा जाँच', 'All pending': 'सभी बाकी', 'To feed': 'फीड करने हैं', 'Fed, waiting': 'फीड किए, इंतज़ार', 'Cleared': 'हट गए', 'Cleared ✓': 'हट गया ✓',
    '✓ Agree': '✓ सहमत', 'Fill my report': 'मेरी रिपोर्ट भरें', '✓ Fed in CC&B': '✓ CC&B में फीड किया', 'Not TDC': 'TDC नहीं', 'Not PD': 'PD नहीं', 'still unbilled': 'अभी भी बिल नहीं बना',
    'Substation-wise': 'उपकेंद्रवार', 'Meter readers in my area': 'मेरे क्षेत्र के मीटर रीडर', 'Bills made': 'बिल बने', 'Made wrong': 'गलत बने', 'Not made': 'नहीं बने', 'Reports': 'रिपोर्ट', 'Meter reader': 'मीटर रीडर',
    'Defective': 'गलत बिल', 'Total': 'कुल', '‹ Back': '‹ वापस', 'Latest day': 'अंतिम दिन', 'No MR found': 'MR नहीं मिला', 'Site reports filled': 'भरी गई साइट रिपोर्ट', 'Now fill your site report for this consumer': 'अब इस उपभोक्ता की साइट रिपोर्ट भरें',
    '🧾 Bills to make': '🧾 बिल बनाने हैं', '🛠 Bills to revise': '🛠 बिल संशोधन', 'Ready to bill': 'बिल बनाने योग्य', 'For information': 'सूचना हेतु', 'Done today': 'आज किए', 'Over 3 days': '3 दिन से ज़्यादा',
    'Report in': 'रिपोर्ट आ गई', 'No report yet': 'रिपोर्ट नहीं आई', 'Sent back': 'वापस भेजे', 'Corrected': 'सही हुए', 'Open': 'खोलें', 'Need recheck': 'दोबारा जाँच', 'Send': 'भेजें', 'Your action': 'आपकी कार्यवाही',
    'Net metering': 'नेट मीटरिंग', 'Net billing': 'नेट बिलिंग', 'Clerk asks recheck': 'क्लर्क ने दोबारा जाँच माँगी', 'Sent back for recheck': 'दोबारा जाँच हेतु वापस', 'waiting for next data': 'अगले डेटा का इंतज़ार', 'Waiting': 'इंतज़ार', 'Fixed ✓': 'ठीक हुआ ✓', 'Pending': 'बाकी', 'Today': 'आज', 'This month': 'इस महीने', 'Nothing here.': 'यहाँ कुछ नहीं।', 'Nothing yet.': 'अभी कुछ नहीं।',
    '🔍 Search & Report': '🔍 खोजें और रिपोर्ट', 'RDF / CDF Work': 'RDF / CDF काम', 'Unbilled / PROV Work': 'बिल नहीं बना / PROV', '📋 My Work': '📋 मेरा काम', '📋 Field Reports': '📋 फील्ड रिपोर्ट', '🔑 Change PIN': '🔑 पिन बदलें', '🔒 Lock': '🔒 लॉक',
    '🔍 Search consumer and fill site report': '🔍 उपभोक्ता खोजें और साइट रिपोर्ट भरें', 'Account no., meter no., name, address or mobile': 'खाता नं., मीटर नं., नाम, पता या मोबाइल', 'Type at least 3 letters or digits.': 'कम से कम 3 अक्षर या अंक लिखें।',
    'No consumer found.': 'कोई उपभोक्ता नहीं मिला।', 'Loading consumers…': 'उपभोक्ता लोड हो रहे हैं…', 'report filled': 'रिपोर्ट भरी', 'Showing the first 60 — type more to narrow down.': 'पहले 60 दिख रहे हैं — और लिखें।',
    'Unbilled': 'बिल नहीं बना', 'PROV billed': 'PROV बिल', 'Meter no.': 'मीटर नं.', 'Mobile': 'मोबाइल', 'Substation': 'उपकेंद्र', 'Feeder': 'फीडर', 'Address': 'पता', 'Load': 'लोड', 'Meter': 'मीटर', 'Consumer': 'उपभोक्ता',
    'What are you reporting?': 'आप क्या रिपोर्ट कर रहे हैं?', 'Bill not made': 'बिल नहीं बना', 'Bill made wrong': 'बिल गलत बना', 'unbilled / PROV': 'बिल नहीं बना / PROV', 'RDF / CDF': 'RDF / CDF',
    'Reason bill not made': 'बिल न बनने का कारण', 'Choose reason…': 'कारण चुनें…', 'Site finding…': 'साइट पर क्या मिला…', 'Meter no. (as seen on site)': 'साइट पर मीटर नं.', 'Import kWh': 'रीडिंग (kWh)', 'Export kWh': 'एक्सपोर्ट (kWh)', 'Net kWh': 'नेट (kWh)', 'MD (kW)': 'एमडी (kW)',
    'Detailed remark': 'टिप्पणी', 'What did you find on site? (must be filled for OTHER)': 'साइट पर क्या देखा? (अन्य के लिए जरूरी)', 'Photos (up to 3)': 'फोटो (3 तक)', 'Photos (up to 5)': 'फोटो (5 तक)', 'Photos': 'फोटो', '(up to 5)': '(5 तक)', '(up to 3)': '(3 तक)', 'Up to 5 photos': 'अधिकतम 5 फोटो', 'Up to 3 photos': 'अधिकतम 3 फोटो', 'That file is not a photo': 'यह फोटो नहीं है, दूसरी चुनें', 'Add at least one photo or video (meter / reading / site / error)': 'कम से कम एक फोटो या वीडियो लगाएँ (मीटर / रीडिंग / साइट / त्रुटि)', 'Please upload meter / reading / site / error photo': 'कृपया मीटर / रीडिंग / साइट / त्रुटि की फोटो लगाएँ', '📷 Camera': '📷 कैमरा', '🖼️ Gallery': '🖼️ गैलरी', '🎥 Camera': '🎥 कैमरा',
    'Video (one short video)': 'वीडियो (एक छोटा)', 'Camera records up to 20 s · gallery video up to 8 MB': 'कैमरा 20 सेकंड तक · गैलरी वीडियो 8 MB तक', '+ Net meter? Add export / net reading': '+ नेट मीटर? एक्सपोर्ट / नेट रीडिंग जोड़ें',
    'Smart meter no. (new meter on site)': 'स्मार्ट मीटर नं. (साइट पर नया मीटर)', 'New meter no. (installed on site)': 'नया मीटर नं. (साइट पर लगा)', "Write the old meter's final reading in the remark, if known.": 'पुराने मीटर की अंतिम रीडिंग टिप्पणी में लिखें।', 'New meter no.': 'नया मीटर नं.',
    'Fill meter reader report': 'मीटर रीडर रिपोर्ट भरें', 'Update meter reader report': 'मीटर रीडर रिपोर्ट बदलें', 'Fill JE / TG2 report': 'JE / TG2 रिपोर्ट भरें', 'Update JE / TG2 report': 'JE / TG2 रिपोर्ट बदलें',
    'Meter reader report': 'मीटर रीडर रिपोर्ट', 'JE / TG2 report': 'JE / TG2 रिपोर्ट', 'Reason': 'कारण', 'Finding': 'साइट पर', 'Import': 'रीडिंग', 'Export': 'एक्सपोर्ट', 'Net': 'नेट', 'MD': 'एमडी', 'Remark': 'टिप्पणी', 'verified': 'सत्यापित',
    'Pending': 'बाकी', 'MR report to fill': 'MR रिपोर्ट भरनी है', 'MR report done': 'MR रिपोर्ट भरी', 'JE report done': 'JE रिपोर्ट भरी', 'Meter defective / 5M': 'मीटर खराब / 5M', 'Filled by me': 'मेरे द्वारा भरी', 'Total': 'कुल', 'Report to fill': 'रिपोर्ट भरनी है', 'JE report to fill': 'JE रिपोर्ट भरनी है',
    'Sort: Oldest first': 'क्रम: सबसे पुराना पहले', 'Sort: Newest first': 'क्रम: सबसे नया पहले', 'Sort: Report to fill first': 'क्रम: बिना रिपोर्ट पहले', 'Sort: Highest load': 'क्रम: ज्यादा लोड पहले', 'Sort: Substation A–Z': 'क्रम: उपकेंद्र A–Z', 'Sort: Feeder A–Z': 'क्रम: फीडर A–Z', 'Sort: Name A–Z': 'क्रम: नाम A–Z',
    'To fill': 'भरनी है', 'Non-smart': 'नॉन-स्मार्ट', 'Smart': 'स्मार्ट', 'Report (MR / JE)': 'रिपोर्ट (MR / JE)', 'Unbilled / PROV': 'बिल नहीं बना / PROV', 'Filters': 'फ़िल्टर', 'Download': 'डाउनलोड', 'Search…': 'खोजें…',
    'My site reports': 'मेरी साइट रिपोर्ट', 'Filled today': 'आज भरी', 'Filled this month': 'इस महीने भरी', 'All my reports': 'मेरी सभी रिपोर्ट', 'All reports': 'सभी रिपोर्ट', 'Search in these reports': 'इन रिपोर्ट में खोजें', '⬇ Excel': '⬇ एक्सेल', 'No reports yet.': 'अभी कोई रिपोर्ट नहीं।',
    'Type': 'प्रकार', 'Reading': 'रीडिंग', 'Time': 'समय', 'Photo': 'फोटो', 'Name': 'नाम', 'Today': 'आज', 'This month': 'इस महीने', 'Role': 'पद', '← All reporters': '← सभी', 'Reports today': 'आज की रिपोर्ट', 'Reports this month': 'इस महीने की रिपोर्ट', 'Find a meter reader / JE': 'मीटर रीडर / JE खोजें',
    'Login ID (name · meter readers: MR ID)': 'लॉगिन आईडी (नाम · मीटर रीडर: MR ID)', 'PIN / password': 'पिन / पासवर्ड', 'Open': 'खोलें', 'Staff: type your Login ID and the PIN given by the office. Office logins: leave Login ID empty and type the password. This phone will remember you.': 'कर्मचारी: अपनी लॉगिन आईडी और ऑफिस से मिला पिन लिखें। यह फोन आपको याद रखेगा।',
    'Change PIN': 'पिन बदलें', 'Old PIN': 'पुराना पिन', 'New PIN (4 to 8 digits)': 'नया पिन (4 से 8 अंक)', 'New PIN again': 'नया पिन दोबारा', 'Cancel': 'रद्द करें', 'PIN changed ✓': 'पिन बदल गया ✓', 'Use the new PIN next time you log in.': 'अगली बार नया पिन इस्तेमाल करें।', 'OK': 'ठीक है',
    'Report saved': 'रिपोर्ट सेव हो गई', 'Site report saved': 'साइट रिपोर्ट सेव हो गई', 'Choose the site finding first': 'पहले कारण चुनें', 'Type the new meter no.': 'नया मीटर नं. लिखें', 'Meter OK: type the current Import kWh reading': 'मीटर ठीक: अभी की रीडिंग लिखें', 'Write the reason in the remark': 'टिप्पणी में कारण लिखें', 'Saving…': 'सेव हो रहा है…',
    'Your report': 'आपकी रिपोर्ट', '✓ Save': '✓ सेव करें', 'consumers': 'उपभोक्ता', 'bills': 'बिल', 'Only my bills': 'सिर्फ मेरे बिल', 'Months': 'महीने', 'Age (days)': 'दिन', 'RDF / CDF bills': 'RDF / CDF बिल', 'Unbilled / PROV': 'बिल नहीं बना / PROV', 'swipe sideways →': 'दाएं खिसकाएं →',
    'All substations': 'सभी उपकेंद्र', 'All feeders': 'सभी फीडर', 'Any months': 'कोई भी महीने', 'Any load': 'कोई भी लोड', 'MR report: any': 'MR रिपोर्ट: सभी', 'All JEs': 'सभी JE', 'Unbilled + PROV': 'बिल नहीं बना + PROV', 'All meter readers': 'सभी मीटर रीडर', 'Any age': 'कोई भी दिन',
    'Clear': 'साफ करें', '⬇ Download': '⬇ डाउनलोड', 'Search account, name, mobile, meter': 'खाता, नाम, मोबाइल, मीटर खोजें', 'Show more': 'और दिखाएं', 'Group': 'समूह', 'Bill date': 'बिल तारीख', 'Age': 'दिन', 'Defect': 'कमी', 'Status': 'स्थिति', 'Meter reader': 'मीटर रीडर',
    // reasons (shown in Hindi, saved in English)
    'METER OK': 'मीटर ठीक', 'TDC': 'अस्थायी कटा (TDC)', 'PD': 'स्थायी कटा (PD)', 'NOT TRACEABLE': 'उपभोक्ता नहीं मिला', 'METER DEFECTIVE': 'मीटर खराब', 'HOUSE LOCK': 'घर बंद', 'MACHINE ERROR': 'मशीन खराबी', 'METER CHANGE NOT FED': 'मीटर बदला, फीड नहीं', 'SMART METER INSTALLED': 'स्मार्ट मीटर लगा', 'THREE PHASE METER': 'थ्री फेज मीटर', 'OTHER': 'अन्य',
    'Reading taken – meter OK': 'रीडिंग ली – मीटर ठीक', 'Meter defective': 'मीटर खराब', 'Meter burnt / damaged': 'मीटर जला / टूटा', 'Display off': 'डिस्प्ले बंद', 'Meter change not fed': 'मीटर बदला, फीड नहीं', 'Wrong meter no. in system': 'सिस्टम में गलत मीटर नं.', 'Meter not found / not approachable': 'मीटर नहीं मिला / पहुंच नहीं', 'House locked': 'घर बंद', 'Other': 'अन्य',
  };
  const HI_RX = [
    [/^Save (meter reader report|JE \/ TG2 report|site report|meter reader report) as (.+)$/, (m, a, b) => `${HI[a.replace(/^./, (c) => c.toUpperCase())] || a} सेव करें (${b})`],
    [/(\d[\d,]*) consumers ready to search\./, '$1 उपभोक्ता खोज के लिए तैयार।'], [/\bpending\b/g, 'बाकी'], [/ months\b/g, ' महीने'], [/ days\b/g, ' दिन'], [/^Today, /, 'आज, '], [/ reports? · newest first · tap a row to open/, ' रिपोर्ट · नई पहले · खोलने के लिए टैप करें'], [/ reports?$/, ' रिपोर्ट'],
    [/^Your report: /, 'आपकी रिपोर्ट: '], [/^(☐|☑) Only my bills$/, '$1 सिर्फ मेरे बिल'], [/^(Substation|Defect|Age|Feeder|Months|Unbilled \/ PROV|Meter reader) ▾$/, (m, a) => (HI[a] || a) + ' ▾'], [/^(.+) · (\d+) ▾$/, (m, a, b) => (HI[a] || a) + ' · ' + b + ' ▾'], [/ consumers$/, ' उपभोक्ता'], [/^(Consumer|Unbilled \/ PROV|Report \(MR \/ JE\)|Substation|Feeder|Load|Meter no\.|Name|Today|This month|Age|Defect|Meter|Meter reader|Site report|Bill date) ([⇅▲▼↑↓]+)$/, (m, a, b) => (HI[a] || a) + ' ' + b], [/^Show more \((.+) left\)$/, 'और दिखाएं ($1 बाकी)'], [/ · meter /g, ' · मीटर '], [/ bill$/, ' बिल'], [/ — fill your MR report$/, ' — अपनी MR रिपोर्ट भरें'], [/^tap a heading to sort · swipe sideways →$/, 'क्रम के लिए शीर्षक पर टैप करें · दाएं खिसकाएं →'],
  ];
  const trText = (t) => { const k = t.trim(); if (!k) return t; if (HI[k]) return t.replace(k, HI[k]); let o = k; for (const [rx, to] of HI_RX) o = o.replace(rx, to); return o === k ? t : t.replace(k, o); };
  function trNode(root) {
    if (LANG !== 'hi' || !root) return;
    if (root.nodeType === 3) { const n = trText(root.nodeValue); if (n !== root.nodeValue) root.nodeValue = n; return; }
    if (root.nodeType !== 1 || root.closest && root.closest('.notr')) return;
    const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
    let n = root;
    while (n) {
      if (n.nodeType === 1) {
        if (!n.closest('.notr')) {
          if (n.tagName === 'OPTION' && !n.hasAttribute('value')) n.setAttribute('value', n.textContent);
          for (const at of ['placeholder', 'title', 'aria-label']) { const o = n.getAttribute(at); if (o) { const v = trText(o); if (v !== o) n.setAttribute(at, v); } }
        }
      } else if (n.nodeType === 3 && n.parentElement && !n.parentElement.closest('.notr')) { const v = trText(n.nodeValue); if (v !== n.nodeValue) n.nodeValue = v; }
      n = w.nextNode();
    }
  }
  new MutationObserver((ms) => { if (LANG !== 'hi') return; for (const m of ms) for (const a of m.addedNodes) trNode(a); }).observe(document.body, { childList: true, subtree: true });
  const langBtn = () => `<button class="lang notr" onclick="BWT.lang()">${LANG === 'hi' ? 'हिंदी | EN' : 'EN | हिंदी'}</button>`;
  const ADM = () => !USER && ROLE === 'admin';
  const ADM_GROUPS = [['Workspace', ['dash', 'find', 'search']], ['Field work', ['fsum', 'mract', 'staff', 'freps', 'atr', 'my']], ['Billing checks', ['apv', 'pdtrk', 'bchk', 'ub', 'rc', 'kw59s', 'unbilled', 'defective', 'quality', 'repeat', 'smart']], ['Reports', ['mr', 'subwise', 'commercial', 'mastererr']]];
  const ADM_LABEL = { pdtrk: 'PD tracker', anom: 'Billing anomalies (UPPCL)', apv: 'Pending my approval', dash: 'Overview', fsum: 'Field Work Summary', mract: 'Meter readers', staff: 'Staff pending', freps: 'Field reports', atr: 'ATR progress', my: 'Staff work', bchk: 'Bill check', ub: 'Unbilled & PROV work', rc: 'RDF / CDF work', kw59s: '5–9 kW SBM', unbilled: 'Unbilled cases', defective: 'Defective bills', quality: 'Billing quality', repeat: 'Repeat cases', smart: 'Smart meters', find: 'Search & report', search: 'Consumer search', mr: 'Meter reader reports', subwise: 'Substation-wise', commercial: 'Commercial', mastererr: 'Master errors' };
  const BADGE = {};
  function admTabs() {
    document.body.classList.add('adm');
    const have = new Set(TABS.map((t) => t[0])); const used = new Set();
    const btn = (k) => { used.add(k); const b = BADGE[k]; return `<button class="${S.tab === k ? 'on' : ''}" onclick="location.hash='${k}'"><span>${esc(ADM_LABEL[k] || (TABS.find((t) => t[0] === k) || [])[1] || k)}</span>${b ? `<span class="bdg ${b.red ? 'red' : ''}">${esc(b.t)}</span>` : ''}</button>`; };
    let h = `<div class="nbrand"><div class="nlogo">E</div><div><div class="n1">EUDC Jhansi Billing</div><div class="n2">Admin workspace</div></div></div>`;
    for (const [g, ks] of ADM_GROUPS) { const k2 = ks.filter((k) => have.has(k)); if (k2.length) h += `<div class="ng">${g}</div>` + k2.map(btn).join(''); }
    const rest = TABS.map((t) => t[0]).filter((k) => !used.has(k)); if (rest.length) h += '<div class="ng">More</div>' + rest.map(btn).join('');
    h += `<div class="ng">&nbsp;</div><button onclick="BWT.lock()"><span>🔒 Lock</span></button>`;
    $('tabs').innerHTML = h; topRight();
    if (!document.getElementById('hamb')) { const b = document.createElement('button'); b.id = 'hamb'; b.className = 'hamb'; b.setAttribute('aria-label', 'Open menu'); b.innerHTML = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>'; b.onclick = () => document.body.classList.toggle('navopen'); document.querySelector('.top').insertBefore(b, document.querySelector('.top').firstChild); }
    if (!document.getElementById('navshade')) { const d = document.createElement('div'); d.id = 'navshade'; d.onclick = () => document.body.classList.remove('navopen'); document.body.appendChild(d); }
  }
  function tabs() { if (ADM()) return admTabs(); document.body.classList.remove('adm'); $('tabs').innerHTML = TABS.map(([k, l]) => `<button class="${S.tab === k ? 'on' : ''}" onclick="location.hash='${k}'">${l}</button>`).join('') + (USER && META.pinLogin ? `<button onclick="BWT.chpin()">🔑 Change PIN</button>` : '') + `<button onclick="BWT.lock()">🔒 Lock</button>`; trNode($('tabs')); topRight(); }
  function topRight() {
    const admin = !USER && ROLE === 'admin';
    $('div').style.display = admin ? '' : 'none';
    if (!admin && S.div) { S.div = ''; $('div').value = ''; }
    let lb = document.getElementById('langTop'); if (!lb) { lb = document.createElement('span'); lb.id = 'langTop'; document.querySelector('.topr').appendChild(lb); }
    lb.innerHTML = langBtn();
  }
  function render() {
    document.body.classList.remove('navopen');
    tabs();
    if (S.tab !== 'jhome') { JH.view = 'home'; JH.mr = ''; } if (S.tab !== 'staff') SP.who = '';
    const f = { pdtrk: viewPD, anom: viewAnom, apv: viewApv, staff: viewStaff, bchk: viewBillChk, jhome: viewJE, cmake: () => viewClerk('m'), crev: () => viewClerk('r'), cwork: viewClerkWork, find: viewFind, mywork: viewMyWork, freps: viewMyWork, rc: viewRC, ub: viewUB, fsum: viewFieldSum, mract: viewMrAct, kw59: viewKw59, kw59s: viewKw59, my: viewMy, atr: viewATR, repeat: viewRepeat, dash: viewDash, mr: viewMR, subwise: viewSubwise, commercial: viewCommercial, quality: viewQuality, smart: viewSmart, unbilled: () => viewCases('unbilled'), defective: () => viewCases('defective'), mastererr: () => viewCases('mastererr'), search: viewSearch, list: viewDrill }[S.tab] || { dash: viewDash, my: viewMy }[TABS[0][0]];
    $('view').innerHTML = '<div class="spinner"></div>';
    Promise.resolve().then(f).catch((e) => { console.error(e); $('view').innerHTML = `<div class="empty">${esc(e.message)}</div>`; });
    window.scrollTo(0, 0);
  }
  const rep = (k) => { const src = k.startsWith('commercial/') ? (COM || { reports: {} }).reports : REP.reports; return (S.div && src['div:' + S.div] && src['div:' + S.div][k]) || src[k]; };

  // ------------------------------------------------------------ report building blocks
  // A number cell that opens its consumer list when tapped
  const canOpen = (sp) => (['billed', 'notfed', 'repeat'].includes(sp.st) ? can('ext') : true);
  const ck = (n, spec, cls = '') => (n && canOpen(spec) ? `<td class="ck ${cls}" data-d="${encodeURIComponent(JSON.stringify(spec))}">${N(n)}</td>` : `<td class="${cls}">${N(n || 0)}</td>`);
  const pc = (v) => `<td class="${v === null || isNaN(v) ? '' : pctCls(v * 100)}">${v === null || isNaN(v) ? '—' : P(v * 100)}</td>`;
  // A report card. `title` is used as the heading of the shared image.
  // every report can be folded with its +/- button; the phone remembers which ones are folded
  let FOLD = new Set(); try { FOLD = new Set(JSON.parse(localStorage.getItem('bwt-fold') || '[]')); } catch (e) { /* none */ }
  const saveFold = () => { try { localStorage.setItem('bwt-fold', JSON.stringify([...FOLD])); } catch (e) { /* private mode */ } };
  const card = (title, inner, note = '') => `<div class="card rep ${FOLD.has(title) ? 'col' : ''}" data-title="${esc(title)}"><div class="rh"><button class="tg" aria-label="Open or close this report">${FOLD.has(title) ? '+' : '−'}</button><h3>${esc(title)}</h3><button class="btn sm imgbtn">📷 Image</button></div><div class="cb">${note ? `<p class="muted">${note}</p>` : ''}<div class="wrap">${inner}</div></div></div>`;
  const tabTools = (name) => `<div class="row" style="margin-bottom:10px"><button class="btn sm primary allimg" data-name="${esc(name)}">📷 All reports on this page as one image</button><button class="btn sm" data-fold="open">+ Open all</button><button class="btn sm" data-fold="close">− Close all</button><span class="muted">Tap a number to see its consumers. Tap a column heading to sort. + / − opens or closes a report.</span></div>`;

  // Tap a column heading to sort that report (tap again to reverse). Total rows stay where they are.
  function sortTable(th) {
    const table = th.closest('table'); const head = table.tHead; if (!head || (th.colSpan || 1) > 1) return;
    // work out which column this heading sits over (headings can span rows / columns)
    const grid = []; let col = -1;
    [...head.rows].forEach((tr, ri) => { grid[ri] = grid[ri] || []; let c = 0; [...tr.cells].forEach((cell) => { while (grid[ri][c]) c++; for (let y = 0; y < (cell.rowSpan || 1); y++) for (let x = 0; x < (cell.colSpan || 1); x++) { (grid[ri + y] = grid[ri + y] || [])[c + x] = cell; } if (cell === th) col = c; c += cell.colSpan || 1; }); });
    if (col < 0) return;
    const dir = th.dataset.dir === 'd' ? 'a' : 'd';
    head.querySelectorAll('th').forEach((x) => { delete x.dataset.dir; });
    th.dataset.dir = dir;
    const val = (tr) => { const c = tr.cells[col]; const t = c ? c.textContent.trim() : ''; const dm = t.match(/^(\d{2})\/(\d{2})\/(\d{4})$/); if (dm) return +(dm[3] + dm[2] + dm[1]); const n = parseFloat(t.replace(/[,%₹]/g, '')); return t === '—' || t === '' ? -Infinity : isNaN(n) || /[A-Za-z]/.test(t.replace(/KW|MW|MU/gi, '').slice(0, 1)) ? t.toUpperCase() : n; };
    for (const body of table.tBodies) {
      const kids = new Map(); let lastP = null; for (const r of [...body.rows]) { if (r.classList.contains('sub')) { if (lastP) kids.get(lastP).push(r); } else { lastP = r; kids.set(r, []); } }
      const rows = [...body.rows].filter((r) => !r.classList.contains('sub')); const movable = rows.filter((r) => !r.classList.contains('tot'));
      const sorted = movable.slice().sort((x, y) => { const a = val(x), b = val(y); const r = typeof a === 'number' && typeof b === 'number' ? a - b : String(a).localeCompare(String(b), 'en', { numeric: true }); return dir === 'a' ? r : -r; });
      let i = 0; const out = rows.map((r) => (r.classList.contains('tot') ? r : sorted[i++]));
      out.forEach((r) => { body.appendChild(r); (kids.get(r) || []).forEach((k) => body.appendChild(k)); });
    }
  }
  function onViewClick(e) {
    const tp = e.target.closest('button[data-top]'); if (tp) { openDrill({ st: 'unbilled', top: +tp.dataset.top, ...meSpec() }); return; }
    if (e.target.id === 'l5') { S.noL5 = e.target.checked; const y = window.scrollY; render(); setTimeout(() => window.scrollTo(0, y), 60); return; }
    const th = e.target.closest('table.t thead th');
    if (th) { sortTable(th); return; }
    const c = e.target.closest('.ck');
    if (c && c.dataset.d) { openDrill(JSON.parse(decodeURIComponent(c.dataset.d))); return; }
    const tg = e.target.closest('.rh .tg, .rh h3');
    if (tg) { const c2 = tg.closest('.rep'); const t = c2.dataset.title; const shut = c2.classList.toggle('col'); c2.querySelector('.tg').textContent = shut ? '+' : '−'; if (shut) FOLD.add(t); else FOLD.delete(t); saveFold(); return; }
    const fa = e.target.closest('button[data-fold]');
    if (fa) { const shut = fa.dataset.fold === 'close'; $('view').querySelectorAll('.rep').forEach((c2) => { c2.classList.toggle('col', shut); c2.querySelector('.tg').textContent = shut ? '+' : '−'; if (shut) FOLD.add(c2.dataset.title); else FOLD.delete(c2.dataset.title); }); saveFold(); return; }
    const ex = e.target.closest('td.exp');
    if (ex) { const tr = ex.closest('tr'); const open = tr.classList.toggle('open'); ex.querySelector('.pm').textContent = open ? '−' : '+'; let n = tr.nextElementSibling; while (n && n.classList.contains('sub')) { n.hidden = !open; n = n.nextElementSibling; } return; }
    const ib = e.target.closest('.imgbtn');
    if (ib) { shareImage([ib.closest('.rep')]); return; }
    const all = e.target.closest('.allimg');
    if (all) { shareImage([...$('view').querySelectorAll('.rep:not(.col)')], all.dataset.name); }
  }

  // ------------------------------------------------------------ image (for WhatsApp)
  const libs = {};
  function lib(name) { return (libs[name] = libs[name] || new Promise((res, rej) => { const s = document.createElement('script'); s.src = `lib-${name}.js`; s.onload = res; s.onerror = () => rej(new Error('Could not load ' + name)); document.head.appendChild(s); })); }
  async function shareImage(cards, pageName) {
    if (!cards.length) return;
    toast('Making image…', 8000);
    await lib('html2canvas');
    const box = document.createElement('div');
    box.style.cssText = 'position:fixed;left:-99999px;top:0;background:#fff;padding:16px;font-family:Arial,sans-serif;width:max-content;';
    const dt = ddmmyyyy(REP.reportDate);
    for (const cardEl of cards) {
      const h = document.createElement('div');
      h.style.cssText = 'font-weight:bold;font-size:15px;margin:0 0 8px;color:#111;';
      h.textContent = `EUDC JHANSI ${cardEl.dataset.title.toUpperCase()}${S.div ? ' (' + S.div + ')' : ''} DT ${dt}`;
      box.appendChild(h);
      cardEl.querySelectorAll('table').forEach((t) => {
        const c = t.cloneNode(true);
        c.querySelectorAll('tr[hidden]').forEach((x) => x.remove());
        c.style.cssText = 'border-collapse:collapse;font-family:Arial,sans-serif;font-size:12px;margin-bottom:18px;';
        c.querySelectorAll('td,th').forEach((x) => { x.style.cssText += ';border:1px solid #444;padding:5px 9px;color:#111;background:#fff;white-space:nowrap;position:static;text-decoration:none;cursor:default;'; });
        c.querySelectorAll('th').forEach((x) => { x.style.background = '#e8e8e8'; x.style.fontWeight = 'bold'; });
        c.querySelectorAll('th.gs').forEach((x) => { x.style.background = '#d6e6fb'; });
        c.querySelectorAll('th.gn').forEach((x) => { x.style.background = '#fde3c4'; });
        c.querySelectorAll('th.ga').forEach((x) => { x.style.background = '#dcefd9'; });
        c.querySelectorAll('tr.tot td').forEach((x) => { x.style.background = '#f5e6c8'; x.style.fontWeight = 'bold'; });
        box.appendChild(c);
      });
    }
    document.body.appendChild(box);
    try {
      const canvas = await html2canvas(box, { backgroundColor: '#ffffff', scale: Math.min(2, 16000 / Math.max(box.offsetHeight, 1)) });
      const blob = await new Promise((r) => canvas.toBlob(r, 'image/png'));
      const name = `${(pageName || cards[0].dataset.title).replace(/[^\w]+/g, '_')}_${REP.reportDate}.png`;
      const file = new File([blob], name, { type: 'image/png' });
      if (navigator.canShare && navigator.canShare({ files: [file] })) { try { await navigator.share({ files: [file] }); toast('Shared'); return; } catch (e) { if (e.name === 'AbortError') return; } }
      saveBlob(blob, name); toast('Image downloaded');
    } catch (e) { toast('Image failed: ' + e.message, 4000); }
    finally { box.remove(); }
  }
  function saveBlob(blob, name) { const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 8000); }

  // ------------------------------------------------------------ DASHBOARD (same order as the Billing Operations App)
  function crossTab(rows, dim, firstHead) {
    const sum = (k) => rows.reduce((x, r) => x + (r[k] || 0), 0);
    const body = rows.map((r) => `<tr><td>${esc(r.key)}</td>
      <td>${N(r.smartTotal)}</td>${ck(r.smartBilled, { st: 'billed', dim, val: r.key, mt: 'Smart' })}${ck(r.smartUnbilled, { st: 'unbilled', dim, val: r.key, mt: 'Smart' })}${pc(r.smartBilledPct)}
      <td>${N(r.nonSmartTotal)}</td>${ck(r.nonSmartBilled, { st: 'billed', dim, val: r.key, mt: 'Non-Smart' })}${ck(r.nonSmartUnbilled, { st: 'unbilled', dim, val: r.key, mt: 'Non-Smart' })}${pc(r.nonSmartBilledPct)}
      <td>${N(r.total)}</td>${ck(r.billedTotal, { st: 'billed', dim, val: r.key })}${ck(r.unbilledTotal, { st: 'unbilled', dim, val: r.key })}${pc(r.totalBilledPct)}</tr>`).join('');
    const t = { st: sum('smartTotal'), sb: sum('smartBilled'), su: sum('smartUnbilled'), nt: sum('nonSmartTotal'), nb: sum('nonSmartBilled'), nu: sum('nonSmartUnbilled'), tt: sum('total'), tb: sum('billedTotal'), tu: sum('unbilledTotal') };
    return `<table class="t"><thead><tr><th rowspan="2">${firstHead}</th><th colspan="4" class="gs">Smart Meter</th><th colspan="4" class="gn">Non-Smart Meter</th><th colspan="4" class="ga">All Meter</th></tr>
      <tr>${['gs', 'gn', 'ga'].map((g) => `<th class="${g}">Total</th><th class="${g}">Billed</th><th class="${g}">Unbilled</th><th class="${g}">Billed %</th>`).join('')}</tr></thead><tbody>${body}
      <tr class="tot"><td>Grand Total</td><td>${N(t.st)}</td>${ck(t.sb, { st: 'billed', mt: 'Smart' })}${ck(t.su, { st: 'unbilled', mt: 'Smart' })}${pc(t.st ? t.sb / t.st : null)}
      <td>${N(t.nt)}</td>${ck(t.nb, { st: 'billed', mt: 'Non-Smart' })}${ck(t.nu, { st: 'unbilled', mt: 'Non-Smart' })}${pc(t.nt ? t.nb / t.nt : null)}
      <td>${N(t.tt)}</td>${ck(t.tb, { st: 'billed' })}${ck(t.tu, { st: 'unbilled' })}${pc(t.tt ? t.tb / t.tt : null)}</tr></tbody></table>`;
  }
  const defCells = (r, sp) => ['RDF', 'CDF', 'IDF'].map((t) => ck(r[t.toLowerCase()] || 0, { st: 'defective', pend: 1, dt: t, ...sp })).join('') + ck(r.oth || 0, { st: 'defective', pend: 1, dto: 1, ...sp }) + ck(r.defPending || 0, { st: 'defective', pend: 1, ...sp });
  const sumDef = (rows, totKey) => { const o = { rdf: 0, cdf: 0, idf: 0, oth: 0, defPending: 0 }; rows.forEach((r) => { o.rdf += r.rdf || 0; o.cdf += r.cdf || 0; o.idf += r.idf || 0; o.oth += r.oth || 0; o.defPending += r[totKey] || 0; }); return o; };
  // day-wise billed, by load range (5-9 KW split by who bills it)
  function dailyLoadTable() {
    const rows = (REP.reports.daily || []).filter((r) => r.div === (S.div || '')).slice().sort((a, b) => b.date.localeCompare(a.date));
    const COLS = [['lB5', 'Below 5 KW', { lb: 'BELOW 5KW' }, ''], ['l59S', '5 to 9 KW — SBM', { lb: 'BTW 5 TO 9 KW', seg: 'SBM' }, 'gn'], ['l59M', '5 to 9 KW — MRI', { lb: 'BTW 5 TO 9 KW', seg: 'MRI' }, 'gn'], ['l59O', '5 to 9 KW — Smart & others', { lb: 'BTW 5 TO 9 KW', seg: 'OTH' }, 'gn'], ['l10', '10 to 49 KW', { lb: 'BTW 10 TO 49 KW' }, ''], ['l50', 'Above 50 KW', { lb: 'ABOVE 50KW' }, ''], ['lOB', 'Others / blank', { lb: 'OTHERS/BLANK' }, '']];
    if (!rows.length || rows[0].lB5 === undefined) return '<div class="empty">Available after the next publish</div>';
    const tot = { total: 0 }; COLS.forEach(([k]) => { tot[k] = rows.reduce((x, r) => x + (r[k] || 0), 0); }); tot.total = rows.reduce((x, r) => x + r.total, 0);
    const cells = (r, bd) => COLS.map(([k, , sp]) => ck(r[k] || 0, { st: 'billed', ...sp, bd })).join('') + ck(r.total, { st: 'billed', bd });
    return `<table class="t"><thead><tr><th>Bill Date</th>${COLS.map(([, h, , c]) => `<th class="${c}">${h}</th>`).join('')}<th class="ga">Total Billed</th></tr></thead><tbody>
      <tr class="tot"><td>Total (this month's report)</td>${cells(tot)}</tr>
      ${rows.slice(0, 31).map((r) => `<tr><td>${esc(r.date ? ddmmyyyy(r.date) : '(no date)')}</td>${cells(r, r.date || '-')}</tr>`).join('')}</tbody></table>`;
  }
  // unbilled cases by months pending
  const MOB = [['m1', 'Up to 1 month'], ['m2', '2 months'], ['m3', '3 to 5 months'], ['m6', '6 to 11 months'], ['m12', '1 year & more'], ['mu', 'No last bill date']];
  const mobOf = (r) => (r.mo === '' || r.mo === null || r.mo === undefined ? 'mu' : +r.mo <= 1 ? 'm1' : +r.mo === 2 ? 'm2' : +r.mo <= 5 ? 'm3' : +r.mo <= 11 ? 'm6' : 'm12');
  const mobCells = (r, sp) => MOB.map(([k]) => ck(r[k] || 0, { st: 'unbilled', mob: k, ...sp })).join('') + ck((r.unbNS || 0) + (r.unbS || 0), { st: 'unbilled', ...sp });
  const mobHead = MOB.map(([k, h]) => `<th class="${k === 'm12' || k === 'm6' ? 'gn' : ''}">${h}</th>`).join('') + '<th class="ga">Total unbilled</th>';
  const mobSum = (rows) => { const o = { unbNS: 0, unbS: 0 }; rows.forEach((r) => { o.unbNS += r.unbNS || 0; o.unbS += r.unbS || 0; MOB.forEach(([k]) => { o[k] = (o[k] || 0) + (r[k] || 0); }); }); return o; };
  function dailyTable() {
    const rows = (REP.reports.daily || []).filter((r) => r.div === (S.div || '')).slice().sort((a, b) => b.date.localeCompare(a.date));
    const keys = ['smart', 'nonSmart', 'total', 'MU', 'PROV', 'IDF', 'RDF', 'CDF', 'UM'];
    const tot = Object.fromEntries(keys.map((k) => [k, rows.reduce((x, r) => x + r[k], 0)]));
    const cells = (r, bd) => `${ck(r.smart, { st: 'billed', mt: 'Smart', bd })}${ck(r.nonSmart, { st: 'billed', mt: 'Non-Smart', bd })}${ck(r.total, { st: 'billed', bd })}` + ['MU', 'PROV', 'IDF', 'RDF', 'CDF', 'UM'].map((b) => ck(r[b], { st: 'billed', base: b, bd })).join('');
    return `<table class="t"><thead><tr><th>Bill Date</th><th class="gs">Smart Billed</th><th class="gn">Non-Smart Billed</th><th class="ga">Total Billed</th><th>MU</th><th>PROV</th><th>IDF</th><th>RDF</th><th>CDF</th><th>UM</th></tr></thead><tbody>
      <tr class="tot"><td>Total (this month's report)</td>${cells(tot)}</tr>
      ${rows.slice(0, 31).map((r) => `<tr><td>${esc(r.date ? ddmmyyyy(r.date) : '(no date)')}</td>${cells(r, r.date || '-')}</tr>`).join('')}</tbody></table>`;
  }
  function simpleSubTable(rows, extra = {}, totExtra = {}) {
    const s = { t: 0, b: 0, u: 0 }; rows.forEach((r) => { s.t += r.total; s.b += r.billed; s.u += r.unbilled; });
    return `<table class="t"><thead><tr><th>Substation</th><th>Total</th><th>Billed</th><th>Unbilled</th><th>Billed %</th></tr></thead><tbody>
      ${rows.map((r) => `<tr><td>${esc(r.substation)}</td><td>${N(r.total)}</td>${ck(r.billed, { st: 'billed', dim: 'substation', val: r.substation, mt: 'Non-Smart', ...extra })}${ck(r.unbilled, { st: 'unbilled', dim: 'substation', val: r.substation, mt: 'Non-Smart', ...extra })}${pc(r.billedPct)}</tr>`).join('')}
      <tr class="tot"><td>Grand Total</td><td>${N(s.t)}</td>${ck(s.b, { st: 'billed', mt: 'Non-Smart', ...extra, ...totExtra })}${ck(s.u, { st: 'unbilled', mt: 'Non-Smart', ...extra, ...totExtra })}${pc(s.t ? s.b / s.t : null)}</tr></tbody></table>`;
  }
  function provSummary(rows, dim, head, order) {
    rows = rows.slice(); if (order) rows.sort((a, b) => (order.indexOf(a.key) + 99) % 99 - (order.indexOf(b.key) + 99) % 99); else rows.sort((a, b) => b.total - a.total);
    const s = { p: 0, u: 0, t: 0 }; rows.forEach((r) => { s.p += r.provBilled; s.u += r.unbilled; s.t += r.total; });
    return `<table class="t"><thead><tr><th>${head}</th><th>Prov Billed</th><th>Unbilled</th><th>Total</th></tr></thead><tbody>
      ${rows.map((r) => `<tr><td>${esc(r.key)}</td>${ck(r.provBilled, { st: 'provbilled', dim, val: r.key })}${ck(r.unbilled, { st: 'unbilled', dim, val: r.key, fmt: 'detailed' })}<td>${N(r.total)}</td></tr>`).join('')}
      <tr class="tot"><td>Grand Total</td>${ck(s.p, { st: 'provbilled' })}${ck(s.u, { st: 'unbilled', fmt: 'detailed' })}<td>${N(s.t)}</td></tr></tbody></table>`;
  }
  async function viewDash() {
    const s = rep('summary') || {}, nf = rep('smart-meter/not-fed') || {};
    const tr = REP.reports.trends || [];
    const a = tr[tr.length - 2], b = tr[tr.length - 1];
    const chg = a && b ? (b.billed / (b.billed + b.unbilled) - a.billed / (a.billed + a.unbilled)) * 100 : null;
    const bp = s.totalConnections ? (s.totalBilled / s.totalConnections) * 100 : 0;
    const dly = (REP.reports.daily || []).filter((r) => r.div === (S.div || ''));
    const dsum = (k) => dly.reduce((x, r) => x + r[k], 0);
    const mr = rep('company/mr-report') || []; const ms = { r: 0, c: 0, t: 0 }; mr.forEach((r) => { ms.r += r.rdf; ms.c += r.cdf; ms.t += r.total; });
    const cl = rep('defective/clerk-progress') || [];
    const jw = rep('x/je-work') || [], cw = rep('x/clerk-work') || [];
    const pu = rep('billing-quality/prov-unbilled-summary') || { byLoad: [], byCategory: [], bySubstation: [] };
    const subNS = rep('company/substation-nonsmart') || [];
    if (S.noL5 === undefined) S.noL5 = ![1, 4, 7, 10].includes(new Date(REP.reportDate).getMonth() + 1);
    const noL5 = S.noL5;
    const known = new Set(REP.reports.knownSubs || []);
    const ADMV = ADM();
    let ovOpen = false; try { ovOpen = localStorage.getItem('bwt-ovrep') === '1'; } catch (e) { /* none */ }
    $('view').innerHTML = (ADMV ? adminOverview({ s, nf, bp, chg, cw, subNS, known }) : '') + (ADMV ? `<details class="ovd" id="ovrep" ${ovOpen ? 'open' : ''}><summary><b>＋ Daily billing, load &amp; category reports</b><span>All the detailed tables</span></summary><div style="margin-top:10px">` : '') + `
      <div class="tiles" ${ADMV ? 'hidden' : ''}>
        <div class="tile"><div class="l">Connections</div><div class="v">${N(s.totalConnections)}</div><div class="s">${S.div || 'both divisions'}</div></div>
        <div class="tile"><div class="l">Billed</div><div class="v ${pctCls(bp)}">${P(bp, 2)}</div><div class="s">${N(s.totalBilled)}${chg !== null && !S.div ? ` · <span class="${chg >= 0 ? 'good' : 'bad'}">${chg >= 0 ? '▲' : '▼'} ${Math.abs(chg).toFixed(2)} pts</span>` : ''}</div></div>
        <div class="tile"><div class="l">Smart billed</div><div class="v">${N(dsum('smart'))}</div><div class="s">Non-smart billed ${N(dsum('nonSmart'))}</div></div>
        <div class="tile"><div class="l">RDF / CDF / IDF bills</div><div class="v">${N(dsum('RDF'))} / ${N(dsum('CDF'))} / ${N(dsum('IDF'))}</div><div class="s">PROV ${N(dsum('PROV'))}</div></div>
        <div class="tile"><div class="l">Unbilled</div><div class="v bad">${N(s.totalUnbilled)}</div><div class="s">defective pending ${N(s.totalPendingDefective)}</div></div>
        <div class="tile"><div class="l">Smart meters not fed</div><div class="v">${N(nf.totalNotFed)}</div><div class="s">of ${N(nf.totalInstalled)} installed</div></div>
      </div>
      ${tabTools('Dashboard')}
      ${movementCard()}
      ${card('Daily Billed Summary', dailyTable(), 'Bills in the latest billed report, by bill date. RDF / IDF are by meter-read remark, CDF = ceiling bills, UM = others.')}
      ${card('Daily Billed Summary — Load-Wise', dailyLoadTable(), '5 to 9 KW is split into non-smart billed by SBM, non-smart billed by MRI, and smart meters.')}
      ${card('Load-Wise', crossTab(rep('company/load-wise') || [], 'load', 'Load Range'))}
      ${card('Category-Wise', crossTab(rep('company/category-wise') || [], 'category', 'Category'))}
      <div class="card dl" id="l5box"><label style="display:flex;gap:8px;align-items:center;font-weight:600"><input type="checkbox" id="l5" ${noL5 ? 'checked' : ''} style="width:20px;height:20px"> Non-Smart 5-9KW report: leave out LMV-5</label><p class="muted" style="margin:6px 0 0">LMV-5 is billed quarterly (QB cycle) — bills come only in Jan, Apr, Jul and Oct. Untick to include them.</p></div>
      ${(rep(noL5 ? 'x/5to9-no-lmv5' : 'company/nonsmart-5to9-by-firm') || []).map((f) => card(`Non-Smart 5-9KW Billing — ${f.firm}${noL5 ? ' (excluding LMV-5)' : ''}`, simpleSubTable(f.rows, { firm: f.firm, lb: 'BTW 5 TO 9 KW', ...(noL5 ? { xcat: 'LMV5' } : {}) }))).join('')}
      ${card('Substation-Wise (Non-Smart Only)', simpleSubTable(subNS.filter((r) => known.has(r.substation)), {}, { ks: 1 }), 'Only the 16 known substations.')}
      ${card('PROV Billed + Unbilled — Load Range Wise', provSummary(pu.byLoad, 'load', 'Load Range', LOAD_ORDER))}
      ${card('PROV Billed + Unbilled — Category Wise', provSummary(pu.byCategory, 'category', 'Category'))}
      ${card('PROV Billed + Unbilled — Substation Wise', provSummary(pu.bySubstation, 'substation', 'Substation'))}
      ${card('JE-Wise Site Work', `<table class="t"><thead><tr><th rowspan="2">JE</th><th rowspan="2">Substations</th><th colspan="2" class="gn">Unbilled</th><th colspan="5" class="ga">Defective bills pending</th></tr><tr><th class="gn">Non-Smart</th><th class="gn">Smart</th><th class="ga">RDF</th><th class="ga">CDF</th><th class="ga">IDF</th><th class="ga">Other</th><th class="ga">Total</th></tr></thead><tbody>
        ${jw.map((r) => `<tr><td class="exp" style="text-align:left"><span class="pm">+</span> ${esc(r.je)}</td><td style="text-align:left;white-space:normal;min-width:150px">${esc(r.subs.map(shortSub).join(', '))}</td>${ck(r.unbNS, { st: 'unbilled', je: r.je, mt: 'Non-Smart' })}${ck(r.unbS, { st: 'unbilled', je: r.je, mt: 'Smart' })}${defCells(r, { je: r.je })}</tr>`
          + (r.bySub || []).map((x) => { const sp = { je: r.je, dim: 'substation', val: x.substation }; return `<tr class="sub" hidden><td></td><td style="text-align:left">↳ ${esc(x.substation)}</td>${ck(x.unbNS, { st: 'unbilled', mt: 'Non-Smart', ...sp })}${ck(x.unbS, { st: 'unbilled', mt: 'Smart', ...sp })}${defCells(x, sp)}</tr>`; }).join('')).join('')}
        <tr class="tot"><td colspan="2">Grand Total</td>${ck(jw.reduce((x, r) => x + r.unbNS, 0), { st: 'unbilled', mt: 'Non-Smart' })}${ck(jw.reduce((x, r) => x + r.unbS, 0), { st: 'unbilled', mt: 'Smart' })}${defCells(sumDef(jw, 'defPending'), {})}</tr></tbody></table>`, 'Tap + beside a JE to see the substation-wise break-up. JE of each substation is as per Work Assignment.xlsx on the office PC. A bill with two defects is counted under both, so the break-up can add to more than the total.')}
      ${card('JE-Wise Unbilled — Months Pending', jw.length && jw.some((r) => MOB.some(([k]) => r[k] !== undefined)) ? `<table class="t"><thead><tr><th>JE</th><th>Substation</th>${mobHead}</tr></thead><tbody>
        ${jw.map((r) => `<tr><td class="exp" style="text-align:left"><span class="pm">+</span> ${esc(r.je)}</td><td style="text-align:left">All ${r.subs.length} substations</td>${mobCells(r, { je: r.je })}</tr>`
          + (r.bySub || []).map((x) => `<tr class="sub" hidden><td></td><td style="text-align:left">↳ ${esc(x.substation)}</td>${mobCells(x, { je: r.je, dim: 'substation', val: x.substation })}</tr>`).join('')).join('')}
        <tr class="tot"><td colspan="2">Grand Total</td>${mobCells(mobSum(jw), {})}</tr></tbody></table>` : '<div class="empty">Available after the next publish</div>', 'Smart and non-smart together. Months are counted from the last bill date; "Up to 1 month" is the current cycle, not yet billed this month. Tap + for substations.')}
      ${card('Clerk-Wise Work', `<table class="t"><thead><tr><th rowspan="2">Billing Clerk</th><th colspan="2" class="gn">Unbilled</th><th colspan="5" class="ga">Defective bills pending</th></tr><tr><th class="gn">Non-Smart</th><th class="gn">Smart</th><th class="ga">RDF</th><th class="ga">CDF</th><th class="ga">IDF</th><th class="ga">Other</th><th class="ga">Total</th></tr></thead><tbody>
        ${cw.map((r) => `<tr><td style="text-align:left">${esc(r.clerk)}</td>${ck(r.unbNS, { st: 'unbilled', clerk: r.clerk, mt: 'Non-Smart' })}${ck(r.unbS, { st: 'unbilled', clerk: r.clerk, mt: 'Smart' })}${defCells({ ...r, defPending: r.total - r.resolved }, { clerk: r.clerk })}</tr>`).join('')}
        <tr class="tot"><td>Grand Total</td>${ck(cw.reduce((x, r) => x + r.unbNS, 0), { st: 'unbilled', mt: 'Non-Smart' })}${ck(cw.reduce((x, r) => x + r.unbS, 0), { st: 'unbilled', mt: 'Smart' })}${defCells(sumDef(cw.map((r) => ({ ...r, defPending: r.total - r.resolved })), 'defPending'), {})}</tr></tbody></table>`, 'Clerk by category / load as per Work Assignment.xlsx on the office PC.')}
      ${card('Clerk-Wise Unbilled — Months Pending', cw.some((r) => MOB.some(([k]) => r[k] !== undefined)) ? `<table class="t"><thead><tr><th>Billing Clerk</th>${mobHead}</tr></thead><tbody>
        ${cw.map((r) => `<tr><td style="text-align:left">${esc(r.clerk)}</td>${mobCells(r, { clerk: r.clerk })}</tr>`).join('')}
        <tr class="tot"><td>Grand Total</td>${mobCells(mobSum(cw), {})}</tr></tbody></table>` : '<div class="empty">Available after the next publish</div>', 'Smart and non-smart together.')}
      ${card('Defective Bills — Correction Progress', `<table class="t"><thead><tr><th>Billing Clerk</th><th>Total Assigned</th><th>Resolved</th><th>Pending</th><th>Progress</th></tr></thead><tbody>
        ${cl.map((r) => `<tr><td>${esc(r.clerk)}</td>${ck(r.total, { st: 'defective', clerk: r.clerk })}<td>${N(r.resolved)}</td>${ck(r.pending, { st: 'defective', clerk: r.clerk, pend: 1 })}<td>${P(r.total ? (r.resolved / r.total) * 100 : 0, 0)}</td></tr>`).join('')}</tbody></table>`)}
      <p class="muted">Report date ${esc(REP.reportDate)} · master ${esc(REP.masterFile || '—')} · updated ${new Date(REP.builtAt).toLocaleString('en-IN')}</p>` + (ADMV ? '</div></details>' : '');
    if (ADMV) { const d = document.getElementById('ovrep'); if (d) d.ontoggle = () => { try { localStorage.setItem('bwt-ovrep', d.open ? '1' : '0'); } catch (e) { /* none */ } }; fillOverview(); }
  }

  // ------------------------------------------------------------ COMMERCIAL
  async function viewCommercial() {
    const heads = ['Total No', 'Total Load(MW)', 'Billed No', 'Billed Energy(MU)', 'Curr. Assess. (Lacs)', 'Paid Count', 'Paid Amt (Lacs)', 'Total Assess. (Lacs)', 'Turn Up %', 'ABR'];
    const row = (r, cls = '', sp = null) => `<tr class="${cls}"><td>${esc(r.key)}</td><td>${N(r.totalNo)}</td><td>${N(r.totalLoad, 2)}</td>${sp ? ck(r.billedNo, sp) : `<td>${N(r.billedNo)}</td>`}<td>${N(r.billedEnergyMU, 2)}</td><td>${N(r.currentAssessmentLacs, 2)}</td><td>${N(r.paidCount)}</td><td>${N(r.paidAmountLacs, 2)}</td><td>${N(r.totalAssessmentLacs, 2)}</td><td>${P(r.turnUpPct, 2)}</td><td>${N(r.abr, 2)}</td></tr>`;
    const total = (rows) => { const t = { key: 'Grand Total' }; for (const k of ['totalNo', 'totalLoad', 'billedNo', 'billedEnergyMU', 'currentAssessmentLacs', 'paidCount', 'paidAmountLacs', 'totalAssessmentLacs']) t[k] = rows.reduce((x, r) => x + (+r[k] || 0), 0); t.turnUpPct = t.billedNo ? (t.paidCount / t.billedNo) * 100 : 0; t.abr = t.billedEnergyMU ? t.currentAssessmentLacs / (t.billedEnergyMU * 10) : 0; return t; };
    const tb = (rows, head, dim) => `<table class="t"><thead><tr><th>${head}</th>${heads.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => row(r, '', { st: 'billed', dim, val: r.key })).join('')}${row(total(rows), 'tot', { st: 'billed' })}</tbody></table>`;
    $('view').innerHTML = tabTools('Commercial') + card('Category-Wise Billing Details', tb(rep('commercial/category-wise') || [], 'Category', 'category')) + card('Substation-Wise Billing Details', tb(rep('commercial/substation-wise') || [], 'Substation', 'substation'), 'Only the 16 known substations are shown individually; the rest are under "Unknown Substation".');
  }

  // ------------------------------------------------------------ METER READER + SUBSTATION-WISE (non-smart bills)
  const dm = (iso) => (iso ? `${iso.slice(8, 10)}/${iso.slice(5, 7)}` : 'No date');
  const mrName = (ag) => (MRD.mrs[ag] || [])[0] || '';
  function cube() { const c = MRD.cols; return MRD.rows.map((r) => Object.fromEntries(c.map((k, i) => [k, r[i]]))).filter((r) => !S.div || r.d === S.div); }
  // group cube rows by a key -> { key, n, rdf, cdf, idf, prov, by: {date: {n, rdf, cdf}} }
  function groupCube(rows, keyOf) {
    const g = {};
    for (const r of rows) {
      const k = keyOf(r); const o = (g[k] = g[k] || { key: k, n: 0, rdf: 0, cdf: 0, idf: 0, prov: 0, by: {}, subs: new Set() });
      o.n += r.n; o.rdf += r.rdf; o.cdf += r.cdf; o.idf += r.idf; o.prov += r.prov; o.subs.add(r.s);
      const d = (o.by[r.bd] = o.by[r.bd] || { n: 0, rdf: 0, cdf: 0 }); d.n += r.n; d.rdf += r.rdf; d.cdf += r.cdf;
    }
    return Object.values(g).sort((a, b) => b.n - a.n);
  }
  const datesOf = (rows) => [...new Set(rows.map((r) => r.bd))].sort((a, b) => b.localeCompare(a));
  const pctOf = (a, b) => (b ? `<td>${(a / b * 100).toFixed(1)}%</td>` : '<td>—</td>');
  // matrix: one row per group, one column per bill date (newest first)
  function dateMatrix(groups, dates, firstHead, firstCells, cellSpec, opts = {}) {
    const tot = { n: 0, rdf: 0, cdf: 0, by: {} };
    groups.forEach((g) => { tot.n += g.n; tot.rdf += g.rdf; tot.cdf += g.cdf; dates.forEach((d) => { tot.by[d] = (tot.by[d] || 0) + ((g.by[d] || {}).n || 0); }); });
    const span = firstHead.length;
    return `<table class="t"><thead><tr>${firstHead.map((h) => `<th>${h}</th>`).join('')}<th class="ga">Total</th>${dates.map((d) => `<th>${dm(d)}</th>`).join('')}${opts.defects ? '<th class="gn">RDF</th><th class="gn">CDF</th>' : ''}</tr></thead><tbody>
      ${groups.map((g) => `<tr>${firstCells(g)}${ck(g.n, cellSpec(g))}${dates.map((d) => ck((g.by[d] || {}).n || 0, { ...cellSpec(g), bd: d || '-' })).join('')}${opts.defects ? ck(g.rdf, { ...opts.defSpec(g), dt: 'RDF' }) + ck(g.cdf, { ...opts.defSpec(g), dt: 'CDF' }) : ''}</tr>`).join('')}
      <tr class="tot"><td colspan="${span}">Grand Total</td>${ck(tot.n, opts.totSpec || { st: 'billed', mt: 'Non-Smart' })}${dates.map((d) => ck(tot.by[d], { ...(opts.totSpec || { st: 'billed', mt: 'Non-Smart' }), bd: d || '-' })).join('')}${opts.defects ? ck(tot.rdf, { ...(opts.totDef || { st: 'defective', mt: 'Non-Smart' }), dt: 'RDF' }) + ck(tot.cdf, { ...(opts.totDef || { st: 'defective', mt: 'Non-Smart' }), dt: 'CDF' }) : ''}</tr></tbody></table>`;
  }
  const agCells = (g) => `<td>${esc(g.key || '(blank)')}</td><td style="text-align:left">${esc(mrName(g.key))}</td>`;
  const agSpec = (g) => ({ st: 'billed', mt: 'Non-Smart', agent: g.key || '(blank)' });
  const agDef = (g) => ({ st: 'defective', mt: 'Non-Smart', agent: g.key || '(blank)' });

  async function viewMR() {
    const rows = cube(); const mrsG = groupCube(rows, (r) => r.ag); const dates = datesOf(rows); const latest = dates.find((d) => d) || '';
    const T = { n: 0, day: 0, rdf: 0, cdf: 0, man: 0, pro: 0, ocr: 0, tb: 0 };
    const sum = mrsG.map((g) => { const m = MRD.mrs[g.key] || []; const day = (g.by[latest] || {}).n || 0; T.n += g.n; T.day += day; T.rdf += g.rdf; T.cdf += g.cdf; T.man += m[2] || 0; T.pro += m[3] || 0; T.ocr += m[4] || 0; T.tb += m[5] || 0;
      return `<tr>${agCells(g)}<td>${esc(m[1] || '')}</td>${ck(day, { ...agSpec(g), bd: latest })}${ck(g.n, agSpec(g))}${pctOf(m[4], m[5])}${pctOf(m[3], m[5])}${pctOf(m[2], m[5])}${ck(g.rdf, { ...agDef(g), dt: 'RDF' })}${ck(g.cdf, { ...agDef(g), dt: 'CDF' })}${pctOf(g.rdf + g.cdf, g.n)}</tr>`; }).join('');
    // progressive (running) total up to each date
    const asc = dates.filter((d) => d).slice().reverse();
    const prog = `<table class="t"><thead><tr><th>MR ID</th><th>Name</th>${dates.filter((d) => d).map((d) => `<th>${dm(d)}</th>`).join('')}</tr></thead><tbody>
      ${mrsG.map((g) => { let run = (g.by[''] || {}).n || 0; const at = {}; asc.forEach((d) => { run += (g.by[d] || {}).n || 0; at[d] = run; }); return `<tr>${agCells(g)}${dates.filter((d) => d).map((d) => `<td>${N(at[d])}</td>`).join('')}</tr>`; }).join('')}
      ${(() => { let run = 0; const at = {}; asc.forEach((d) => { run += mrsG.reduce((x, g) => x + ((g.by[d] || {}).n || 0), 0); at[d] = run; }); return `<tr class="tot"><td colspan="2">Grand Total</td>${dates.filter((d) => d).map((d) => `<td>${N(at[d])}</td>`).join('')}</tr>`; })()}</tbody></table>`;
    // daily RDF / CDF: only the dates that have any
    const dd = dates.filter((d) => mrsG.some((g) => (g.by[d] || {}).rdf || (g.by[d] || {}).cdf));
    const defG = mrsG.filter((g) => g.rdf || g.cdf).sort((a, b) => b.rdf + b.cdf - (a.rdf + a.cdf));
    const defT = (d, k) => defG.reduce((x, g) => x + ((g.by[d] || {})[k] || 0), 0);
    const defTable = `<table class="t"><thead><tr><th rowspan="2">MR ID</th><th rowspan="2">Name</th><th colspan="2" class="ga">Total</th>${dd.map((d) => `<th colspan="2">${dm(d)}</th>`).join('')}</tr><tr><th class="ga">RDF</th><th class="ga">CDF</th>${dd.map(() => '<th>RDF</th><th>CDF</th>').join('')}</tr></thead><tbody>
      ${defG.map((g) => `<tr>${agCells(g)}${ck(g.rdf, { ...agDef(g), dt: 'RDF' })}${ck(g.cdf, { ...agDef(g), dt: 'CDF' })}${dd.map((d) => ck((g.by[d] || {}).rdf || 0, { ...agDef(g), dt: 'RDF', bd: d || '-' }) + ck((g.by[d] || {}).cdf || 0, { ...agDef(g), dt: 'CDF', bd: d || '-' })).join('')}</tr>`).join('')}
      <tr class="tot"><td colspan="2">Grand Total</td>${ck(T.rdf, { st: 'defective', mt: 'Non-Smart', dt: 'RDF' })}${ck(T.cdf, { st: 'defective', mt: 'Non-Smart', dt: 'CDF' })}${dd.map((d) => ck(defT(d, 'rdf'), { st: 'defective', mt: 'Non-Smart', dt: 'RDF', bd: d || '-' }) + ck(defT(d, 'cdf'), { st: 'defective', mt: 'Non-Smart', dt: 'CDF', bd: d || '-' })).join('')}</tr></tbody></table>`;
    const up = MRD.mrUploaded ? ddmmyyyy(MRD.mrUploaded.slice(0, 10)) : '';
    $('view').innerHTML = tabTools('Meter Reader')
      + card('Meter Reader — Billing Summary', `<table class="t"><thead><tr><th>MR ID</th><th>Name</th><th>Mobile No</th><th class="gs">Billed on ${dm(latest)}</th><th class="ga">Progressive Total</th><th>OCR %</th><th>Probe %</th><th>Manual %</th><th class="gn">RDF</th><th class="gn">CDF</th><th class="gn">RDF+CDF %</th></tr></thead><tbody>${sum}
        <tr class="tot"><td colspan="3">Grand Total</td>${ck(T.day, { st: 'billed', mt: 'Non-Smart', bd: latest })}${ck(T.n, { st: 'billed', mt: 'Non-Smart' })}${pctOf(T.ocr, T.tb)}${pctOf(T.pro, T.tb)}${pctOf(T.man, T.tb)}${ck(T.rdf, { st: 'defective', mt: 'Non-Smart', dt: 'RDF' })}${ck(T.cdf, { st: 'defective', mt: 'Non-Smart', dt: 'CDF' })}${pctOf(T.rdf + T.cdf, T.n)}</tr></tbody></table>`,
        `Non-smart bills of this month's billed report, by the meter reader's login ID. OCR / Probe / Manual % come from the meter reader report loaded in the Billing Operations App${up ? ' on ' + up : ''}${Object.keys(MRD.mrs).length ? '' : ' — <b>not loaded yet, so these columns and the names are blank</b>'}; they are the reader's overall figures, not day-wise.`)
      + mrTargetCards()
      + card('Meter Reader — Daily Billed', dateMatrix(mrsG, dates, ['MR ID', 'Name'], agCells, agSpec), 'Bills made on each bill date, newest date first.')
      + card('Meter Reader — Daily RDF / CDF', defG.length ? defTable : '<div class="empty">No RDF / CDF bills</div>', 'Only dates and meter readers having RDF or CDF bills are shown.');
  }

  async function viewSubwise() {
    const rows = cube(); const dates = datesOf(rows); const known = KNOWN();
    const subsG = groupCube(rows, (r) => r.s);
    const names = subsG.map((g) => g.key);
    if (S.sub === undefined || (S.sub && !names.includes(S.sub))) S.sub = names.find((n) => known.has(n)) || names[0] || '';
    const subSpec = (g) => ({ st: 'billed', mt: 'Non-Smart', dim: 'substation', val: g.key });
    const one = (sname) => { const rs = rows.filter((r) => r.s === sname); const g = groupCube(rs, (r) => r.ag); const base = { dim: 'substation', val: sname };
      return card(`${shortSub(sname)} — Meter Reader Daily Billing`, dateMatrix(g, datesOf(rs), ['MR ID', 'Name'], agCells, (x) => ({ ...agSpec(x), ...base }), { defects: 1, defSpec: (x) => ({ ...agDef(x), ...base }), totSpec: { st: 'billed', mt: 'Non-Smart', ...base }, totDef: { st: 'defective', mt: 'Non-Smart', ...base } })); };
    $('view').innerHTML = tabTools('Substation-Wise')
      + card('Substation-Wise Daily Billing (Non-Smart)', dateMatrix(subsG, dates, ['Substation'], (g) => `<td>${esc(g.key)}</td>`, subSpec, { defects: 1, defSpec: (g) => ({ st: 'defective', mt: 'Non-Smart', dim: 'substation', val: g.key }) }), 'Non-smart bills made on each bill date, newest date first.')
      + `<div class="card dl"><label style="font-weight:600">Meter readers billing in substation</label><select id="subsel" style="margin-top:6px"><option value="">All substations (one report each)</option>${names.map((n) => `<option value="${esc(n)}" ${S.sub === n ? 'selected' : ''}>${esc(n)}</option>`).join('')}</select></div>`
      + (S.sub ? one(S.sub) : names.map(one).join(''))
      + subRequirementCard();
  }

  // ------------------------------------------------------------ FIELD ATR (kept in the Google Sheet behind the ATR link)
  const ATR = { map: {}, at: 0, seeded: false };
  const akOf = (r) => (r.now ? (r.now === 'UNBILLED' ? 'unbilled' : 'defective') : r._kind ? (r._kind === 'UNBILLED' ? 'unbilled' : 'defective') : r.k ? r.k : r.mo !== undefined && r.isd === undefined ? 'unbilled' : 'defective');
  const atrOf = (r) => ATR.map[r.a + '|' + akOf(r)];
  const atrText = (r) => { const x = atrOf(r); return x ? `${x.atr}${x.rem ? ' - ' + x.rem : ''} (${x.by || '—'}, ${dm(String(x.ts).slice(0, 10))})` : ''; };
  const atrPut = (k, atr, rem, by, ts, ph, x = {}) => { if (!k.endsWith('|anom') && !/\|pd/.test(k) && String(ts).slice(0, 7) < REP.reportDate.slice(0, 7)) return; const o = ATR.map[k]; if (!o || String(ts) >= String(o.ts)) ATR.map[k] = { atr, rem, by, ts: String(ts), ph: ph || '', mno: x.mno || '', kwh: x.kwh ?? '', md: x.md ?? '', vd: x.vd || '', uid: x.uid || '', exp: x.exp ?? '', net: x.net ?? '', smn: x.smn || '' }; };
  async function atrRefresh(force) {
    if (!ATR.seeded) { ATR.seeded = true; for (const [k, atr, rem, by, ts, ph, mno, kwh, md, vd, uid, exp, smn, net] of MRD.atrSnap || []) atrPut(k, atr, rem, by, ts, ph, { mno, kwh, md, vd, uid, exp, smn, net }); }
    if (!MRD.atr || (!force && Date.now() - ATR.at < 60000)) return;
    try {
      const ctl = new AbortController(); const tm = setTimeout(() => ctl.abort(), 6000);
      const r = await fetch(`${MRD.atr.url}?action=list&key=${encodeURIComponent(MRD.atr.key)}`, { signal: ctl.signal }); clearTimeout(tm);
      const j = await r.json();
      if (j.ok) { for (const x of j.rows || []) atrPut(String(x.acct).replace(/^0+/, '') + '|' + x.kind, x.atr || '', x.remark || '', x.by || '', x.ts || '', x.photo || '', { mno: x.mno, kwh: x.kwh, md: x.md, vd: x.video, uid: x.uid, exp: x.exp, smn: x.smn, net: x.net }); ATR.at = Date.now(); }
    } catch (e) { /* offline or slow: keep what we have */ }
  }
  // a photo is shrunk on the phone (long side 1280 px, JPEG) before it is sent, so it uploads quickly on mobile data
  let SIR_ADDED = false;
  async function shrinkPhoto(file, maxPx = 1280, q = 0.7) {
    const url = URL.createObjectURL(file);
    try {
      const img = await new Promise((res, rej) => { const im = new Image(); im.onload = () => res(im); im.onerror = () => rej(new Error('not a photo')); im.src = url; });
      const k = Math.min(1, maxPx / Math.max(img.width, img.height)); const c = document.createElement('canvas'); c.width = Math.round(img.width * k); c.height = Math.round(img.height * k);
      c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
      return c.toDataURL('image/jpeg', q).split(',')[1];
    } finally { URL.revokeObjectURL(url); }
  }
  // every save carries the token of this login, so the Google script knows who saved it
  async function atrSave(acct, kind, atr, remark, photo, extra = {}) {
    const by = (USER && USER.name) || ME.name || ROLE_NAME[ROLE] || ROLE;
    const photos = extra.photos || (photo ? [photo] : []);
    const row = { acct, kind, atr, remark, by, photos, mno: extra.mno || '', kwh: extra.kwh ?? '', md: extra.md ?? '', exp: extra.exp ?? '', net: extra.net ?? '', smn: extra.smn || '', video: extra.video || null };
    let r;
    try { r = await fetch(MRD.atr.url, { method: 'POST', headers: { 'Content-Type': 'text/plain;charset=utf-8' }, body: JSON.stringify({ key: MRD.atr.key, role: ROLE, uid: USER ? USER.key : '', tok: TOK, rows: [row] }) }); }
    catch (e) { throw new Error('No answer from the Google ATR script — check the internet. If the internet is fine, the office must set the script to "Who has access: Anyone".'); }
    const text = await r.text(); let j;
    try { j = JSON.parse(text); }
    catch (e) {
      const plain = text.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
      if (/authori[sz]|permission|sign in|login/i.test(plain)) throw new Error('The Google ATR script needs the office to allow access (Authorize / "Who has access: Anyone").');
      throw new Error('The Google ATR script gave an error: ' + plain.slice(0, 140));
    }
    if (!j.ok) throw new Error(j.error === 'bad key' ? 'The Google ATR script is not the latest one — the office must run Set ATR Link.bat.' : j.error || 'not saved');
    const old = ATR.map[acct + '|' + kind];
    ATR.map[acct + '|' + kind] = { atr, rem: remark, by, ts: new Date().toISOString(), ph: (j.photos && j.photos[0]) || (photos.length ? '' : (old && old.ph) || ''), mno: row.mno, kwh: row.kwh, md: row.md, exp: row.exp, net: row.net, smn: row.smn, vd: j.video || '', uid: USER ? USER.key : '' };
    return j;
  }

  // ------------------------------------------------------------ WHO IS USING THIS PHONE ("My work")
  let ME = {}; try { ME = JSON.parse(localStorage.getItem('bwt-me') || '{}') || {}; } catch (e) { ME = {}; }
  const saveMe = () => { try { localStorage.setItem('bwt-me', JSON.stringify(ME)); } catch (e) { /* private mode */ } };
  const meSpec = () => (ME.type === 'je' ? { je: ME.name } : ME.type === 'clerk' ? { clerk: ME.name } : {});
  // priority of an unbilled case: bigger load, longer unbilled, bigger dues first (max 100)
  function prio(r) {
    const l = +r.l || 0, mo = r.mo === '' || r.mo === undefined ? null : +r.mo, o = +r.o || 0;
    const lp = l > 50 ? 40 : l >= 10 ? 30 : l >= 5 ? 20 : l >= 2 ? 8 : 4;
    const mp = mo === null ? 10 : mo >= 12 ? 30 : mo >= 6 ? 25 : mo >= 3 ? 18 : mo >= 2 ? 12 : mo >= 1 ? 6 : 0;
    const op = o >= 100000 ? 30 : o >= 25000 ? 22 : o >= 5000 ? 12 : o > 0 ? 4 : 0;
    return lp + mp + op;
  }
  function mrStats() {
    const rows = cube(); const g = groupCube(rows, (r) => r.ag); const dates = datesOf(rows).filter((d) => d); const latest = dates[0] || REP.reportDate;
    const rd = new Date(REP.reportDate); const dim = new Date(rd.getFullYear(), rd.getMonth() + 1, 0).getDate(); const elapsed = Math.max(1, +latest.slice(8, 10)); const left = Math.max(0, dim - elapsed);
    const list = g.filter((x) => x.key).map((x) => { const days = Object.keys(x.by).filter((d) => d && x.by[d].n).length; const target = (MRD.targets || {})[x.key] || 0;
      return { key: x.key, name: mrName(x.key), n: x.n, rdf: x.rdf, cdf: x.cdf, by: x.by, days, avg: days ? x.n / days : 0, day: (x.by[latest] || {}).n || 0, target, ach: target ? x.n / target * 100 : null, proj: Math.round(x.n / elapsed * dim), req: target && left ? Math.max(0, Math.ceil((target - x.n) / left)) : null }; });
    list.slice().sort((a, b) => b.avg - a.avg).forEach((x, i) => { x.rank = i + 1; });
    return { list, dates, latest, dim, elapsed, left };
  }
  const numTd = (v, d = 0) => `<td>${v === null || v === undefined ? '—' : N(v, d)}</td>`;
  function mrTargetCards() {
    const st = mrStats(); const L = st.list.slice().sort((a, b) => a.rank - b.rank);
    const row = (x) => `<tr><td>${x.rank}</td><td>${esc(x.key)}</td><td style="text-align:left">${esc(x.name)}</td>${ck(x.n, { st: 'billed', mt: 'Non-Smart', agent: x.key })}<td>${x.days}</td>${numTd(x.avg, 1)}${numTd(x.target || null)}<td class="${x.ach === null ? '' : x.ach >= 100 ? 'good' : x.ach >= 70 ? '' : 'bad'}">${x.ach === null ? '—' : x.ach.toFixed(0) + '%'}</td>${numTd(x.proj)}${numTd(x.req)}</tr>`;
    const head = '<thead><tr><th>Rank</th><th>MR ID</th><th>Name</th><th class="ga">Billed</th><th>Days worked</th><th>Avg / day</th><th class="gn">Monthly target</th><th class="gn">Achieved %</th><th class="gs">Projected month end</th><th class="gs">Required / day</th></tr></thead>';
    const hasT = Object.keys(MRD.targets || {}).length;
    return card('Meter Reader — Target, Projection & Ranking', `<table class="t">${head}<tbody>${L.map(row).join('')}</tbody></table>`, `Rank is by average bills per working day. Projection = bills so far ÷ ${st.elapsed} days × ${st.dim} days. ${hasT ? '' : '<b>No targets entered yet</b> — type each reader\'s monthly target in the MR TARGET sheet of Work Assignment.xlsx on the office PC.'}`)
      + card('Bottom 10 Meter Readers (average bills per working day)', `<table class="t">${head}<tbody>${L.slice(-10).reverse().map(row).join('')}</tbody></table>`);
  }
  function subRequirementCard() {
    if (!can('rep')) return '';
    const st = mrStats(); const known = KNOWN(); const rows = (rep('company/substation-nonsmart') || []).filter((r) => known.has(r.substation));
    const T = { total: 0, billed: 0, unbilled: 0 };
    const line = (r, cls, lab, sp) => { const avg = r.billed / st.elapsed; const proj = r.total ? Math.min(100, (r.billed + avg * st.left) / r.total * 100) : 0;
      return `<tr class="${cls}"><td style="text-align:left">${esc(lab)}</td><td>${N(r.total)}</td>${ck(r.billed, { st: 'billed', mt: 'Non-Smart', ...sp })}${ck(r.unbilled, { st: 'unbilled', mt: 'Non-Smart', ...sp })}${pc(r.total ? r.billed / r.total * 100 : 0)}${numTd(avg, 0)}<td>${st.left}</td>${numTd(st.left ? Math.ceil(r.unbilled / st.left) : r.unbilled)}${pc(proj)}</tr>`; };
    rows.forEach((r) => { T.total += r.total; T.billed += r.billed; T.unbilled += r.unbilled; });
    return card('Substation — Billing Progress & Daily Requirement (Non-Smart)', `<table class="t"><thead><tr><th>Substation</th><th>Total</th><th>Billed</th><th>Unbilled</th><th>Billed %</th><th class="gs">Avg billed / day</th><th class="gn">Days left</th><th class="gn">Required / day</th><th class="ga">Projected % at month end</th></tr></thead><tbody>
      ${rows.map((r) => line(r, '', r.substation, { dim: 'substation', val: r.substation })).join('')}${line(T, 'tot', 'Grand Total', { ks: 1 })}</tbody></table>`, `Required / day = unbilled ÷ days left in the month. Projection assumes billing continues at the average of the first ${st.elapsed} days.`);
  }
  function movementCard(extra = {}, title = '') {
    const mv = rep('x/movement'); if (!mv || !can('rep')) return '';
    const J = MRD.je || {}; let rows = mv.rows; if (extra.je) rows = rows.filter((r) => (J[r.substation] || 'No JE') === extra.je);
    const T = { prevUnb: 0, cleared: 0, added: 0, nowUnb: 0, newDef: 0 }; rows.forEach((r) => { for (const k in T) T[k] += r[k]; });
    const line = (r, cls, lab, sp) => `<tr class="${cls}"><td style="text-align:left">${esc(lab)}</td><td>${N(r.prevUnb)}</td>${ck(r.cleared, { st: 'cleared', ...sp })}${ck(r.added, { st: 'unbilled', nw: 1, ...sp })}${ck(r.nowUnb, { st: 'unbilled', ...sp })}${ck(r.newDef, { st: 'defective', nw: 1, ...sp })}</tr>`;
    return card(title || `What Changed Since ${ddmmyyyy(mv.prev)}`, `<table class="t"><thead><tr><th>Substation</th><th>Unbilled on ${dm(mv.prev)}</th><th class="ga">Cleared</th><th class="gn">Newly unbilled</th><th>Unbilled now</th><th class="gn">New defective bills</th></tr></thead><tbody>
      ${rows.map((r) => line(r, '', r.substation, { dim: 'substation', val: r.substation })).join('')}${line(T, 'tot', 'Grand Total', extra.je ? { je: extra.je } : {})}</tbody></table>`, 'Cleared = was unbilled in the earlier report and is not in today\'s unbilled list.');
  }

  async function viewMy() {
    const types = ROLE === 'admin' ? [['je', 'JE'], ['clerk', 'Billing clerk'], ['mr', 'Meter reader']] : ROLE === 'je' ? [['je', 'JE']] : ROLE === 'clerk' ? [['clerk', 'Billing clerk']] : [['mr', 'Meter reader']];
    if (!USER && !types.some((t) => t[0] === ME.type)) { ME = { type: types[0][0], name: '' }; }
    const unb = (await getRows('unbilled')).filter((r) => !S.div || r.d === S.div); const iss = (await getRows('issues')).filter((r) => +r.isd && (!S.div || r.d === S.div));
    await atrRefresh();
    const names = ME.type === 'je' ? [...new Set(Object.values(MRD.je || {}))].sort() : ME.type === 'clerk' ? [...new Set(unb.map((r) => r.cl).concat(iss.map((r) => r.cl)))].filter(Boolean).sort() : Object.keys(MRD.mrs).concat(cube().map((r) => r.ag)).filter((v, i, a) => v && a.indexOf(v) === i).sort();
    if (!USER && ME.name && !names.includes(ME.name)) ME.name = '';
    const pick = USER ? '' : `<div class="card dl"><label style="font-weight:600">${ROLE === 'admin' ? 'See the work of' : 'Who are you?'}</label><div class="row" style="margin-top:6px">${types.length > 1 ? `<select id="metype">${types.map(([k, l]) => `<option value="${k}" ${ME.type === k ? 'selected' : ''}>${l}</option>`).join('')}</select>` : ''}
      <select id="mename" class="grow"><option value="">Choose ${types.find((t) => t[0] === ME.type)[1]}…</option>${names.map((n) => `<option value="${esc(n)}" ${ME.name === n ? 'selected' : ''}>${esc(n)}${ME.type === 'mr' && mrName(n) ? ' — ' + esc(mrName(n)) : ''}</option>`).join('')}</select></div><p class="muted" style="margin:6px 0 0">This phone remembers the choice. Lists and ATR entries will carry this name.</p></div>`;
    if (!ME.name) { $('view').innerHTML = pick + '<div class="empty">Choose a name to see the work.</div>'; return; }
    if (ME.type === 'mr') {
      const st = mrStats(); const x = st.list.find((m) => m.key === ME.name);
      if (!x) { $('view').innerHTML = pick + '<div class="empty">No non-smart bills by this meter reader in this month\'s report.</div>'; return; }
      let run = 0; const days = st.dates.slice().reverse().map((d) => { const b = x.by[d] || { n: 0, rdf: 0, cdf: 0 }; run += b.n; return { d, ...b, run }; }).reverse();
      const kv = (k, v) => `<tr><td style="text-align:left">${k}</td>${v}</tr>`;
      $('view').innerHTML = pick + tabTools('My Work')
        + card(`My Billing — ${x.key} ${x.name}`, `<table class="t"><thead><tr><th>Item</th><th>Value</th></tr></thead><tbody>
          ${kv('Billed on ' + dm(st.latest), ck(x.day, { st: 'billed', mt: 'Non-Smart', agent: x.key, bd: st.latest }))}${kv('Progressive total', ck(x.n, { st: 'billed', mt: 'Non-Smart', agent: x.key }))}${kv('Days worked', `<td>${x.days}</td>`)}${kv('Average per working day', numTd(x.avg, 1))}
          ${kv('Monthly target', numTd(x.target || null))}${kv('Achieved', `<td>${x.ach === null ? '—' : x.ach.toFixed(0) + '%'}</td>`)}${kv('Projected month end', numTd(x.proj))}${kv('Required per day to meet target', numTd(x.req))}${kv('Rank (of ' + st.list.length + ')', `<td>${x.rank}</td>`)}
          ${kv('RDF bills', ck(x.rdf, { st: 'defective', mt: 'Non-Smart', agent: x.key, dt: 'RDF' }))}${kv('CDF bills', ck(x.cdf, { st: 'defective', mt: 'Non-Smart', agent: x.key, dt: 'CDF' }))}</tbody></table>`)
        + card(`My Daily Billing — ${x.key}`, `<table class="t"><thead><tr><th>Bill date</th><th>Billed</th><th>Progressive</th><th class="gn">RDF</th><th class="gn">CDF</th></tr></thead><tbody>${days.map((d) => `<tr><td>${ddmmyyyy(d.d)}</td>${ck(d.n, { st: 'billed', mt: 'Non-Smart', agent: x.key, bd: d.d })}<td>${N(d.run)}</td>${ck(d.rdf, { st: 'defective', mt: 'Non-Smart', agent: x.key, dt: 'RDF', bd: d.d })}${ck(d.cdf, { st: 'defective', mt: 'Non-Smart', agent: x.key, dt: 'CDF', bd: d.d })}</tr>`).join('')}</tbody></table>`);
      return;
    }
    const sp = meSpec(); const mine = (r) => (ME.type === 'je' ? (r.je || 'No JE') === ME.name : r.cl === ME.name);
    const u = unb.filter(mine), d = iss.filter(mine); const uA = u.filter((r) => atrOf(r)).length; const dPend = d.filter((r) => r.rv !== 'Resolved');
    const done = (await getRows('atrdone')).filter((r) => (!S.div || r.d === S.div) && mine(r));
    const clr = can('rep') && rep('x/movement') ? (await getRows('cleared')).filter((r) => (!S.div || r.d === S.div) && mine(r)).length : null;
    const kv = (k, v) => `<tr><td style="text-align:left">${k}</td>${v}</tr>`;
    const top = u.filter((r) => !atrOf(r)).map((r) => ({ r, p: prio(r) })).sort((a, b) => b.p - a.p).slice(0, 10);
    $('view').innerHTML = pick + tabTools('My Work')
      + card(`My Work — ${ME.name}`, `<table class="t"><thead><tr><th>Item</th><th>Consumers</th></tr></thead><tbody>
        ${kv('Unbilled — non-smart', ck(u.filter((r) => r.ty !== 'Smart').length, { st: 'unbilled', mt: 'Non-Smart', ...sp }))}${kv('Unbilled — smart', ck(u.filter((r) => r.ty === 'Smart').length, { st: 'unbilled', mt: 'Smart', ...sp }))}
        ${kv('Unbilled — ATR not given yet', ck(u.length - uA, { st: 'unbilled', atr: 'none', ...sp }))}${kv('Unbilled — ATR given, still unbilled', ck(uA, { st: 'unbilled', atr: 'given', ...sp }))}
        ${kv('Billed / corrected after my ATR', ck(done.length, { st: 'atrdone', ...sp }))}${kv('Defective bills pending', ck(dPend.length, { st: 'defective', pend: 1, ...sp }))}
        ${kv('Defective bills pending — ATR not given', ck(dPend.filter((r) => !atrOf(r)).length, { st: 'defective', pend: 1, atr: 'none', ...sp }))}
        ${clr === null ? '' : kv('Cleared since ' + dm(rep('x/movement').prev), ck(clr, { st: 'cleared', ...sp })) + kv('Newly unbilled since ' + dm(rep('x/movement').prev), ck(u.filter((r) => +r.nw).length, { st: 'unbilled', nw: 1, ...sp }))}</tbody></table>`, MRD.atr ? '' : 'ATR entry from the phone is not switched on yet (office PC: Set ATR Link.bat).')
      + card(`Top Priority Unbilled Cases — ${ME.name}`, `<div class="row" style="margin-bottom:8px">${[25, 50, 100].map((n) => `<button class="btn sm primary" data-top="${n}">Open top ${n} list</button>`).join('')}</div><table class="t"><thead><tr><th>Priority</th><th>Acct ID</th><th>Name</th><th>Substation</th><th>Category</th><th>Load (KW)</th><th>Months unbilled</th><th>Outstanding</th></tr></thead><tbody>
        ${top.map(({ r, p }) => `<tr><td>${p}</td><td>${esc(r.a)}</td><td style="text-align:left">${esc(r.n)}</td><td style="text-align:left">${esc(shortSub(r.s))}</td><td>${esc(r.t)}</td><td>${esc(r.l)}</td><td>${esc(r.mo)}</td><td>${r.o === '' || r.o === undefined ? '—' : N(r.o)}</td></tr>`).join('')}</tbody></table>`, 'Priority (out of 100) = load + months unbilled + outstanding dues. Cases that already have an ATR this month are left out.')
      + (ME.type === 'je' ? movementCard({ je: ME.name }, `What Changed Since ${rep('x/movement') ? ddmmyyyy(rep('x/movement').prev) : ''} — ${ME.name}`) : '');
  }

  async function viewATR() {
    const unb = (await getRows('unbilled')).filter((r) => !S.div || r.d === S.div); const iss = (await getRows('issues')).filter((r) => +r.isd && r.rv !== 'Resolved' && (!S.div || r.d === S.div));
    const done = (await getRows('atrdone')).filter((r) => !S.div || r.d === S.div);
    await atrRefresh(true);
    const old = (r) => { const x = atrOf(r); return x && (Date.now() - new Date(x.ts).getTime()) > 3 * 86400000; };
    const grp = (rows, keyOf) => { const g = {}; for (const r of rows) { const k = keyOf(r); const o = (g[k] = g[k] || { key: k, n: 0, a: 0, old: 0 }); o.n++; if (atrOf(r)) o.a++; if (old(r)) o.old++; } return g; };
    const J = grp(unb, (r) => r.je || 'No JE'), C = grp(iss, (r) => r.cl || 'Unassigned'); const dj = {}, dc = {};
    for (const r of done) { if (r.k === 'unbilled') dj[r.je || 'No JE'] = (dj[r.je || 'No JE'] || 0) + 1; else dc[r.cl || 'Unassigned'] = (dc[r.cl || 'Unassigned'] || 0) + 1; }
    const tot = (G, dn) => Object.values(G).reduce((t, o) => ({ n: t.n + o.n, a: t.a + o.a, old: t.old + o.old, dn: t.dn + (dn[o.key] || 0) }), { n: 0, a: 0, old: 0, dn: 0 });
    const tj = tot(J, dj), tc = tot(C, dc);
    const reasons = {}; for (const r of unb) { const x = atrOf(r); if (x) (reasons[x.atr] = reasons[x.atr] || { u: 0, d: 0 }).u++; } for (const r of iss) { const x = atrOf(r); if (x) (reasons[x.atr] = reasons[x.atr] || { u: 0, d: 0 }).d++; }
    const rcHtml = await rcCards();
    $('view').innerHTML = tabTools('ATR Progress') + rcHtml
      + (MRD.atr ? '' : '<div class="card dl"><b>ATR entry from the phone is not switched on yet.</b><p class="muted" style="margin:6px 0 0">On the office PC run <b>Set ATR Link.bat</b> once and follow its steps. Until then all cases show as "ATR not given".</p></div>')
      + card('Unbilled Cases — ATR Progress (JE-Wise)', `<table class="t"><thead><tr><th>JE</th><th>Unbilled</th><th class="ga">ATR given</th><th class="gn">ATR not given</th><th class="gn">ATR 3+ days old, still unbilled</th><th class="gs">Billed after ATR</th></tr></thead><tbody>
        ${Object.values(J).sort((a, b) => a.key.localeCompare(b.key)).map((o) => `<tr><td style="text-align:left">${esc(o.key)}</td>${ck(o.n, { st: 'unbilled', je: o.key })}${ck(o.a, { st: 'unbilled', je: o.key, atr: 'given' })}${ck(o.n - o.a, { st: 'unbilled', je: o.key, atr: 'none' })}${ck(o.old, { st: 'unbilled', je: o.key, atr: 'given', old: 3 })}${ck(dj[o.key] || 0, { st: 'atrdone', k: 'unbilled', je: o.key })}</tr>`).join('')}
        <tr class="tot"><td>Grand Total</td>${ck(tj.n, { st: 'unbilled' })}${ck(tj.a, { st: 'unbilled', atr: 'given' })}${ck(tj.n - tj.a, { st: 'unbilled', atr: 'none' })}${ck(tj.old, { st: 'unbilled', atr: 'given', old: 3 })}${ck(done.filter((r) => r.k === 'unbilled').length, { st: 'atrdone', k: 'unbilled' })}</tr></tbody></table>`, 'ATR counts are of this bill month. "Billed after ATR" is checked against the billed report — an ATR alone does not count as done.')
      + card('Defective Bills Pending — ATR Progress (Clerk-Wise)', `<table class="t"><thead><tr><th>Billing Clerk</th><th>Pending</th><th class="ga">ATR given</th><th class="gn">ATR not given</th><th class="gs">Corrected after ATR</th></tr></thead><tbody>
        ${Object.values(C).sort((a, b) => b.n - a.n).map((o) => `<tr><td style="text-align:left">${esc(o.key)}</td>${ck(o.n, { st: 'defective', pend: 1, clerk: o.key })}${ck(o.a, { st: 'defective', pend: 1, clerk: o.key, atr: 'given' })}${ck(o.n - o.a, { st: 'defective', pend: 1, clerk: o.key, atr: 'none' })}${ck(dc[o.key] || 0, { st: 'atrdone', k: 'defective', clerk: o.key })}</tr>`).join('')}
        <tr class="tot"><td>Grand Total</td>${ck(tc.n, { st: 'defective', pend: 1 })}${ck(tc.a, { st: 'defective', pend: 1, atr: 'given' })}${ck(tc.n - tc.a, { st: 'defective', pend: 1, atr: 'none' })}${ck(done.filter((r) => r.k === 'defective').length, { st: 'atrdone', k: 'defective' })}</tr></tbody></table>`)
      + card('ATR Reason-Wise (cases still pending)', Object.keys(reasons).length ? `<table class="t"><thead><tr><th>ATR</th><th>Unbilled cases</th><th>Defective bills</th></tr></thead><tbody>${Object.entries(reasons).sort((a, b) => b[1].u + b[1].d - a[1].u - a[1].d).map(([k, v]) => `<tr><td style="text-align:left">${esc(k)}</td>${ck(v.u, { st: 'unbilled', atrv: k })}${ck(v.d, { st: 'defective', pend: 1, atrv: k })}</tr>`).join('')}</tbody></table>` : '<div class="empty">No ATR entered this month yet</div>');
  }

  async function viewRepeat() {
    const R2 = rep('x/repeat') || { months: [], byRun: [], bySub: [], byMR: [] }; const J = MRD.je || {};
    const NOW = ['UNBILLED', 'PROV', 'IDF', 'RDF', 'CDF']; const sum = (o) => NOW.reduce((t, k) => t + (o[k] || 0), 0);
    const T = {}; NOW.forEach((k) => { T[k] = R2.byRun.reduce((t, o) => t + o[k], 0); });
    const mn = (ym) => new Date(ym + '-01').toLocaleDateString('en-IN', { month: 'short', year: '2-digit' });
    $('view').innerHTML = tabTools('Repeat Cases')
      + card('Repeat Cases — Months Running', `<table class="t"><thead><tr><th>Months running (incl. this month)</th><th class="gn">Unbilled now</th><th>PROV billed</th><th>IDF</th><th>RDF</th><th>CDF</th><th class="ga">Total</th></tr></thead><tbody>
        ${R2.byRun.map((o) => `<tr><td>${o.run}</td>${NOW.map((k) => ck(o[k], { st: 'repeat', run: o.run, now: k })).join('')}${ck(sum(o), { st: 'repeat', run: o.run })}</tr>`).join('')}
        <tr class="tot"><td>Grand Total</td>${NOW.map((k) => ck(T[k], { st: 'repeat', now: k })).join('')}${ck(sum(T), { st: 'repeat' })}</tr></tbody></table>`,
        `Consumers not billed properly this month AND in the month(s) just before, without a break. History used: ${R2.months.map(mn).join(', ') || 'none loaded'}. In the list, U = unbilled, P = provisional, D = defective (IDF / RDF / ASS / CEIL). LMV-5 is left out (quarterly billing). These need a meter change or other permanent action, not one more visit.`)
      + card('Repeat Cases — Substation-Wise', `<table class="t"><thead><tr><th>Substation</th><th>JE</th><th>2 months</th><th>3 months</th><th class="gn">4+ months</th><th class="ga">Total</th></tr></thead><tbody>
        ${R2.bySub.map((o) => `<tr><td style="text-align:left">${esc(o.substation)}</td><td style="text-align:left">${esc(J[o.substation] || '')}</td>${ck(o.m2, { st: 'repeat', run: '2', dim: 'substation', val: o.substation })}${ck(o.m3, { st: 'repeat', run: '3', dim: 'substation', val: o.substation })}${ck(o.m4, { st: 'repeat', run: '4+', dim: 'substation', val: o.substation })}${ck(o.m2 + o.m3 + o.m4, { st: 'repeat', dim: 'substation', val: o.substation })}</tr>`).join('')}
        <tr class="tot"><td colspan="2">Grand Total</td>${ck(R2.bySub.reduce((t, o) => t + o.m2, 0), { st: 'repeat', run: '2' })}${ck(R2.bySub.reduce((t, o) => t + o.m3, 0), { st: 'repeat', run: '3' })}${ck(R2.bySub.reduce((t, o) => t + o.m4, 0), { st: 'repeat', run: '4+' })}${ck(R2.bySub.reduce((t, o) => t + o.m2 + o.m3 + o.m4, 0), { st: 'repeat' })}</tr></tbody></table>`)
      + card('Meter Readers — Repeat Defective Bills', R2.byMR.length ? `<table class="t"><thead><tr><th>MR ID</th><th>Name</th><th>PROV</th><th>IDF</th><th>RDF</th><th>CDF</th><th class="ga">Total</th></tr></thead><tbody>
        ${R2.byMR.map((o) => `<tr><td>${esc(o.agent)}</td><td style="text-align:left">${esc(o.name || mrName(o.agent))}</td>${['PROV', 'IDF', 'RDF', 'CDF'].map((k) => ck(o[k], { st: 'repeat', agent: o.agent, now: k })).join('')}${ck(o.PROV + o.IDF + o.RDF + o.CDF, { st: 'repeat', agent: o.agent, notu: 1 })}</tr>`).join('')}</tbody></table>` : '<div class="empty">None</div>', 'Bills made this month as PROV / IDF / RDF / CDF on consumers who were also not billed properly last month.');
  }

  // ------------------------------------------------------------ RDF / CDF WORKFLOW (clerk bill ATR + meter reader report + JE/TG2 verified report)
  const BILL_ATR = ['Bill revised', 'Bill OK – no revision needed', 'Meter defective', 'Site report required', '5M required'];
  const BILL_LBL = { 'Site report required': 'Entry wrong / recheck – send back to MR + JE/TG2', 'Bill OK – no revision needed': 'Bill OK – no revision needed' };
  const isOK = (b) => !!b && /^Bill OK/.test(b.atr || '');
  const SITE_FIND = ['Reading taken – meter OK', 'Meter defective', 'Meter change not fed', 'Wrong meter no. in system', 'Meter not found / not approachable', 'House locked', 'Other'];
  const isRC = (r) => +r.jr === 1 || (+r.isd && /\b(RDF|CDF)\b/.test(String(r.df || '').toUpperCase()));
  const rcDefs = (r) => (+r.jr === 1 ? [({ 'MR REPORT': 'MR report', 'SUPERVISOR REPORT': 'Supervisor report' })[r.df] || 'JE/TG2 report'] : String(r.df || '').toUpperCase().split(',').map((x) => x.trim()).filter((x) => x === 'RDF' || x === 'CDF'));
  const curYM = () => String((REP && REP.reportDate) || MRD.reportDate || '').slice(0, 7);
  const caseM = (r) => (r._carry ? (MRD.carryM || '') : r._find ? curYM() : r.bd ? String(r.bd).slice(0, 7) : curYM());
  const atrOk = (r, k) => { const x = ATR.map[r.a + '|' + k]; return x && String(x.ts || '').slice(0, 7) >= caseM(r) ? x : undefined; };
  const MON3 = (ym) => (ym ? ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC'][+String(ym).slice(5, 7) - 1] || '' : '');
  const later = (x, y) => (x && y ? (String(y.ts) > String(x.ts) ? y : x) : x || y);
  const umrOf = (r) => later(atrOk(r, 'umr'), atrOk(r, 'usr')), ujrOf = (r) => atrOk(r, 'ujr');
  const NEWM_RE = /SMART METER INSTALLED|METER CHANGE NOT FED/i;
  const UB_REASONS = ['METER OK', 'TDC', 'PD', 'NOT TRACEABLE', 'METER DEFECTIVE', 'HOUSE LOCK', 'MACHINE ERROR', 'METER CHANGE NOT FED', 'SMART METER INSTALLED', 'THREE PHASE METER', 'OTHER'];
  const billOf = (r) => atrOk(r, 'dbill'), jeOf = (r) => atrOk(r, 'dsite'), mrOf = (r) => later(atrOk(r, 'dmr'), atrOk(r, 'dsr'));
  const siteOf = (r) => jeOf(r) || mrOf(r);
  const defFind = (x) => !!x && /^Meter (defective|burnt)/.test(x.atr || '');
  const meterDef = (r) => ((billOf(r) || {}).atr === 'Meter defective') || defFind(jeOf(r)) || defFind(mrOf(r));
  // MR and JE readings differ by more than 5 % or 50 units
  const mismatch = (r) => { const a = mrOf(r), b = jeOf(r); if (!a || !b || a.kwh === '' || b.kwh === '' || a.kwh == null || b.kwh == null) return false; const x = +a.kwh, y = +b.kwh; if (isNaN(x) || isNaN(y)) return false; return Math.abs(x - y) > Math.max(50, 0.05 * Math.max(x, y)); };
  const siteStat = (r) => (mismatch(r) ? "Readings don't match" : jeOf(r) ? 'JE / TG2 verified' : mrOf(r) ? 'MR report only' : (billOf(r) || {}).atr === 'Site report required' ? 'Requested' : 'No site report');
  const billStat = (r) => (billOf(r) ? billOf(r).atr : 'No clerk ATR');
  // one queue per bill, in the order the work moves
  const rcStat = (r) => (r.rv === 'Resolved' && !repWaits(r) ? 'Corrected' : isOK(billOf(r)) && newer(billOf(r), rcRep(r)) ? 'Bill OK' : (billOf(r) || {}).atr === 'Bill revised' ? 'Revised' : meterDef(r) || (billOf(r) || {}).atr === '5M required' ? 'Meter defective / 5M' : siteOf(r) ? 'Ready to revise' : (billOf(r) || {}).atr === 'Site report required' ? 'Waiting for site' : 'To do');
  const RC_ORDER = ['To do', 'Ready to revise', 'Waiting for site', 'Meter defective / 5M', 'Revised', 'Corrected'];
  const ageD = (r) => (r.bd ? Math.max(0, Math.round((new Date(REP.reportDate) - new Date(String(r.bd).slice(0, 10))) / 86400000)) : null);
  const ageCls = (d) => (d === null ? '' : d > 7 ? 'red' : d > 3 ? 'amber' : '');
  const subIn = (list, s2) => { const k = (x) => String(x || '').toUpperCase().replace(/_[A-Z0-9]+$/, '').replace(/[^A-Z0-9]/g, ''); return list.some((x) => k(x) === k(s2)); };
  const nameKey = (x) => String(x || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  const mrLabel = (r) => (r.ag ? `${r.mrn || mrName(r.ag) || ''}`.trim() || r.ag : 'No MR ID');
  async function rcRows() {
    const cur = (await getRows('issues')).filter((r) => isRC(r) && (!S.div || r.d === S.div));
    const car = (await getRows('carry')).filter((r) => r.k === 'D' && isRC(r) && (!S.div || r.d === S.div)); const inCar = new Set(car.map((r) => r.a));
    let jr = []; if (!USER || !['mr', 'sup'].includes(USER.role)) { try { jr = (await getRows('jrep')).filter((r) => !S.div || r.d === S.div); } catch (e) { /* older data / not for this login */ } }
    const inRows = new Set(car.concat(cur).map((r) => r.a));
    const rows = car.concat(cur.filter((r) => !inCar.has(r.a)), jr.filter((r) => !inRows.has(r.a)));
    if (!USER) return rows;
    if (USER.role === 'clerk') return rows.filter((r) => nameKey(r.cl) === nameKey(USER.name));
    if (USER.role === 'je') return rows.filter((r) => nameKey(r.je) === nameKey(USER.name));
    if (USER.role === 'tg2') return USER.subs && USER.subs.length ? rows.filter((r) => subIn(USER.subs, r.s)) : []; // no substations given = nothing (office fills them in the USERS sheet)
    if (USER.role === 'sup') return rows.filter((r) => supOk(r) && r.ty !== 'Smart');
    if (USER.role === 'mr') return rows.filter((r) => r.ty !== 'Smart'); // meter readers work on non-smart meters only; for now all readers see all such bills; later: only bills made on his MR ID (r.ag === USER.mr)
    return rows;
  }
  const RC_GROUPS = { date: 'Bill date', none: 'No grouping', mr: 'Meter reader', sub: 'Substation', je: 'JE', type: 'Meter type', clerk: 'Clerk', q: 'Queue' };
  const rcGroupKey = (g, r) => (g === 'date' ? String(r.bd || '').slice(0, 10) || '~' : g === 'mr' ? (r.ag ? r.ag : '~') : g === 'je' ? r.je || 'No JE' : g === 'sub' ? r.s || 'Unknown' : g === 'type' ? (r.ty === 'Smart' ? 'Smart' : 'Non-smart') : g === 'clerk' ? r.cl || 'Unassigned' : g === 'q' ? rcStat(r) : '');
  const rcGroupLabel = (g, k, rows) => (g === 'date' ? (k === '~' ? 'No bill date' : new Date(k).toLocaleDateString('en-IN', { day: 'numeric', month: 'short' })) : g === 'mr' ? (k === '~' ? 'No MR ID on bill' : `${mrLabel(rows[0])} (${k})`) : k);
  const isPend = (r) => !['Revised', 'Corrected'].includes(rcStat(r));
  // sorting: every sort has a "highest first / lowest first" switch (for names: A–Z / Z–A)
  const siteRank = (r) => (mismatch(r) ? 4 : jeOf(r) ? 3 : mrOf(r) ? 2 : (billOf(r) || {}).atr === 'Site report required' ? 1 : 0);
  const RC_SORTS = {
    ready: ['Site report received first', 'n', (r) => [siteOf(r) ? 1 : 0, +r.l || 0]],
    req: ['Asked by clerk first', 'n', (r) => [(billOf(r) || {}).atr === 'Site report required' && !jeOf(r) ? 1 : 0, jeOf(r) ? 0 : 1, ageD(r) ?? -1]],
    age: ['Age (days pending)', 'n', (r) => [ageD(r) ?? -1]],
    load: ['Load (KW)', 'n', (r) => [+r.l || 0]],
    site: ['Site report status', 'n', (r) => [siteRank(r), ageD(r) ?? -1]],
    mism: ['Reading difference (MR vs JE)', 'n', (r) => [mismatch(r) ? Math.abs((+(mrOf(r) || {}).kwh || 0) - (+(jeOf(r) || {}).kwh || 0)) : -1]],
    name: ['Consumer name', 't', (r) => [String(r.n || '')]],
    mrcnt: ['Meter reader (most bills first)', 'n', (r) => [r.ag ? RCCNT.mr[r.ag] || 0 : -1, String(r.ag || ''), ageD(r) ?? -1]],
    subcnt: ['Substation (most bills first)', 'n', (r) => [RCCNT.sub[r.s || '~'] || 0, String(r.s || ''), ageD(r) ?? -1]],
    mr: ['Meter reader', 't', (r) => [r.ag ? mrLabel(r) : '~']],
    sub: ['Substation', 't', (r) => [String(r.s || '~')]],
    def: ['Defect (RDF / CDF)', 't', (r) => [rcDefs(r).join(',')]],
    type: ['Meter type', 't', (r) => [r.ty === 'Smart' ? 'Smart' : 'Non-smart']],
    clerk: ['Clerk ATR', 't', (r) => [billOf(r) ? billOf(r).atr : '~']],
  };
  const dirLabel = (sk, d) => (RC_SORTS[sk][1] === 't' ? (d > 0 ? 'A → Z' : 'Z → A') : d > 0 ? 'Highest first' : 'Lowest first');
  function rcCmp(sk, d) {
    const f = RC_SORTS[sk][2], isT = RC_SORTS[sk][1] === 't';
    return (a, b) => { const x = f(a), y = f(b); for (let i = 0; i < x.length; i++) { const c = typeof x[i] === 'number' ? y[i] - x[i] : String(x[i]).localeCompare(String(y[i])); if (c) return isT ? c * d : c * d; } return String(a.n || '').localeCompare(String(b.n || '')); };
  }
  // order used for the screen AND for the downloads: groups first (most pending first, or newest date first), then the chosen sort inside
  let RCCNT = { mr: {}, sub: {} };
  function rcOrder(rows) {
    const st = LV['tab-rc']; RCCNT = { mr: cntBy(rows, (r) => r.ag || '~'), sub: cntBy(rows, (r) => r.s || '~') }; const cmp = rcCmp(st.sk, st.sdir);
    if (st.grp === 'none') return rows.slice().sort(cmp);
    const groups = new Map(); for (const r of rows) { const k = rcGroupKey(st.grp, r); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(r); }
    const keys = [...groups.keys()];
    if (st.grp === 'date') keys.sort((a, b) => (a === '~') - (b === '~') || (b.localeCompare(a)) * st.gdir);
    else if (st.grp === 'q') keys.sort((a, b) => (RC_ORDER.indexOf(a) - RC_ORDER.indexOf(b)) * st.gdir);
    else { const pend = (k) => groups.get(k).filter(isPend).length || 0; keys.sort((a, b) => (a === '~') - (b === '~') || (pend(b) - pend(a)) * st.gdir || groups.get(b).length - groups.get(a).length || a.localeCompare(b)); }
    return keys.flatMap((k) => groups.get(k).sort(cmp));
  }
  const RC_COLS = [['#', '#'], ['name', 'Consumer'], ['age', 'Age'], ['def', 'Defect'], ['type', 'Meter'], ['sub', 'Substation'], ['load', 'Load'], ['mr', 'Meter reader'], ['site', 'Site report (MR / JE)'], ['clerk', 'Clerk ATR']];
  function rcTr(r, i) {
    const a = mrOf(r), b = jeOf(r), bl = billOf(r), d = ageD(r), mm = mismatch(r);
    const rd = (x) => (!x ? '—' : x.kwh !== '' && x.kwh != null ? N(+x.kwh) : defFind(x) ? 'Defective' : esc(String(x.atr).split(' ')[0]));
    const dot = mm ? 'var(--red,#C62828)' : b ? 'var(--green,#1A7F37)' : a ? '#7A8797' : (bl || {}).atr === 'Site report required' ? '#B26A00' : '';
    const site = a || b ? `<span class="dot" style="background:${dot}"></span>MR ${rd(a)} · JE ${rd(b)}${(a && (a.ph || a.vd)) || (b && (b.ph || b.vd)) ? ' 📷' : ''}${mm ? ' <b class="bad">≠</b>' : ''}` : (bl || {}).atr === 'Site report required' ? `<span class="dot" style="background:${dot}"></span><span class="warnt">Requested</span>` : '<span class="mu">—</span>';
    return `<tr class="rcr" data-i="${i}"><td class="rk">${i + 1}</td><td class="fz"><b>${esc(r.n)}</b><small>${r._carry ? `<span class="tag amber" style="margin:0 4px 0 0;padding:0 5px">${MON3(r._carry)}</span>` : ''}${esc(r.a)}</small></td><td class="${ageCls(d) === 'red' ? 'bad' : ageCls(d) === 'amber' ? 'warnt' : ''}">${d === null ? '—' : d + ' d'}</td><td class="bad">${rcDefs(r).join(' ')}</td><td>${r.ty === 'Smart' ? '<span class="blu">Smart</span>' : 'Non-smart'}</td><td>${esc(shortSub(r.s))}</td><td>${esc(r.l)} KW</td><td>${r.ag ? esc(mrLabel(r)) : '<span class="mu">No MR ID</span>'}</td><td>${site}</td><td>${bl ? esc(bl.atr) : r.rv === 'Resolved' ? '<span class="good">Corrected</span>' : '<span class="mu">—</span>'}${r.rv === 'Resolved' && bl ? ' <span class="good">✓</span>' : ''}</td></tr>`;
  }
  function rcTable(rows, st) {
    const g = st.grp; let html = ''; st.open = st.open || {};
    const head = `<tr>${RC_COLS.map(([k, l], ci) => ci === 0 ? '<th class="rk">#</th>' : `<th data-sk="${k}" class="${ci === 1 ? 'fz' : ''}">${l} ${st.sk === k ? (st.sdir > 0 ? '▼' : '▲') : '⇅'}</th>`).join('')}</tr>`;
    if (g === 'none') html = rows.map((r, i) => rcTr(r, i)).join('');
    else {
      let i = 0, gi = 0;
      while (i < rows.length) {
        const k = rcGroupKey(g, rows[i]); let j = i; while (j < rows.length && rcGroupKey(g, rows[j]) === k) j++;
        const rs = rows.slice(i, j); const id = g + '|' + k; const open = st.open[id] !== undefined ? st.open[id] : gi < 3;
        const nR = rs.filter((r) => rcDefs(r).includes('RDF')).length, nC = rs.filter((r) => rcDefs(r).includes('CDF')).length, nP = rs.filter(isPend).length, nS = rs.filter((r) => siteOf(r)).length;
        const pend = rs.filter(isPend); const oldest = Math.max(-1, ...pend.map((r) => ageD(r) ?? -1));
        html += `<tr class="rg" data-g="${esc(id)}"><td class="rk"></td><td class="fz"><b>${open ? '−' : '+'} ${esc(rcGroupLabel(g, k, rs))}</b></td><td colspan="${RC_COLS.length - 2}"><b>${nP} pending</b> of ${rs.length} · ${nR} RDF · ${nC} CDF · ${nS} site reports${oldest > 3 ? ` · <span class="${oldest > 7 ? 'bad' : 'warnt'}">oldest ${oldest} d</span>` : ''}</td></tr>`;
        if (open) html += rs.map((r, n) => rcTr(r, i + n)).join('');
        i = j; gi++;
      }
    }
    return `<div class="row" style="margin:2px 0 6px;gap:6px"><span class="muted"><b>${N(rows.length)}</b> bills</span>${g !== 'none' ? '<button class="btn sm" data-gall="1">+ Open all</button><button class="btn sm" data-gall="0">− Close all</button>' : ''}<span class="muted" style="margin-left:auto">swipe sideways →</span></div>
      <div class="rtw"><table class="rtab"><thead>${head}</thead><tbody>${html || `<tr><td colspan="${RC_COLS.length}" class="mu" style="padding:16px">No bills here</td></tr>`}</tbody></table></div>`;
  }
  function rcBind(el, rows, again) {
    const st = LV['tab-rc'];
    el.querySelectorAll('tr.rcr[data-i]').forEach((x) => (x.onclick = () => detail(rows[+x.dataset.i])));
    el.querySelectorAll('tr.rg[data-g]').forEach((x) => (x.onclick = () => { const k = x.dataset.g; const nxt = x.nextElementSibling; st.open[k] = !(nxt && nxt.classList.contains('rcr')); again(); }));
    el.querySelectorAll('button[data-gall]').forEach((x) => (x.onclick = () => { const v = x.dataset.gall === '1'; el.querySelectorAll('tr.rg[data-g]').forEach((h) => { st.open[h.dataset.g] = v; }); again(); }));
    el.querySelectorAll('th[data-sk]').forEach((x) => (x.onclick = () => { const k = x.dataset.sk; if (!RC_SORTS[k]) return; if (st.sk === k) st.sdir = -st.sdir; else { st.sk = k; st.sdir = 1; } saveRcPref(); viewRC(); }));
  }
  function saveRcPref() { const st = LV['tab-rc']; try { localStorage.setItem('bwt-rc2', JSON.stringify({ grp: st.grp, gdir: st.gdir, sk: st.sk, sdir: st.sdir })); } catch (e) { /* private mode */ } }
  // sort menu: plain choices, each "highest first" or "lowest first"
  const cntBy = (rows, f) => { const m = {}; rows.forEach((r) => { const k = f(r); m[k] = (m[k] || 0) + 1; }); return m; };
  const ALL_LBL = { s: 'All substations', je: 'All JEs', _ag: 'All meter readers', ty: 'Smart + Non-smart', _df: 'RDF + CDF', _site: 'Site report: any', _bill: 'Clerk ATR: any', _ager: 'Any age', _lr: 'Any load', cl: 'All clerks', f: 'All feeders', _mo: 'Any months', _umr: 'MR report: any', _ubk: 'Unbilled + PROV' };
  const SORT_MENU = [['Oldest first', 'age', 1], ['Newest first', 'age', -1], ['Site report received first', 'ready', 1], ['Asked by clerk first', 'req', 1], ['Highest load', 'load', 1], ['Lowest load', 'load', -1], ['Meter reader (most bills first)', 'mrcnt', 1], ['Substation (most bills first)', 'subcnt', 1], ['Readings mismatch first', 'mism', 1]];
  const LEAN_SORTS = [['Oldest first', 'age', 1], ['Newest first', 'age', -1], ['Substation A–Z', 'sub', 1]];
  const AGE_R = (r) => { const d = ageD(r); return d === null ? 'No bill date' : d <= 3 ? '0–3 days' : d <= 7 ? '4–7 days' : d <= 15 ? '8–15 days' : 'Over 15 days'; };
  async function viewRC() {
    await atrRefresh();
    const role = USER ? USER.role : ROLE;
    let all = await rcRows();
    if (role !== 'admin') all = all.filter((r) => r.rv !== 'Resolved'); // corrected in the billed data: no more work, so off the staff lists
    const el = $('view');
    if (!LV['tab-rc']) {
      let pref = {}; try { pref = JSON.parse(localStorage.getItem('bwt-rc2') || '{}') || {}; } catch (e) { pref = {}; }
      LV['tab-rc'] = { f: {}, q: '', shown: 100000, fmt: 0, min: '', sort: 'asis', grp: RC_GROUPS[pref.grp] ? pref.grp : 'none', gdir: 1, sk: RC_SORTS[pref.sk] && pref.sk !== 'name' ? pref.sk : role === 'je' || role === 'tg2' ? 'req' : 'age', sdir: pref.sdir || 1, kpi: 'pend', more: false, open: {} };
    }
    const st = LV['tab-rc'];
    // counts for the boxes (on the whole list, not the filtered one)
    const pend = all.filter((r) => r.rv !== 'Resolved');
    const SITE = role === 'je' || role === 'tg2', MRR = role === 'mr';
    const noMR = (r) => r.rv !== 'Resolved' && !mrOf(r) && rcStat(r) !== 'Revised';
    const noJE = (r) => r.rv !== 'Resolved' && !jeOf(r) && rcStat(r) !== 'Revised';
    const K = MRR ? [['pend', 'Pending', pend.length, ''], ['nomr', 'MR report to fill', pend.filter(noMR).length, 'bad'], ['mdone', 'MR report done', pend.filter((r) => mrOf(r)).length, 'good'], ['jdone', 'JE report done', pend.filter((r) => jeOf(r)).length, ''], ['mdef', 'Meter defective / 5M', pend.filter((r) => rcStat(r) === 'Meter defective / 5M').length, '']] : SITE ? [['pend', 'Pending', pend.length, ''], ['ask', 'Asked by clerk', pend.filter((r) => noJE(r) && (billOf(r) || {}).atr === 'Site report required').length, 'bad'], ['nojr', 'Site report to fill', pend.filter(noJE).length, ''],
      ['mronly', 'MR report only', pend.filter((r) => noJE(r) && mrOf(r)).length, ''], ['jdone', 'Site report done', pend.filter((r) => jeOf(r)).length, 'good'], ['mism', "MR ≠ JE reading", pend.filter((r) => mismatch(r)).length, 'bad'], ['mdef', 'Meter defective / 5M', pend.filter((r) => rcStat(r) === 'Meter defective / 5M').length, '']] : [['pend', 'Pending', pend.length, ''], ['RDF', 'RDF', pend.filter((r) => rcDefs(r).includes('RDF')).length, ''], ['CDF', 'CDF', pend.filter((r) => rcDefs(r).includes('CDF')).length, ''],
      ['ready', 'Ready to revise', pend.filter((r) => rcStat(r) === 'Ready to revise').length, ''], ['old', 'Older than 7 days', pend.filter((r) => (ageD(r) ?? 0) > 7 && rcStat(r) !== 'Revised').length, 'bad'], ['rev', 'Revised (to confirm)', pend.filter((r) => rcStat(r) === 'Revised').length, '']];
    const myK = MRR ? 'dmr' : SITE ? 'dsite' : '';
    const byMeRC = (r) => { const x = myK && ATR.map[r.a + '|' + myK]; return !!x && !!USER && (x.uid ? x.uid === USER.key : nameKey(x.by) === nameKey(USER.name)); };
    if (USER && myK) K.splice(1, 0, ['me', 'Filled by me', all.filter(byMeRC).length, 'good']);
    const retRC = (r) => { const b = billOf(r); if (!b || b.atr !== 'Site report required' || !newer(b, rcRep(r))) return false; if (MRR) { const m = mrOf(r); return !!m && !!USER && (m.uid ? m.uid === USER.key : nameKey(m.by) === nameKey(USER.name)); } return true; };
    const retN = pend.filter(retRC).length; if (retN && (MRR || SITE)) K.splice(1, 0, ['ret', '↩ Returned by clerk', retN, 'bad']);
    const novN = pend.filter((r) => r._carry).length;
    if (novN) K.splice(1, 0, ['nov', MON3(MRD.carryM) + ' pending', novN, 'warnt']);
    if (MRR) { const keep = ['pend', 'ret', 'nomr', 'me']; for (let i = K.length - 1; i >= 0; i--) if (!keep.includes(K[i][0]) && !(K[i][0] === 'nov' && K[i][2] < pend.length)) K.splice(i, 1); }
    if (role === 'admin') K.push(['cor', 'Corrected', all.filter((r) => r.rv === 'Resolved').length, 'good']);
    const kf = { ret: retRC, nov: (r) => r.rv !== 'Resolved' && !!r._carry, me: byMeRC, nomr: noMR, mdone: (r) => r.rv !== 'Resolved' && !!mrOf(r), ask: (r) => noJE(r) && (billOf(r) || {}).atr === 'Site report required', nojr: noJE, mronly: (r) => noJE(r) && !!mrOf(r), jdone: (r) => r.rv !== 'Resolved' && !!jeOf(r), mism: (r) => r.rv !== 'Resolved' && mismatch(r), mdef: (r) => r.rv !== 'Resolved' && rcStat(r) === 'Meter defective / 5M', pend: (r) => r.rv !== 'Resolved', RDF: (r) => r.rv !== 'Resolved' && rcDefs(r).includes('RDF'), CDF: (r) => r.rv !== 'Resolved' && rcDefs(r).includes('CDF'), ready: (r) => r.rv !== 'Resolved' && rcStat(r) === 'Ready to revise', old: (r) => r.rv !== 'Resolved' && (ageD(r) ?? 0) > 7 && rcStat(r) !== 'Revised', rev: (r) => r.rv !== 'Resolved' && rcStat(r) === 'Revised', cor: (r) => r.rv === 'Resolved' };
    const LEAN = SIMPLE();
    let rows = all.filter(kf[st.kpi] || kf.pend);
    if (role === 'mr' && st.mine) rows = rows.filter((r) => String(r.ag || '').toUpperCase() === String(USER.mr || '').toUpperCase());
    const MENU = LEAN ? LEAN_SORTS : SORT_MENU;
    if (LEAN && !MENU.some(([, k, d]) => k === st.sk && d === st.sdir)) { st.sk = 'age'; st.sdir = 1; }
    const cur = MENU.find(([, k, d]) => k === st.sk && d === st.sdir);
    const who = USER ? (USER.role === 'clerk' ? 'on your clerk ID' : USER.role === 'mr' ? '(all meter readers) — fill your MR report' : 'in your substations — fill the site reports') : 'all';
    const grpOpts = Object.entries(RC_GROUPS).filter(([k]) => k !== 'q' && !(k === 'clerk' && role === 'clerk') && !(k === 'mr' && role === 'mr'));
    el.innerHTML = `<div class="rchead"><b>RDF / CDF bills ${LEAN ? '' : who}</b><span class="muted">${N(pend.length)} pending</span></div>
      <div class="kpis">${K.map(([k, l, n, c]) => `<button class="kp ${st.kpi === k ? 'on' : ''}" data-k="${k}"><b class="${c}">${N(n)}</b><span>${l}</span></button>`).join('')}</div>
      <div class="ctl2"><select id="rcsort">${MENU.map(([l, k, d], i) => `<option value="${i}" ${cur && cur[0] === l ? 'selected' : ''}>Sort: ${l}</option>`).join('')}${cur ? '' : `<option selected>Sort: ${esc(RC_SORTS[st.sk][0])} (${dirLabel(st.sk, st.sdir)})</option>`}</select>
        ${LEAN ? '' : `<button class="btn sm" id="rcmore">${st.more ? '▾' : '▸'} More options</button>`}</div>
      ${st.more && !LEAN ? `<div class="ctl2"><span class="muted">Group by</span><select id="rcgrp">${grpOpts.map(([k, l]) => `<option value="${k}" ${st.grp === k ? 'selected' : ''}>${l}</option>`).join('')}</select>${st.grp !== 'none' ? `<button class="btn sm" id="rcgdir">⇅ ${st.grp === 'date' ? (st.gdir > 0 ? 'Newest first' : 'Oldest first') : st.gdir > 0 ? 'Most pending first' : 'Fewest pending first'}</button>` : ''}</div>` : ''}
      <div id="rclist"></div>`;
    el.querySelectorAll('button.kp[data-k]').forEach((b) => (b.onclick = () => { st.kpi = b.dataset.k; viewRC(); }));
    el.querySelector('#rcsort').onchange = (e) => { const m = MENU[+e.target.value]; if (m) { st.sk = m[1]; st.sdir = m[2]; saveRcPref(); viewRC(); } };
    const mo = el.querySelector('#rcmore'); if (mo) mo.onclick = () => { st.more = !st.more; viewRC(); };
    const gs = el.querySelector('#rcgrp'); if (gs) gs.onchange = (e) => { st.grp = e.target.value; st.gdir = 1; st.open = {}; saveRcPref(); viewRC(); };
    const gd = el.querySelector('#rcgdir'); if (gd) gd.onclick = () => { st.gdir = -st.gdir; st.open = {}; viewRC(); };
    const leanKeep = role === 'sup' ? ['s', '_df', '_ager', '_ag'] : ['s', '_df', '_ager'];
    listPage($('rclist'), 'tab-rc', 'rcw', '', rows, { order: rcOrder, render: rcTable, simple: true, lean: LEAN, dl: !LEAN || role === 'sup',
      extraChip: role === 'mr' ? `<button class="fchip ${st.mine ? 'on' : ''}" id="minechip">${st.mine ? '☑' : '☐'} Only my bills</button>` : '',
      bind: (box, rs, again) => { rcBind(box, rs, again); const m = box.querySelector('#minechip'); if (m) m.onclick = () => { st.mine = !st.mine; viewRC(); }; },
      hideF: LEAN ? (FILTERS.rcw || []).map(([k]) => k).filter((k) => !leanKeep.includes(k)) : ['_rcs', '_bill2'].concat(role === 'clerk' ? ['cl'] : role === 'je' ? ['je'] : role === 'mr' ? ['ty'] : []) });
  }
  // ---- UNBILLED / PROV WORK: unbilled and provisional-billed consumers. Meter reader report (umr) and JE / TG2 report (ujr):
  // reason, meter no., import / export / net kWh, MD, remark, photos / video.
  // Left out: prepaid meters (meter no. starts with Y) and blank meter no. (new connection in process);
  // for meter readers also smart meters and load 10 kW and above (billed by the MRI agency).
  const isUnb = (r) => !!r._ub || (r.mo !== undefined && r.isd === undefined && !r._kind && !r.now);
  const ubMo = (r) => (r._ub === 'PROV' ? r.lmo : r.mo);
  const ubTag = (r) => `${r._carry ? MON3(r._carry) + ' ' : ''}${r._ub === 'PROV' ? 'PROV' : 'UNB'}`;
  const isTD = (r) => /^(TD|TD >6 MONTHS|PD INITIATED)$/i.test(String(r.st || '').trim());
  let UB_TD = [];
  async function ubRows() {
    const keep = (r) => { const sn = String(r.sn || '').trim().toUpperCase(); return sn && sn !== '—' && !sn.startsWith('Y') && (!S.div || r.d === S.div); };
    const showCur = !USER || MRD.showCur;
    const U2 = showCur ? (await getRows('unbilled')).filter(keep).map((r) => ({ ...r, _ub: 'UNBILLED' })) : [];
    const P2 = showCur ? (await getRows('issues')).filter((r) => U(r.bb) === 'PROV' && keep(r)).map((r) => ({ ...r, _ub: 'PROV', isd: undefined })) : [];
    const C2 = (await getRows('carry')).filter((r) => (r.k === 'U' || r.k === 'P') && keep(r)).map((r) => ({ ...r, _ub: r.k === 'U' ? 'UNBILLED' : 'PROV', isd: undefined }));
    const inC = new Set(C2.map((r) => r.a));
    let rows = C2.concat(U2.filter((r) => !inC.has(r.a)), P2.filter((r) => !inC.has(r.a))); // a consumer still pending from last month shows once, with the month tag
    UB_TD = rows.filter(isTD); rows = rows.filter((r) => !isTD(r)); // already TD / PD in CC&B (latest master): not field work, still searchable
    if (!USER) return rows;
    if (USER.role === 'mr') return rows.filter((r) => r.ty !== 'Smart' && !(+r.l >= 10)); // for now all meter readers see all such cases
    if (USER.role === 'je') return rows.filter((r) => nameKey(r.je) === nameKey(USER.name));
    if (USER.role === 'tg2') return USER.subs && USER.subs.length ? rows.filter((r) => subIn(USER.subs, r.s)) : [];
    if (USER.role === 'sup') return rows.filter((r) => supOk(r) && r.ty !== 'Smart' && !(+r.l >= 10));
    return rows;
  }
  const UB_SORTS = [['Oldest first', 'mo', 1], ['Newest first', 'mo', -1], ['Report to fill first', 'rep', 1], ['Highest load', 'l', 1], ['Substation A–Z', 's', 1], ['Feeder A–Z', 'f', 1], ['MRI agency ATR', 'mri', -1]];
  const UB_KEY = { mri: ['t', (r) => String(r.mri || '')], mo: ['n', (r) => +ubMo(r) || 0], rep: ['n', (r) => (umrOf(r) || ujrOf(r) ? 0 : 1)], l: ['n', (r) => +r.l || 0], s: ['t', (r) => String(r.s || '').trim()], f: ['t', (r) => String(r.f || '').trim()], n: ['t', (r) => String(r.n || '')], sn: ['t', (r) => String(r.sn || '')], ty: ['t', (r) => r._ub] };
  function ubCmp(k, d) { const [t, f] = UB_KEY[k]; return (a, b) => { const x = f(a), y = f(b); if (t === 't' && (!x) !== (!y)) return x ? -1 : 1; // blanks always at the bottom
    const c = t === 'n' ? y - x : String(x).localeCompare(String(y)); return c * d || (+ubMo(b) || 0) - (+ubMo(a) || 0) || String(a.n || '').localeCompare(String(b.n || '')); }; }
  const repCell = (x, who) => (x ? `<span class="dot" style="background:var(--green,#1A7F37)"></span><b>${who} ${esc(x.atr)}</b>${x.kwh !== '' && x.kwh != null ? ' · ' + N(+x.kwh) + ' kWh' : ''}${x.ph || x.vd ? ' 📷' : ''}` : '');
  function ubTable(rows, st) {
    const lim = st.ubn || 200;
    const th = (k, l, cls = '') => `<th data-uk="${k}" class="${cls}">${l} ${st.uk === k ? (st.ud > 0 ? (UB_KEY[k][0] === 't' ? '▲' : '▼') : (UB_KEY[k][0] === 't' ? '▼' : '▲')) : '⇅'}</th>`;
    const tr = (r, i) => { const a = umrOf(r), b = ujrOf(r); const m = ubMo(r);
      return `<tr class="rcr" data-i="${i}"><td class="rk">${i + 1}</td><td class="fz"><b>${esc(r.n)}</b><small>${esc(r.a)}</small>${r.mri ? `<small class="tag amber" style="margin:2px 0 0;display:inline-block">MRI ATR: ${esc(r.mri)}</small>` : ''}</td><td><span class="tag ${r._ub === 'PROV' ? 'amber' : 'red'}" style="margin:0">${ubTag(r)}</span> <span class="${+m >= 3 ? 'bad' : +m >= 2 ? 'warnt' : ''}">${m === '' || m == null ? '' : esc(m) + ' m'}</span></td><td>${a || b ? [repCell(a, 'MR'), repCell(b, 'JE')].filter(Boolean).join('<br>') : '<span class="warnt">To fill</span>'}</td><td>${esc(shortSub(r.s))}</td><td>${esc(r.f || '')}</td><td>${esc(r.l)} KW</td><td>${esc(r.sn || '—')}</td><td>${r.ty === 'Smart' ? '<span class="blu">Smart</span>' : 'Non-smart'}</td></tr>`; };
    return `<div class="row" style="margin:2px 0 6px;gap:6px"><span class="muted"><b>${N(rows.length)}</b> consumers</span><span class="muted" style="margin-left:auto">tap a heading to sort · swipe sideways →</span></div>
      <div class="rtw"><table class="rtab"><thead><tr><th class="rk">#</th>${th('n', 'Consumer', 'fz')}${th('mo', 'Unbilled / PROV')}${th('rep', 'Report (MR / JE)')}${th('s', 'Substation')}${th('f', 'Feeder')}${th('l', 'Load')}${th('sn', 'Meter no.')}<th>Meter</th></tr></thead><tbody>${rows.slice(0, lim).map(tr).join('') || '<tr><td colspan="9" class="mu" style="padding:16px">No consumers here</td></tr>'}</tbody></table></div>${rows.length > lim ? `<div style="text-align:center;margin:12px"><button class="btn" id="ubmore">Show more (${N(rows.length - lim)} left)</button></div>` : ''}`;
  }
  async function viewUB() {
    setTimeout(() => { try { if (!USER && UB_TD.length && !document.getElementById('tdnote')) { const v = $('view'); const d = document.createElement('div'); d.id = 'tdnote'; d.className = 'muted'; d.style.cssText = 'font-size:12.5px;margin:6px 0 10px'; d.textContent = N(UB_TD.length) + ' consumers on the unbilled / PROV list are already TD / PD in CC&B (latest master). They are hidden from all work lists; staff can still report on them from Search & Report.'; v.insertBefore(d, v.firstChild.nextSibling); } } catch (e) {} }, 400);
    await atrRefresh();
    const all = await ubRows(); const role = USER ? USER.role : ROLE; const SITE = role === 'je' || role === 'tg2';
    const st = LV['tab-ub'] = LV['tab-ub'] || { f: {}, q: '', shown: 100000, fmt: 0, min: '', sort: 'asis', kpi: 'all', uk: 'mo', ud: 1 };
    const mine = SITE ? ujrOf : umrOf;
    const byMe = (r) => { const x = mine(r); return !!x && !!USER && (x.uid ? x.uid === USER.key : nameKey(x.by) === nameKey(USER.name)); };
    const K = [['all', 'Total', all.length, '', () => true], ['u', 'Unbilled', all.filter((r) => r._ub === 'UNBILLED').length, 'bad', (r) => r._ub === 'UNBILLED'], ['p', 'PROV billed', all.filter((r) => r._ub === 'PROV').length, 'warnt', (r) => r._ub === 'PROV'], ['mri', 'MRI agency ATR', all.filter((r) => r.mri).length, 'warnt', (r) => !!r.mri], ['nov', MON3(MRD.carryM) + ' pending', all.filter((r) => r._carry).length, 'warnt', (r) => !!r._carry],
      ['todo', SITE ? 'JE report to fill' : 'Report to fill', all.filter((r) => !mine(r)).length, 'bad', (r) => !mine(r)], ['mrd', 'MR report done', all.filter((r) => umrOf(r)).length, 'good', (r) => !!umrOf(r)], ['jed', 'JE report done', all.filter((r) => ujrOf(r)).length, 'good', (r) => !!ujrOf(r)]];
    if (USER) K.splice(4, 0, ['me', 'Filled by me', all.filter(byMe).length, 'good', byMe]);
    { const retUB = (r) => { const c = ubBill(r); if (!c || c.atr !== 'Need recheck' || !newer(c, ubRep(r))) return false; if (role === 'mr') { const m = umrOf(r); return !!m && !!USER && (m.uid ? m.uid === USER.key : nameKey(m.by) === nameKey(USER.name)); } return true; };
      const n = all.filter(retUB).length; if (n && USER && (role === 'mr' || SITE)) K.splice(1, 0, ['ret', '↩ Returned by clerk', n, 'bad', retUB]); }
    if (!MRD.carryM) { const i = K.findIndex((k) => k[0] === 'nov'); if (i >= 0) K.splice(i, 1); }
    { const i = K.findIndex((k) => k[0] === 'mri'); if (i >= 0 && !K[i][2]) K.splice(i, 1); }
    if (SIMPLE()) { const keep = ['all', 'ret', 'u', 'p', 'mri', 'todo', 'me']; for (let i = K.length - 1; i >= 0; i--) if (!keep.includes(K[i][0]) && !(K[i][0] === 'nov' && K[i][2] < all.length)) K.splice(i, 1); }
    const kk = K.find((k) => k[0] === st.kpi) || K[0]; const rows = all.filter(kk[4]);
    if (kk[0] === 'mri' && st.uk === 'mo' && st.ud === 1) { st.uk = 'mri'; st.ud = -1; } // MRI cases grouped by the agency's ATR
    const cur = UB_SORTS.findIndex(([, k, d]) => k === st.uk && d === st.ud);
    const el = $('view');
    el.innerHTML = `<div class="rchead"><b>${SIMPLE() ? (MRD.carryM && !MRD.showCur ? MON3(MRD.carryM) + ' pending' : 'Unbilled / PROV') : USER && !MRD.showCur ? (MRD.carryM ? MON3(MRD.carryM) + ' pending — unbilled / PROV' : 'Unbilled / PROV') + ' <span class="muted">(this month: use 🔍 Search & Report)</span>' : 'Unbilled / PROV billed'} ${SIMPLE() ? '' : role === 'mr' ? '(non-smart, below 10 kW, all meter readers)' : SITE ? 'in your substations' : ''}</b><span class="muted">${N(all.length)} consumers</span></div>${!USER && role === 'admin' && +MRD.pdGone ? `<div class="muted" style="margin:2px 0 8px"><span class="ck tag" style="cursor:pointer" data-d="${encodeURIComponent(JSON.stringify({ st: 'pdgone' }))}">${N(MRD.pdGone)} dropped — not in this month's reports (likely PD / closed) ›</span></div>` : ''}
      <div class="kpis">${K.map(([k, l, n, c]) => `<button class="kp ${st.kpi === k ? 'on' : ''}" data-k="${k}"><b class="${c}">${N(n)}</b><span>${l}</span></button>`).join('')}</div>
      <div class="ctl2"><select id="ubsort">${UB_SORTS.map(([l], i) => `<option value="${i}" ${cur === i ? 'selected' : ''}>Sort: ${l}</option>`).join('')}${cur < 0 ? '<option selected>Sort: by the tapped heading</option>' : ''}</select></div><div id="ublist"></div>`;
    el.querySelectorAll('button.kp[data-k]').forEach((b) => (b.onclick = () => { st.kpi = b.dataset.k; viewUB(); }));
    el.querySelector('#ubsort').onchange = (e) => { const m = UB_SORTS[+e.target.value]; if (m) { st.uk = m[1]; st.ud = m[2]; viewUB(); } };
    const LEAN = SIMPLE();
    listPage($('ublist'), 'tab-ub', 'ubw', '', rows, { order: (rs) => rs.slice().sort(ubCmp(st.uk, st.ud)), render: ubTable, simple: true, lean: LEAN, dl: !LEAN || role === 'sup',
      hideF: LEAN ? (FILTERS.ubw || []).map(([k]) => k).filter((k) => !['_ubk', 's', 'f', '_mo'].includes(k)) : role === 'mr' ? ['ty'] : SITE && role === 'je' ? ['je'] : [],
      bind: (box, rs, again) => {
        box.querySelectorAll('tr.rcr[data-i]').forEach((x) => (x.onclick = () => detail(rs[+x.dataset.i])));
        box.querySelectorAll('th[data-uk]').forEach((x) => (x.onclick = () => { const k = x.dataset.uk; if (st.uk === k) st.ud = -st.ud; else { st.uk = k; st.ud = 1; } viewUB(); }));
        const m = box.querySelector('#ubmore'); if (m) m.onclick = () => { st.ubn = (st.ubn || 200) + 500; again(); };
      } });
  }


  // ---- DAILY WORK NOTIFICATION (8:30 am, Hindi): staff switch it on once on their phone
  const PUSH_ROLES = ['mr', 'sup', 'clerk', 'je', 'tg2'];
  const pushMe = () => (USER ? USER.key : 'ADMIN');
  const pushOK = () => !!((USER ? PUSH_ROLES.includes(USER.role) : ROLE === 'admin') && MRD.push && MRD.push.pub && MRD.atr && 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window);
  function pushBar(msg) {
    const old = document.getElementById('pushbar'); if (old) old.remove();
    if (!pushOK()) return;
    const today = todayIST(); let ls = {}; try { ls = JSON.parse(localStorage.getItem('bwt-push') || '{}'); } catch (e) {}
    if (Notification.permission === 'granted') { if (ls.uid !== pushMe() || !ls.day || repDaysD(ls.day) >= 7) BWT.pushOn(true); return; }
    if (!msg && ls.later === today) return;
    const d = document.createElement('div'); d.id = 'pushbar'; d.className = 'pushbar notr';
    d.innerHTML = Notification.permission === 'denied'
      ? `🔕 <b>सूचना बंद है</b> — Chrome में ऊपर 🔒 ताले पर टैप करें → <b>सूचनाएँ (Notifications) → अनुमति दें</b>, फिर पेज दोबारा खोलें<div class="row" style="gap:8px;margin-top:6px"><button class="btn sm" onclick="BWT.pushLater()">ठीक है</button></div>`
      : `🔔 <b>रोज़ सुबह 8:30 बजे अपने काम की सूचना पाएँ</b><div class="row" style="gap:8px;margin-top:6px"><button class="btn sm primary" onclick="BWT.pushOn()">✅ चालू करें</button><button class="btn sm" onclick="BWT.pushLater()">बाद में</button></div>`;
    document.body.insertBefore(d, document.body.firstChild);
  }

  // ---- SUPERVISOR: meter readers who are not filling reports (cases waiting for them, no report in 3 days or never)
  async function mrPeople() {
    const ub = await ubRows(), rc = await rcRows(); const today = todayIST();
    const last = {}, tday = {};
    for (const [k, x] of Object.entries(ATR.map)) { const kind = k.split('|')[1]; if (kind !== 'umr' && kind !== 'dmr') continue; const d = String(x.ts || '').slice(0, 10);
      for (const id of [x.uid ? 'U:' + idKey(x.uid) : '', 'N:' + nameKey(x.by)]) { if (!id || id === 'N:') continue; if (!last[id] || d > last[id]) last[id] = d; if (d === today) tday[id] = (tday[id] || 0) + 1; } }
    const people = (MRD.users || []).filter((u) => String(u.role).toUpperCase() === 'MR' && u.mr).map((u) => {
      const ag = U(u.mr); const cases = ub.filter((r) => U(r.ag) === ag && !umrOf(r)).concat(rc.filter((r) => U(r.ag) === ag && !mrOf(r)));
      const all = ub.filter((r) => U(r.ag) === ag).length + rc.filter((r) => U(r.ag) === ag).length;
      const lr = last['U:' + idKey(u.id)] || last['N:' + nameKey(u.name)] || '';
      return { u, cases, all, lr, today: tday['U:' + idKey(u.id)] || tday['N:' + nameKey(u.name)] || 0, tel: telOf(u.m) || phoneOfMr(u.mr) };
    }).filter((p) => p.all > 0); // only meter readers with cases in this division
    return people;
  }
  const MA = { who: null };
  async function viewMrAct() {
    await atrRefresh();
    const el = $('view'); const today = todayIST(); const people = await mrPeople();
    if (MA.who) { const p = people.find((x) => x.u.id === MA.who); if (p) return maOne(el, p); MA.who = null; }
    const never = people.filter((p) => p.cases.length && !p.lr), stale = people.filter((p) => p.cases.length && p.lr && repDaysD(p.lr) > 3), ok = people.filter((p) => !never.includes(p) && !stale.includes(p));
    const by = (a, b) => b.cases.length - a.cases.length;
    const row = (p) => `<tr class="rcr" data-id="${esc(p.u.id)}"><td><b class="notr">${esc(p.u.name || p.u.id)}</b></td><td><b class="${p.cases.length ? 'bad' : ''}">${N(p.cases.length)}</b></td><td>${p.lr ? (p.lr === today ? `आज ${N(p.today)}` : esc(ddmmyyyy(p.lr))) : '<span class="bad">कभी नहीं</span>'}</td><td>${p.tel && p.tel.length === 10 ? `<a class="callb" href="tel:+91${p.tel}" onclick="event.stopPropagation()">📞</a>` : ''}</td></tr>`;
    const block = (title, cls, list) => (list.length ? `<div class="card" style="margin:10px 0"><b class="${cls}">${title} (${N(list.length)})</b><div style="overflow-x:auto"><table class="rtab narrow" style="margin-top:6px"><thead><tr><th>मीटर रीडर</th><th>केस बाकी</th><th>आखिरी रिपोर्ट</th><th></th></tr></thead><tbody>${list.sort(by).map(row).join('')}</tbody></table></div></div>` : '');
    el.innerHTML = `<div class="rchead"><b>👷 मीटर रीडर — रिपोर्ट भर रहे हैं या नहीं</b><span class="muted">केस बाकी = उनके केस जिनकी रिपोर्ट अभी नहीं भरी · नाम पर टैप करें</span></div>
      <div class="kpis"><div class="kp"><b class="bad">${N(never.length)}</b><span>कभी रिपोर्ट नहीं</span></div><div class="kp"><b class="warnt">${N(stale.length)}</b><span>3 दिन से रिपोर्ट नहीं</span></div><div class="kp"><b class="good">${N(ok.length)}</b><span>काम कर रहे हैं</span></div></div>
      ${block('🔴 कभी कोई रिपोर्ट नहीं भरी', 'bad', never)}${block('🟠 3 दिन से कोई रिपोर्ट नहीं', 'warnt', stale)}${block('🟢 काम कर रहे हैं', 'good', ok)}${people.length ? '' : '<div class="empty">No meter readers with cases here.</div>'}`;
    el.querySelectorAll('tr.rcr[data-id]').forEach((t) => (t.onclick = () => { MA.who = t.dataset.id; viewMrAct(); }));
  }
  function maOne(el, p) {
    const rows = p.cases;
    el.innerHTML = `<div class="rchead"><button class="btn sm" id="mab">‹ वापस</button><b class="grow notr" style="margin-left:8px">${esc(p.u.name || p.u.id)}</b>${p.tel && p.tel.length === 10 ? `<a class="btn sm" href="tel:+91${p.tel}">📞 कॉल</a>` : ''}</div>
      <div class="muted" style="margin:4px 0 8px">आखिरी रिपोर्ट: ${p.lr ? esc(ddmmyyyy(p.lr)) : 'कभी नहीं'} · रिपोर्ट बाकी: <b>${N(rows.length)}</b></div>
      <div class="rtw"><table class="rtab"><thead><tr><th class="fz">Consumer</th><th>Type</th><th>Months</th><th>Substation</th><th>Load</th></tr></thead><tbody>${rows.map((r, i) => `<tr class="rcr" data-i="${i}"><td class="fz"><b>${esc(r.n)}</b><small>${esc(r.a)}</small></td><td><span class="tag ${isRC(r) ? 'red' : r._ub === 'PROV' ? 'amber' : 'red'}" style="margin:0">${isRC(r) ? 'RDF/CDF' : ubTag(r)}</span></td><td>${esc(isRC(r) ? '' : ubMo(r) ?? '')}</td><td>${esc(shortSub(r.s))}</td><td>${esc(r.l)} kW</td></tr>`).join('') || '<tr><td colspan="5" class="mu" style="padding:16px">कोई केस बाकी नहीं</td></tr>'}</tbody></table></div>`;
    $('mab').onclick = () => { MA.who = null; viewMrAct(); };
    el.querySelectorAll('tr.rcr[data-i]').forEach((t) => (t.onclick = () => detail(rows[+t.dataset.i])));
  }

  // ---- ADMIN OVERVIEW (top of the admin Dashboard): headline cards, field work, watchlist, today's focus
  function adminOverview({ s, nf, bp, chg, cw, subNS, known }) {
    const tr = REP.reports.trends || []; const a = tr[tr.length - 2], b = tr[tr.length - 1];
    const dU = a && b && !S.div ? b.unbilled - a.unbilled : null;
    const uNS = cw.reduce((x, r) => x + (r.unbNS || 0), 0), uS = cw.reduce((x, r) => x + (r.unbS || 0), 0);
    const df = sumDef(cw.map((r) => ({ ...r, defPending: r.total - r.resolved })), 'defPending');
    const ns = subNS.reduce((o, r) => ({ t: o.t + (r.total || 0), b: o.b + (r.billed || 0) }), { t: 0, b: 0 });
    const nsP = ns.t ? (ns.b / ns.t) * 100 : null, smT = (s.totalConnections || 0) - ns.t, smP = smT > 0 ? (((s.totalBilled || 0) - ns.b) / smT) * 100 : null;
    const watch = subNS.filter((r) => known.has(r.substation)).sort((x, y) => y.unbilled - x.unbilled).slice(0, 6);
    const mv = rep('x/movement'); const mT = mv ? mv.rows.reduce((o, r) => ({ c: o.c + r.cleared, n: o.n + r.nowUnb }), { c: 0, n: 0 }) : null;
    const go = (t) => `onclick="location.hash='${t}'"`;
    const barC = (p) => (p >= 70 ? '#1F5FAD' : p >= 55 ? '#E07B00' : '#B3261E');
    const sp = (sub) => encodeURIComponent(JSON.stringify({ st: 'unbilled', dim: 'substation', val: sub, mt: 'Non-Smart' }));
    BADGE.ub = { t: (s.totalUnbilled || 0) >= 10000 ? (s.totalUnbilled / 1000).toFixed(1) + 'k' : N(s.totalUnbilled) }; BADGE.defective = { t: N(s.totalPendingDefective) };
    return `<div class="ov">
      <div class="ovh"><div><h1>Billing overview</h1><div class="mu">${S.div ? esc(S.div) : 'Both divisions'} · current cycle · report ${esc(ddmmyyyy(REP.reportDate))}</div></div><div class="mu">Updated ${new Date(REP.builtAt).toLocaleString('en-IN', { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' })}${MRD.push ? ` · <span class="ovpill">Alerts on: ${N((MRD.push.on || []).length)} staff</span>` : ''}</div></div>
      <div class="ovc4">
        <button class="ovc" ${go('subwise')}><span class="l">Billed</span><b>${P(bp, 2)}</b><span class="bar"><i style="width:${Math.min(100, bp).toFixed(1)}%"></i></span><span class="s">${N(s.totalBilled)} of ${N(s.totalConnections)}${chg !== null && !S.div ? ` · <em class="${chg >= 0 ? 'good' : 'bad'}">${chg >= 0 ? '▲' : '▼'} ${Math.abs(chg).toFixed(2)} pts</em>` : ''}</span></button>
        <button class="ovc" ${go('ub')}><span class="l">Unbilled</span><b>${N(s.totalUnbilled)}</b><span class="s">${N(uNS)} non-smart · ${N(uS)} smart</span>${dU !== null ? `<span class="s"><em class="${dU <= 0 ? 'good' : 'bad'}">${dU <= 0 ? '▼' : '▲'} ${N(Math.abs(dU))} since last report</em></span>` : ''}</button>
        <button class="ovc" ${go('defective')}><span class="l">Defective bills pending</span><b>${N(s.totalPendingDefective)}</b><span class="s">RDF ${N(df.rdf)} · CDF ${N(df.cdf)} · IDF ${N(df.idf)}${df.oth ? ' · Other ' + N(df.oth) : ''}</span></button>
        <button class="ovc" ${go('smart')}><span class="l">Smart meters not fed</span><b>${N(nf.totalNotFed)}</b><span class="s">of ${N(nf.totalInstalled)} installed</span></button>
      </div>
      <div class="ovbox"><div class="ovbh"><b>Field work this month</b><a href="#fsum">Open Field Work Summary →</a></div>
        <div class="ovf">
          <button class="ovt" ${go('fsum')}><b id="ov-rep">…</b><span id="ov-rep2">Reports filled</span></button>
          <button class="ovt" ${go('fsum')}><b class="good" id="ov-res">…</b><span>Resolved after report</span></button>
          <button class="ovt" ${go('staff')}><b class="bad" id="ov-off">…</b><span>Pending with clerk / JE</span></button>
          <button class="ovt red" ${go('mract')}><b class="bad" id="ov-idle">…</b><span>Meter readers not reporting (3+ days)</span></button>
          <button class="ovt" ${go('kw59s')}><b id="ov-k59">…</b><span>5–9 kW SBM billed</span></button>
        </div></div>
      <div class="ov2">
        <section class="ovbox ovw"><div class="ovbh"><b>Substation watchlist</b><span class="mu">Most non-smart unbilled · tap to open</span></div>
          <div style="overflow-x:auto"><table class="ovt2"><thead><tr><th style="width:42%">Substation</th><th style="width:18%;text-align:right">Unbilled</th><th style="width:40%">Billed</th></tr></thead><tbody>
          ${watch.map((r) => { const p = (r.billedPct || 0) * 100; return `<tr class="ck" data-d="${sp(r.substation)}"><th scope="row">${esc(shortSub(r.substation) || r.substation)}</th><td style="text-align:right" class="bad"><b>${N(r.unbilled)}</b></td><td><span class="ovbar"><span><i style="width:${p.toFixed(1)}%;background:${barC(p)}"></i></span><em>${p.toFixed(1)}%</em></span></td></tr>`; }).join('') || '<tr><td colspan="3" class="mu">No substation data</td></tr>'}
          </tbody></table></div></section>
        <section class="ovbox ovfo"><div class="ovbh"><b>Today's focus</b><span class="mu">Needs follow-up</span></div>
          <div class="ovfo1"><b class="big">${N(uNS)}</b><div><b>Non-smart consumers still unbilled</b></div>${nsP !== null ? `<div class="mu">Non-smart billed ${nsP.toFixed(1)}% (${N(ns.b)} / ${N(ns.t)})${smP !== null ? ` vs ${smP.toFixed(1)}% for smart meters` : ''}</div>` : ''}<a href="#ub">Open unbilled work →</a></div>
          <div class="ovfol"><span><b class="bad" id="ov-f1">…</b> <span class="mu">meter readers — no report in 3+ days</span></span><a href="#mract">List →</a></div>
          <div class="ovfol"><span><b class="bad" id="ov-f2">…</b> <span class="mu">clerk cases waiting over 3 days</span></span><a href="#staff">Staff pending →</a></div>
        </section>
      </div>
      <div class="ovds">
        ${mv ? `<details class="ovd"><summary><b>＋ What changed since ${esc(ddmmyyyy(mv.prev))}</b><span>${N(mT.c)} cleared · ${N(mT.n)} unbilled now</span></summary><div style="margin-top:10px">${movementCard()}</div></details>` : ''}
        <a class="ovd" href="#staff"><b>＋ Staff pending</b><span id="ov-st">…</span></a>
        <a class="ovd" href="#bchk"><b>＋ Bill quality checks</b><span id="ov-bc">…</span></a>
        <a class="ovd" href="#freps"><b>＋ Field reports</b><span id="ov-fr">…</span></a>
      </div>
    </div>`;
  }
  async function fillOverview() {
    const set = (id, v) => { const e = document.getElementById(id); if (e) e.textContent = v; };
    const tab0 = S.tab;
    try {
      await atrRefresh(); await loadOutcomes(); await findStatus();
      if (S.tab !== tab0) return;
      const today = todayIST(), mon = today.slice(0, 7); const last = new Map();
      for (const [k, x] of Object.entries(ATR.map)) { const [a2, kind] = k.split('|'); const t = kind === 'umr' || kind === 'usr' ? 'u' : kind === 'dmr' || kind === 'dsr' ? 'd' : ''; if (!t) continue; const day = String(x.ts || '').slice(0, 10); if (day.slice(0, 7) !== mon) continue;
        const y = { ...x, a: a2, kind, t, day }; const o = last.get(a2 + '|' + t); if (!o || String(y.ts) > String(o.ts)) last.set(a2 + '|' + t, y); }
      let n = 0, td = 0, dn = 0, off = 0;
      for (const x of last.values()) { const st = FIND.stat.get(x.a); if (S.div && st && st.row && st.row.d && st.row.d !== S.div) continue; n++; if (x.day === today) td++; const c = fsCase(x, st); if (c.done) dn++; else if (/^(clerk|je_)/.test(c.hold)) off++; }
      set('ov-rep', N(n)); set('ov-rep2', `Reports filled · ${N(td)} today`); set('ov-res', n ? Math.round((dn / n) * 100) + '%' : '—'); set('ov-off', N(off)); set('ov-fr', `${N(td)} today · ${N(n)} this month`);
      BADGE.fsum = { t: N(n) };
    } catch (e) { set('ov-rep', '—'); }
    try { const ppl = await mrPeople(); const idle = ppl.filter((p) => p.cases.length && (!p.lr || repDaysD(p.lr) > 3)).length; set('ov-idle', N(idle)); set('ov-f1', N(idle) + (idle === 1 ? ' meter reader' : '')); if (idle) BADGE.mract = { t: idle + ' idle', red: 1 }; } catch (e) { set('ov-idle', '—'); }
    try {
      const ub = await clerkUbRows(), rc = (await rcRows()).concat(await bcForClerk()); let mk = 0, rv = 0, ov = 0;
      for (const r of ub) if (r.cl && cmStat(r) === 'ready') { mk++; if (repDays(ubRep(r)) > 3) ov++; }
      for (const r of rc) if (r.cl && rvStat(r) === 'ready') { rv++; if (repDays(rcRep(r) || {}) > 3 && !r._bc) ov++; }
      set('ov-f2', N(ov)); set('ov-st', `${N(mk)} bills to make · ${N(rv)} to revise · ${N(ov)} over 3 days`); if (mk + rv) BADGE.staff = { t: N(mk + rv) };
    } catch (e) { set('ov-st', 'Open the list'); set('ov-f2', '—'); }
    try { let rows = await getRows('billchk'); if (S.div) rows = rows.filter((r) => r.d === S.div); const op = rows.filter((r) => bcSt(r) === 'open'); const amt = op.reduce((x, r) => x + (+r.ca || 0), 0);
      set('ov-bc', `${N(op.length)} to check · ₹${(amt / 1e5).toFixed(2)} lakh flagged`); if (op.length) BADGE.bchk = { t: N(op.length) }; } catch (e) { set('ov-bc', 'Open the list'); }
    try { const k = await kw59Rows(); if (k && k.length) { const b2 = k.filter((r) => r._k59 === 'B').length; set('ov-k59', Math.round((b2 / k.length) * 100) + '%'); } else set('ov-k59', '—'); } catch (e) { set('ov-k59', '—'); }
    if (S.tab === tab0 && ADM()) admTabs();
  }
  // ---- 5–9 kW SBM BILLS: non-smart, 5 to 9 kW, bill cycle not MRI / MD03 / QB03 (same consumers as the admin "5 to 9 KW — SBM" column).
  // Meter reader: his own consumers (not billed = unbilled or PROV) with the unbilled report form. Supervisor: substation summary of his division.
  async function kw59Rows() {
    let k; try { k = await getRows('kw59'); } catch (e) { return null; }
    k = k.filter((r) => (!S.div || r.d === S.div) && (!USER || USER.role !== 'sup' || supOk(r)));
    const base = new Map(); const put = (r, ub) => { if (!base.has(r.a)) base.set(r.a, { ...r, _ub: ub, isd: undefined }); };
    for (const r of await getRows('unbilled')) put(r, 'UNBILLED');
    for (const r of await getRows('issues')) if (U(r.bb) === 'PROV') put(r, 'PROV');
    for (const r of await getRows('carry')) if (r.k === 'U' || r.k === 'P') put(r, r.k === 'U' ? 'UNBILLED' : 'PROV');
    const out = [];
    for (const r of k) {
      if (r.k === 'B') { out.push({ ...r, _k59: 'B' }); continue; }
      if (isTD(r)) continue; // already TD / PD in CC&B: not field work
      const b = base.get(r.a);
      out.push(b ? { ...b, ag: b.ag || r.ag, _ub: r.k === 'P' ? 'PROV' : 'UNBILLED', _k59: r.k } : { ...r, _ub: r.k === 'P' ? 'PROV' : 'UNBILLED', _k59: r.k });
    }
    return out;
  }
  const k59nb = (r) => r._k59 !== 'B';
  // ===== AE: clerk bill revisions waiting for approval in CC&B (bill not yet MU in the billed report) =====
  const aeOf = (r) => { const x = ATR.map[r.a + '|aebr']; return x && String(x.ts).slice(0, 10) >= String(r.ats || '') ? x : null; };
  async function viewApv() {
    await atrRefresh();
    const el = $('view'); let all;
    try { all = (await getRows('apv')).filter((r) => !aeOf(r)); } catch (e) { el.innerHTML = '<div class="empty">Approval list is not published yet. Run Publish Web.bat.</div>'; return; }
    const st = LV['tab-apv'] = LV['tab-apv'] || { d: '', cl: '' };
    const divs = [...new Set(all.map((r) => r.d).filter(Boolean))].sort(), cls = [...new Set(all.map((r) => r.by).filter(Boolean))].sort();
    const rows = all.filter((r) => (!st.d || r.d === st.d) && (!st.cl || r.by === st.cl));
    const over = rows.filter((r) => +r.days >= 1).length;
    const chip = (k, v, l) => `<button class="chip ${st[k] === v ? 'on' : ''}" data-k="${k}" data-v="${esc(v)}" style="${st[k] === v ? 'background:#0E1A2B;color:#fff;border-color:#0E1A2B' : ''}">${esc(l)}</button>`;
    el.innerHTML = `<div class="rchead"><b>✅ Bill revisions pending my approval</b><span class="muted">Clerk marked "Bill revised" but the bill is not yet MU (after the clerk's entry) in the billed report of ${esc(ddmmyyyy(String(REP.reportDate || '').slice(0, 10)))}. Approve in CC&B, then tap ✓ BR approved — or ↩ Refer back if the BR is wrong (it goes back to the clerk with your remark).</span></div>
      <div class="kpis"><div class="kp on"><b class="bad">${N(rows.length)}</b><span>Pending approval</span></div><div class="kp"><b class="warn">${N(over)}</b><span>Waiting 1+ day</span></div><div class="kp"><b>${N(cls.length)}</b><span>Clerks</span></div></div>
      <div class="chips">${chip('d', '', 'All divisions')}${divs.map((d) => chip('d', d, d)).join('')}</div>
      <div class="chips">${chip('cl', '', 'All clerks')}${cls.map((c) => chip('cl', c, c)).join('')}</div>
      <div class="rtw"><table class="rtab"><thead><tr><th class="rk">#</th><th class="fz">Consumer</th><th>Clerk · date</th><th>Days</th><th>Current bill</th><th>Case</th><th>Substation</th><th>Load</th><th>Clerk remark</th></tr></thead><tbody>${rows.map((r, i) => `<tr class="rcr" data-i="${i}"><td class="rk">${i + 1}</td><td class="fz"><b>${esc(r.n || '—')}</b><small>${esc(r.a)} <button class="btn sm" data-cp="${esc(r.a)}" style="padding:1px 6px;margin-left:4px">Copy</button></small><div class="row" style="gap:6px;margin-top:6px"><button class="btn sm primary" data-ok="${i}">✓ BR approved</button><button class="btn sm" data-rb="${i}">↩ Refer back</button></div></td><td>${esc(r.by)}<br><small class="muted">${esc(ddmmyyyy(r.ats))}</small></td><td><b class="${+r.days >= 1 ? 'bad' : ''}">${N(r.days)}</b></td><td><span class="tag ${r.bb === 'MU' ? 'amber' : 'red'}" style="margin:0">${esc(r.bb)}</span>${r.bd ? `<br><small class="muted">${esc(ddmmyyyy(r.bd))}</small>` : ''}</td><td>${esc(r.k)}</td><td>${esc(shortSub(r.s))}</td><td>${r.l === '' || r.l == null ? '' : esc(r.l) + ' kW'}</td><td>${esc(r.rem || r.atr)}</td></tr>`).join('') || '<tr><td colspan="9" class="mu" style="padding:16px">Nothing pending — all clerk revisions are approved ✓</td></tr>'}</tbody></table></div>`;
    el.querySelectorAll('.chip[data-k]').forEach((b) => (b.onclick = () => { st[b.dataset.k] = b.dataset.v; viewApv(); }));
    el.querySelectorAll('button[data-cp]').forEach((b) => (b.onclick = (ev) => { ev.stopPropagation(); try { navigator.clipboard.writeText(b.dataset.cp); toast('Copied ' + b.dataset.cp); } catch (e) { toast(b.dataset.cp); } }));
    el.querySelectorAll('tr.rcr[data-i]').forEach((x) => (x.onclick = () => detail(rows[+x.dataset.i])));
    const aeSave = async (b, r, atr, rem) => { b.disabled = true; const t = b.textContent; b.textContent = 'Saving…';
      try { await atrSave(r.a, 'aebr', atr, rem, '', {}); toast(atr === 'BR approved' ? 'Saved: BR approved' : 'Referred back to ' + (r.by || 'clerk')); const y = window.scrollY; await viewApv(); setTimeout(() => window.scrollTo(0, y), 50); }
      catch (e) { toast('Not saved: ' + e.message, 8000); b.disabled = false; b.textContent = t; } };
    el.querySelectorAll('button[data-ok]').forEach((b) => (b.onclick = (ev) => { ev.stopPropagation(); const r = rows[+b.dataset.ok]; if (!confirm('BR approved in CC&B for ' + r.a + ' (' + (r.n || '') + ')?')) return; aeSave(b, r, 'BR approved', ''); }));
    el.querySelectorAll('button[data-rb]').forEach((b) => (b.onclick = (ev) => { ev.stopPropagation(); const r = rows[+b.dataset.rb]; const rem = (prompt('Refer back to ' + (r.by || 'clerk') + ' — what is wrong in this BR?') || '').trim(); if (!rem) { toast('Write the reason to refer back'); return; } aeSave(b, r, 'Referred back', rem); }));
  }
  async function viewKw59() {
    await atrRefresh();
    const el = $('view'); const all0 = await kw59Rows();
    if (!all0) { el.innerHTML = '<div class="empty">5–9 kW data is not published yet. Run Publish Web.bat.</div>'; return; }
    if (!USER || USER.role !== 'mr') return viewKw59Sup(el, all0);
    const me = U(USER.mr); const all = all0.filter((r) => U(r.ag) === me);
    const st = LV['tab-kw59'] = LV['tab-kw59'] || { kpi: 'todo', uk: 'mo', ud: 1 };
    const nb = all.filter(k59nb), bl = all.filter((r) => !k59nb(r));
    const K = [['todo', 'Not billed — report to fill', nb.filter((r) => !umrOf(r)), 'bad'], ['done', 'Reported', nb.filter((r) => umrOf(r)), 'good'], ['bill', 'Billed', bl, '']];
    const kk = K.find((x) => x[0] === st.kpi) || K[0];
    el.innerHTML = `<div class="rchead"><b>5–9 kW SBM consumers</b><span class="muted">your consumers · ${N(all.length)} total · ${N(bl.length)} billed · ${N(nb.length)} not billed (PROV counts as not billed)</span></div>
      <div class="kpis">${K.map(([k, l, rs, c]) => `<button class="kp ${kk[0] === k ? 'on' : ''}" data-k="${k}"><b class="${c}">${N(rs.length)}</b><span>${l}</span></button>`).join('')}</div><div id="k59list"></div>`;
    el.querySelectorAll('button.kp[data-k]').forEach((b) => (b.onclick = () => { st.kpi = b.dataset.k; viewKw59(); }));
    const box = $('k59list');
    if (kk[0] === 'bill') {
      const rows = bl.slice().sort((x, y) => String(y.bd || '').localeCompare(String(x.bd || '')));
      box.innerHTML = `<div class="rtw"><table class="rtab"><thead><tr><th class="rk">#</th><th class="fz">Consumer</th><th>Bill date</th><th>Units</th><th>Basis</th><th>Substation</th><th>Load</th></tr></thead><tbody>${rows.map((r, i) => `<tr><td class="rk">${i + 1}</td><td class="fz"><b>${esc(r.n)}</b><small>${esc(r.a)}</small></td><td>${esc(ddmmyyyy(r.bd))}</td><td>${N(r.u)}</td><td>${esc(r.bb)}</td><td>${esc(shortSub(r.s))}</td><td>${esc(r.l)} kW</td></tr>`).join('') || '<tr><td colspan="7" class="mu" style="padding:16px">No bills yet</td></tr>'}</tbody></table></div>`;
      return;
    }
    const draw = () => { const rows = kk[2].slice().sort(ubCmp(st.uk, st.ud)); box.innerHTML = ubTable(rows, st);
      box.querySelectorAll('tr.rcr[data-i]').forEach((x) => (x.onclick = () => detail(rows[+x.dataset.i])));
      box.querySelectorAll('th[data-uk]').forEach((x) => (x.onclick = () => { const k = x.dataset.uk; if (st.uk === k) st.ud = -st.ud; else { st.uk = k; st.ud = 1; } draw(); }));
      const m = box.querySelector('#ubmore'); if (m) m.onclick = () => { st.ubn = (st.ubn || 200) + 500; draw(); }; };
    draw();
  }
  function viewKw59Sup(el, all) {
    const st = LV['tab-kw59s'] = LV['tab-kw59s'] || { sub: null, kpi: 'all', sk: 'nb' };
    const pc = (b, t) => (t ? Math.round((b / t) * 100) + '%' : '—');
    if (st.sub !== null) {
      const nb = all.filter((r) => k59nb(r) && (st.sub === '' || r.s === st.sub));
      const K = [['all', 'Not billed', () => true, 'bad'], ['todo', 'Report not filled', (r) => !umrOf(r), 'bad'], ['done', 'MR reported', (r) => !!umrOf(r), 'good']];
      const kk = K.find((x) => x[0] === st.kpi) || K[0]; const rows = nb.filter(kk[2]).sort((x, y) => U(mrName(x.ag) || x.ag).localeCompare(U(mrName(y.ag) || y.ag)) || (+ubMo(y) || 0) - (+ubMo(x) || 0));
      el.innerHTML = `<button class="btn sm" id="k59back">← All substations</button><div class="rchead" style="margin-top:8px"><b>${st.sub === '' ? 'All substations' : esc(shortSub(st.sub))} — 5–9 kW SBM not billed</b><span class="muted">unbilled + PROV · tap a consumer to see or verify the report</span></div>
        <div class="kpis">${K.map(([k, l, f, c]) => `<button class="kp ${kk[0] === k ? 'on' : ''}" data-k="${k}"><b class="${c}">${N(nb.filter(f).length)}</b><span>${l}</span></button>`).join('')}</div>
        <div class="rtw"><table class="rtab"><thead><tr><th class="rk">#</th><th class="fz">Consumer</th><th>Unbilled / PROV</th><th>MR report</th><th>Meter reader</th><th>Load</th><th>Meter no.</th></tr></thead><tbody>${rows.map((r, i) => { const a = umrOf(r), m = ubMo(r);
          return `<tr class="rcr" data-i="${i}"><td class="rk">${i + 1}</td><td class="fz"><b>${esc(r.n)}</b><small>${esc(r.a)}</small>${r.mri ? `<small class="tag amber" style="margin:2px 0 0;display:inline-block">MRI ATR: ${esc(r.mri)}</small>` : ''}</td><td><span class="tag ${r._ub === 'PROV' ? 'amber' : 'red'}" style="margin:0">${ubTag(r)}</span> ${m === '' || m == null ? '' : esc(m) + ' m'}</td><td>${a ? repCell(a, 'MR') : '<span class="warnt">Not filled</span>'}</td><td>${esc(mrName(r.ag) || r.ag || "—")} ${callBtn(phoneOfMr(r.ag))}</td><td>${esc(r.l)} kW</td><td>${esc(r.sn || '')}</td></tr>`; }).join('') || '<tr><td colspan="7" class="mu" style="padding:16px">No consumers here</td></tr>'}</tbody></table></div>`;
      $('k59back').onclick = () => { st.sub = null; viewKw59(); };
      el.querySelectorAll('button.kp[data-k]').forEach((b) => (b.onclick = () => { st.kpi = b.dataset.k; viewKw59(); }));
      el.querySelectorAll('tr.rcr[data-i]').forEach((x) => (x.onclick = () => detail(rows[+x.dataset.i])));
      return;
    }
    const g = {}; for (const r of all) { const o = (g[r.s || ''] = g[r.s || ''] || { s: r.s || '', t: 0, b: 0, nb: 0, rep: 0 }); o.t++; if (k59nb(r)) { o.nb++; if (umrOf(r)) o.rep++; } else o.b++; }
    const SK = { nb: (x, y) => y.nb - x.nb, s: (x, y) => String(x.s).localeCompare(String(y.s)), p: (x, y) => (x.t ? x.b / x.t : 1) - (y.t ? y.b / y.t : 1) };
    const subs = Object.values(g).sort(SK[st.sk] || SK.nb);
    const T = subs.reduce((a, x) => ({ t: a.t + x.t, b: a.b + x.b, nb: a.nb + x.nb, rep: a.rep + x.rep }), { t: 0, b: 0, nb: 0, rep: 0 });
    const divs = [...new Set(all.map((r) => r.d).filter(Boolean))].sort().join(' · ');
    el.innerHTML = `<div class="rchead"><b>5–9 kW SBM bills — ${esc(divs || 'your division')}</b><span class="muted">non-smart · bill cycle not MRI / MD03 / QB03 · PROV = not billed · tap a red number for the list</span></div>
      <div class="kpis"><div class="kp"><b>${N(T.t)}</b><span>Total</span></div><div class="kp"><b class="good">${N(T.b)}</b><span>Billed · ${pc(T.b, T.t)}</span></div><button class="kp" id="k59all"><b class="bad">${N(T.nb)}</b><span>Not billed ›</span></button></div>
      <div class="ctl2"><select id="k59sort"><option value="nb" ${st.sk === 'nb' ? 'selected' : ''}>Sort: most not billed</option><option value="p" ${st.sk === 'p' ? 'selected' : ''}>Sort: lowest % billed</option><option value="s" ${st.sk === 's' ? 'selected' : ''}>Sort: substation A–Z</option></select></div>
      <div class="rtw"><table class="rtab narrow"><thead><tr><th>Substation</th><th>Total</th><th>Billed</th><th>Not billed</th><th>%</th></tr></thead><tbody>${subs.map((x, i) => `<tr><td><b>${esc(shortSub(x.s) || 'Unknown')}</b>${x.nb ? `<br><small class="muted">MR reported ${N(x.rep)}</small>` : ''}</td><td>${N(x.t)}</td><td>${N(x.b)}</td><td>${x.nb ? `<a href="#" class="k59nb" data-i="${i}"><b class="bad">${N(x.nb)}</b> ›</a>` : '0'}</td><td>${pc(x.b, x.t)}</td></tr>`).join('') || '<tr><td colspan="5" class="mu" style="padding:16px">No 5–9 kW SBM consumers</td></tr>'}
      ${subs.length ? `<tr><td><b>Total</b></td><td><b>${N(T.t)}</b></td><td><b>${N(T.b)}</b></td><td><b>${N(T.nb)}</b></td><td><b>${pc(T.b, T.t)}</b></td></tr>` : ''}</tbody></table></div>`;
    $('k59sort').onchange = (e) => { st.sk = e.target.value; viewKw59(); };
    $('k59all').onclick = () => { st.sub = ''; st.kpi = 'all'; viewKw59(); };
    el.querySelectorAll('a.k59nb').forEach((a) => (a.onclick = (e) => { e.preventDefault(); st.sub = subs[+a.dataset.i].s; st.kpi = 'all'; viewKw59(); }));
  }

  // ---- ADMIN: FIELD WORK SUMMARY -- every report the meter readers filled, and what happened after it
  const FS = { per: 'm', list: null };
  const FS_HOLD = { ae: 'AE — bill revision approval', clerk: 'Clerk — bill to make / revise', je_tdc: 'JE — TDC / PD to feed in CC&B', je_mcn: 'JE — meter change needed', je_site: 'JE — site report asked by clerk', mr_back: 'Meter reader — recheck asked by clerk', mr_visit: 'Meter reader — re-visit (house lock / not traceable)', mr_read: 'Meter reader — reading not given', other: 'Other / no action yet' };
  function fsCase(x, st) {
    const oc = OUTC.get(x.a + '|' + x.t);
    if (oc) return { done: oc === 'made' ? 'Bill made' : oc === 'billok' ? 'Bill OK (no revision)' : 'Bill revised' };
    if (!st || st.t !== x.t) return { done: 'Off the pending list' };
    const r = st.row;
    if (x.t === 'u') {
      const p = ubRep(r) || x;
      if (TDCPD.test(p.atr || '')) { const t = tdcOf(r); return t && newer(t, p) && !/^Not/.test(t.atr) ? { done: 'TDC / PD fed in CC&B' } : { hold: 'je_tdc' }; }
      const c = cmStat(r);
      if (c === 'made') return { done: 'Bill made' };
      if (c === 'back') return { hold: 'mr_back' };
      if (c === 'ready') return { hold: 'clerk' };
      if (c === 'info') return { hold: 'mr_visit' };
      return { hold: MCN_RE.test(p.atr || '') ? 'je_mcn' : 'mr_read' };
    }
    const v = rvStat(r);
    if (v === 'fixed') return { done: 'Bill revised' };
    if (v === 'made') return { hold: 'ae' }; // clerk marked revised: waits for the AE's approval
    if (v === 'billok') return { done: 'Bill OK (no revision)' };
    if (v === 'back') return { hold: 'je_site' };
    if (v === 'ready') return { hold: 'clerk' };
    const p = rcRep(r) || x;
    return { hold: meterDef(r) || MCN_RE.test(p.atr || '') ? 'je_mcn' : /^(House locked|Meter not found)/i.test(p.atr || '') ? 'mr_visit' : 'other' };
  }
  async function viewFieldSum() {
    await atrRefresh(); await loadOutcomes(); await findStatus(); const names = await nameMap();
    const el = $('view'); const today = todayIST(), mon = today.slice(0, 7);
    const d7 = new Date(Date.now() + 5.5 * 3600e3 - 6 * 86400e3).toISOString().slice(0, 10);
    const inPer = (d) => (FS.per === 't' ? d === today : FS.per === 'w' ? d >= d7 : FS.per === 'm' ? d.slice(0, 7) === mon : true);
    // one case per consumer and type: the latest meter reader report (MR report or supervisor correction)
    const last = new Map();
    for (const [k, x] of Object.entries(ATR.map)) { const [a, kind] = k.split('|'); const t = kind === 'umr' || kind === 'usr' ? 'u' : kind === 'dmr' || kind === 'dsr' ? 'd' : ''; if (!t) continue;
      const y = { ...x, a, kind, t, day: String(x.ts || '').slice(0, 10) }; const o = last.get(a + '|' + t); if (!o || String(y.ts) > String(o.ts)) last.set(a + '|' + t, y); }
    const users = MRD.users || [];
    const mrNameOf = (x) => { const u = x.uid ? users.find((v) => idKey(v.id) === idKey(x.uid)) : null; return (u && (u.name || u.id)) || x.by || '—'; };
    const all = [...last.values()].filter((x) => inPer(x.day)).map((x) => { const st = FIND.stat.get(x.a); const c = fsCase(x, st); const row = (st && st.row) || names.get(x.a) || {};
      return { ...x, ...c, n: row.n || (names.get(x.a) || {}).n || '', s: shortSub(row.s || (names.get(x.a) || {}).s || '') || 'Unknown', mrn: mrNameOf(x), age: repDays(x), row: st && st.t === x.t ? st.row : null }; });
    if (FS.list) return fsList(el, all, names);
    const done = all.filter((x) => x.done), hold = all.filter((x) => x.hold);
    const office = hold.filter((x) => /^(clerk|je_)/.test(x.hold)), field = hold.filter((x) => /^mr_/.test(x.hold) || x.hold === 'other');
    const pc = (a, b) => (b ? Math.round((a / b) * 100) + '%' : '—');
    const reasonOf = (x) => { const r = String(x.atr || '—').trim(); return x.t === 'u' ? (UB_REASONS.includes(r.toUpperCase()) ? r.toUpperCase() : /^(TDC|PD)$/i.test(r) ? r.toUpperCase() : r || '—') : r; };
    const funnel = (t, title, icon) => {
      const rs = all.filter((x) => x.t === t); const g = {};
      for (const x of rs) { const k = reasonOf(x); const o = (g[k] = g[k] || { k, n: 0, d: 0, h: 0 }); o.n++; if (x.done) o.d++; else o.h++; }
      const rows = Object.values(g).sort((a, b) => b.n - a.n);
      const D = rs.filter((x) => x.done).length;
      return `<div class="card" style="margin:10px 0"><div class="row"><b class="grow">${icon} ${title}</b><b>${N(rs.length)}</b><span class="muted" style="margin-left:4px">reports</span></div>
        <div class="muted" style="margin:2px 0 6px">Resolved <b class="good">${N(D)}</b> (${pc(D, rs.length)}) · Pending <b class="bad">${N(rs.length - D)}</b></div>
        <div style="overflow-x:auto"><table class="rtab narrow"><thead><tr><th>Reason found on site</th><th>Reports</th><th>Resolved</th><th>Pending</th></tr></thead><tbody>${rows.map((o) => `<tr class="rcr" data-fl="${t}|r|${esc(o.k)}"><td>${esc(o.k)}</td><td>${N(o.n)}</td><td class="good">${N(o.d)}</td><td class="${o.h ? 'bad' : ''}">${N(o.h)} ›</td></tr>`).join('') || '<tr><td colspan="4" class="mu">No reports</td></tr>'}</tbody></table></div></div>`;
    };
    const HK = Object.keys(FS_HOLD); const hc = (k) => hold.filter((x) => x.hold === k);
    const subs = {}; for (const x of all) { const o = (subs[x.s] = subs[x.s] || { s: x.s, n: 0, d: 0 }); o.n++; if (x.done) o.d++; }
    const subRows = Object.values(subs).sort((a, b) => (b.n - b.d) - (a.n - a.d));
    // meter readers: everyone with an MR login, plus anyone who reported
    const M2 = {}; const mg = (n) => (M2[nameKey(n)] = M2[nameKey(n)] || { name: n, n: 0, t: 0, w: 0, d: 0, h: 0, lastDay: '' });
    for (const u of users) if (String(u.role).toUpperCase() === 'MR') mg(u.name || u.id);
    const allTime = [...last.values()]; for (const x of allTime) { const o = mg(mrNameOf(x)); if (x.day > o.lastDay) o.lastDay = x.day; if (x.day === today) o.t++; if (x.day >= d7) o.w++; }
    for (const x of all) { const o = mg(x.mrn); o.n++; if (x.done) o.d++; else o.h++; }
    const mrs = Object.values(M2).sort((a, b) => b.n - a.n);
    const stale = (o) => !o.lastDay || repDaysD(o.lastDay) > 3;
    const days = {}; for (const x of [...last.values()]) if (x.day.slice(0, 7) === mon) days[x.day] = (days[x.day] || 0) + 1;
    const dl = Object.keys(days).sort(); const mx = Math.max(1, ...Object.values(days));
    const PER = [['t', 'Today'], ['w', 'Last 7 days'], ['m', 'This month'], ['a', 'All']];
    el.innerHTML = `<div class="rchead"><b>📊 Field Work Summary</b><span class="muted">meter reader reports and what happened after them · tap any number for the list</span></div>
      <div class="seg2">${PER.map(([k, l]) => `<button class="${FS.per === k ? 'on' : ''}" data-per="${k}">${l}</button>`).join('')}</div>
      <div class="kpis"><button class="kp" data-fl="*|all"><b>${N(all.length)}</b><span>Reports filled</span></button><button class="kp" data-fl="*|done"><b class="good">${N(done.length)}</b><span>Resolved · ${pc(done.length, all.length)}</span></button><button class="kp" data-fl="*|office"><b class="bad">${N(office.length)}</b><span>Pending — office (clerk / JE)</span></button><button class="kp" data-fl="*|field"><b class="warnt">${N(field.length)}</b><span>Pending — field (MR)</span></button></div>
      ${funnel('u', 'Bill not made (Unbilled / PROV)', '🧾')}${funnel('d', 'Bill made wrong (RDF / CDF)', '🛠')}
      <div class="card" style="margin:10px 0"><b>⏳ Where is the work stuck?</b><div style="overflow-x:auto"><table class="rtab narrow" style="margin-top:6px"><thead><tr><th>Pending with</th><th>Cases</th><th>Over 3 days</th></tr></thead><tbody>${HK.filter((k) => hc(k).length).map((k) => { const rs = hc(k), o3 = rs.filter((x) => x.age > 3).length; return `<tr class="rcr" data-fl="*|h|${k}"><td>${esc(FS_HOLD[k])}</td><td><b>${N(rs.length)}</b> ›</td><td class="${o3 ? 'bad' : ''}">${N(o3)}${o3 ? ' ⚠' : ''}</td></tr>`; }).join('') || '<tr><td colspan="3" class="mu">Nothing pending 🎉</td></tr>'}</tbody></table></div></div>
      <div class="card" style="margin:10px 0"><b>🏢 Substation-wise</b><div style="overflow-x:auto"><table class="rtab narrow" style="margin-top:6px"><thead><tr><th>Substation</th><th>Reports</th><th>Resolved</th><th>Pending</th><th>%</th></tr></thead><tbody>${subRows.map((o) => `<tr class="rcr" data-fl="*|s|${esc(o.s)}"><td>${esc(o.s)}</td><td>${N(o.n)}</td><td class="good">${N(o.d)}</td><td class="${o.n - o.d ? 'bad' : ''}">${N(o.n - o.d)} ›</td><td>${pc(o.d, o.n)}</td></tr>`).join('') || '<tr><td colspan="5" class="mu">No reports</td></tr>'}</tbody></table></div></div>
      <div class="card" style="margin:10px 0"><b>👷 Meter reader-wise</b><span class="muted"> · red = no report in the last 3 days</span><div style="overflow-x:auto"><table class="rtab narrow" style="margin-top:6px"><thead><tr><th>Meter reader</th><th>Reports</th><th>Today</th><th>7 days</th><th>Resolved</th><th>Pending</th><th>Last report</th></tr></thead><tbody>${mrs.map((o) => { const tel = (() => { const u = users.find((v) => nameKey(v.name) === nameKey(o.name)); return u ? telOf(u.m) || phoneOfMr(u.mr) : ''; })();
        return `<tr class="rcr" data-fl="*|m|${esc(o.name)}"><td><b class="notr ${stale(o) ? 'bad' : ''}">${esc(o.name)}</b>${tel && tel.length === 10 ? ` <a class="callb" href="tel:+91${tel}" onclick="event.stopPropagation()">📞</a>` : ''}</td><td>${N(o.n)}</td><td>${N(o.t)}</td><td>${N(o.w)}</td><td class="good">${N(o.d)}</td><td class="${o.h ? 'bad' : ''}">${N(o.h)}</td><td class="${stale(o) ? 'bad' : ''}">${o.lastDay ? esc(ddmmyyyy(o.lastDay)) : 'never'}</td></tr>`; }).join('')}</tbody></table></div></div>
      <div class="card" style="margin:10px 0"><b>📈 Reports filled per day (${MON3(mon)})</b><div style="margin-top:8px">${dl.map((d) => `<div class="row" style="gap:6px;font-size:12px;margin:2px 0"><span style="width:44px" class="muted">${esc(d.slice(8))}/${esc(d.slice(5, 7))}</span><span style="height:12px;border-radius:3px;background:#F59E0B;width:${Math.max(2, Math.round((days[d] / mx) * 220))}px"></span><b>${days[d]}</b></div>`).join('') || '<span class="muted">No reports this month</span>'}</div></div>
      ${pushCard()}
      <div class="muted" style="font-size:12px;margin:6px 0 16px">Resolved = proper bill made after the report (bill report), bill revised by the clerk, defect cleared, TDC / PD fed in CC&B, or the consumer is no longer on the unbilled / defective list. One case per consumer (latest report).</div>`;
    el.querySelectorAll('[data-per]').forEach((b) => (b.onclick = () => { FS.per = b.dataset.per; viewFieldSum(); }));
    el.querySelectorAll('[data-fl]').forEach((b) => (b.onclick = () => { FS.list = b.dataset.fl; viewFieldSum(); }));
  }

  const confirmInline = (btn) => { if (btn.dataset.sure) return true; btn.dataset.sure = 1; btn.textContent = 'Tap again to send to everyone'; setTimeout(() => { if (btn.isConnected && !btn.disabled) { delete btn.dataset.sure; btn.textContent = '📣 Send now'; } }, 5000); return false; };
  function pushCard() {
    const P = MRD.push; if (!P) return `<div class="card" style="margin:10px 0"><b>📣 Daily notifications (8:30 am)</b><div class="muted" style="margin-top:4px">Not started yet: paste the new Google script, deploy a new version, run "setupPush" once, then publish.</div></div>`;
    const on = new Set(P.on || []); const staff = (MRD.users || []).filter((u) => ['MR', 'CLERK', 'JE', 'TG2', 'SUP'].includes(String(u.role).toUpperCase()));
    const yes = staff.filter((u) => on.has(idKey(u.id))), no = staff.filter((u) => !on.has(idKey(u.id)));
    const L = P.last;
    return `<div class="card" style="margin:10px 0"><b>📣 Daily notifications (8:30 am)</b><div class="muted" style="margin:4px 0">Switched on by <b class="good">${N(yes.length)}</b> of ${N(staff.length)} staff${L ? ` · last sent ${esc(ddmmyyyy(String(L.ts).slice(0, 10)))} ${esc(String(L.ts).slice(11, 16))}: ${N(L.sent)} delivered${L.fail ? ', ' + N(L.fail) + ' failed' : ''}` : ''}</div>
      ${no.length ? `<details><summary class="muted">Not switched on yet (${N(no.length)}) — ask them to open the app and tap "चालू करें"</summary><div style="margin-top:6px;font-size:13px">${no.map((u) => `<span class="tag notr" style="margin:2px">${esc(u.name || u.id)} · ${esc(String(u.role).toUpperCase())}</span>`).join('')}</div></details>` : ''}
      <button class="btn sm" style="margin-top:8px" onclick="BWT.pushSendNow(this)">📣 Send now</button> <span class="muted" style="font-size:12px">sends the messages from the last publish to everyone switched on</span></div>`;
  }
  const repDaysD = (d) => Math.max(0, Math.round((new Date(todayIST()) - new Date(d)) / 86400000));
  function fsList(el, all, names) {
    const [t, k, v] = FS.list.split('|');
    let rs = all.filter((x) => t === '*' || x.t === t), title = '';
    if (k === 'r') { rs = rs.filter((x) => String(x.atr || '—').trim().toUpperCase() === String(v).toUpperCase()); title = (t === 'u' ? 'Bill not made · ' : 'Bill wrong · ') + v; }
    else if (k === 'done') { rs = rs.filter((x) => x.done); title = 'Resolved'; }
    else if (k === 'office') { rs = rs.filter((x) => x.hold && /^(clerk|je_)/.test(x.hold)); title = 'Pending with office (clerk / JE)'; }
    else if (k === 'field') { rs = rs.filter((x) => x.hold && !/^(clerk|je_)/.test(x.hold)); title = 'Pending in the field (meter readers)'; }
    else if (k === 'h') { rs = rs.filter((x) => x.hold === v); title = FS_HOLD[v]; }
    else if (k === 's') { rs = rs.filter((x) => x.s === v); title = 'Substation · ' + v; }
    else if (k === 'm') { rs = rs.filter((x) => nameKey(x.mrn) === nameKey(v)); title = 'Meter reader · ' + v; }
    else title = 'All reports';
    rs.sort((a, b) => (a.done ? 1 : 0) - (b.done ? 1 : 0) || b.age - a.age);
    el.innerHTML = `<button class="btn sm" id="fsback">← Summary</button><div class="rchead" style="margin-top:8px"><b>${esc(title)}</b><span class="muted">${N(rs.length)} cases · pending first, oldest first · tap to open</span></div>
      <div class="rtw"><table class="rtab"><thead><tr><th class="fz">Consumer</th><th>Type</th><th>MR found</th><th>Status now</th><th>Days</th><th>Meter reader</th><th>Substation</th></tr></thead><tbody>${rs.slice(0, 500).map((x, i) => `<tr class="rcr" data-i="${i}"><td class="fz"><b>${esc(x.n || '—')}</b><small>${esc(x.a)}</small></td><td><span class="tag ${x.t === 'd' ? 'red' : 'amber'}" style="margin:0">${x.t === 'd' ? 'Bill wrong' : 'Bill not made'}</span></td><td>${esc(x.atr || '')}${x.kwh !== '' && x.kwh != null ? '<br><small>' + N(+x.kwh) + ' kWh</small>' : ''}</td><td>${x.done ? `<span class="tag green" style="margin:0">✓ ${esc(x.done)}</span>` : `<span class="bad">${esc(FS_HOLD[x.hold] || '')}</span>`}</td><td class="${!x.done && x.age > 3 ? 'bad' : ''}">${N(x.age)}</td><td class="notr">${esc(x.mrn)}</td><td>${esc(x.s)}</td></tr>`).join('') || '<tr><td colspan="7" class="mu" style="padding:16px">Nothing here</td></tr>'}</tbody></table></div>${rs.length > 500 ? '<div class="muted">First 500 shown</div>' : ''}`;
    $('fsback').onclick = () => { FS.list = null; viewFieldSum(); };
    el.querySelectorAll('tr.rcr[data-i]').forEach((tr) => (tr.onclick = () => { const x = rs[+tr.dataset.i]; S.tab === 'fsum' && openRep(x, names); }));
  }
  function ubView(x, title, verified) {
    if (!x) return `<div class="rcbox"><b>${title}</b><div class="muted" style="margin-top:6px">Not filled yet</div></div>`;
    const kv = (k, v, u) => (v === '' || v == null ? '' : `<div class="k">${k}</div><div><b>${esc(v)}${u ? ' ' + u : ''}</b></div>`);
    return `<div class="rcbox ${verified ? 'ver' : ''}"><div class="row"><b class="grow">${title}</b>${verified ? '<span class="tag green">verified</span>' : ''}</div>${stampOf(x)}<div class="kv" style="margin-top:6px"><div class="k">Reason</div><div><span class="tag red">${esc(x.atr)}</span></div>${kv(/SMART/i.test(x.atr || '') ? 'Smart meter no.' : 'New meter no.', x.smn)}<div class="k">Meter no.</div><div>${esc(x.mno || '—')}</div>${kv('Import', x.kwh, 'kWh')}${kv('Export', x.exp, 'kWh')}${kv('Net', x.net, 'kWh')}${kv('MD', x.md, 'kW')}${x.rem ? `<div class="k">Remark</div><div>${esc(x.rem)}</div>` : ''}</div><div class="row" style="margin-top:6px">${fileBtns(x)}</div></div>`;
  }
  // supervisor: optional ✓ Verify or ✏ Edit of the meter reader's report (nothing waits for it)
  function supNote(r, raw, sup) {
    const v = atrOk(r, 'svf'); const cur = later(raw, sup); let h = '';
    if (sup && cur === sup) h += `<div class="rcbox supn">✏ <b>Corrected by supervisor</b> ${stampOf(sup)}${raw ? `<br><span class="muted">Meter reader's original: ${esc(raw.atr || '')}${raw.kwh !== '' && raw.kwh != null ? ' · ' + esc(raw.kwh) + ' kWh' : ''} · ${esc(raw.by || '')} · ${ddmmyyyy(String(raw.ts).slice(0, 10))}</span>` : ''}</div>`;
    if (v && cur && String(v.ts) >= String(cur.ts)) h += `<div class="rcbox supn">✓ <b>Verified by supervisor</b> ${stampOf(v)}</div>`;
    return h;
  }
  const supBar = (r, cur) => (cur ? `<div class="clb" style="margin-top:10px"><button class="btn sm primary" onclick="BWT.supVerify()">✓ Verify</button><button class="btn sm" onclick="document.getElementById('supform').hidden=false;this.parentNode.hidden=true">✏ Edit</button></div>` : '<div class="muted" style="margin-top:8px">No meter reader report yet.</div>');
  function ubBoxes(r) {
    const a = umrOf(r), b = ujrOf(r); const role = USER ? USER.role : ROLE;
    const top = r._find && !r._ub ? '' : `<div class="row" style="margin-top:12px;gap:6px"><span class="tag ${r._ub === 'PROV' ? 'amber' : 'red'}">${r._carry ? MON3(r._carry) + ' ' : ''}${r._ub === 'PROV' ? 'PROV BILLED' : 'UNBILLED'}${ubMo(r) !== '' && ubMo(r) != null ? ' · ' + esc(ubMo(r)) + ' months' : ''}</span></div>`;
    const cbk = ubBill(r); const askBack = cbk && cbk.atr === 'Need recheck' && newer(cbk, ubRep(r)) ? `<div class="rcbox" style="border-color:#C62828"><span class="tag red">Clerk asks recheck</span> ${esc(cbk.rem || '')}<br>${stampOf(cbk)}</div>` : '';
    const view = top + askBack + `<div class="rep2">${ubView(a, 'Meter reader report', false)}${ubView(b, 'JE / TG2 report', true)}</div>` + supNote(r, atrOk(r, 'umr'), atrOk(r, 'usr'));
    if (!MRD.atr) return view + '<div class="muted">ATR entry is not switched on yet.</div>';
    const kind = role === 'mr' || role === 'admin' ? 'umr' : role === 'je' || role === 'tg2' ? 'ujr' : role === 'sup' ? 'usr' : '';
    if (!kind) return view;
    if (kind === 'usr' && !a) return view + supBar(r, a);
    const x = kind === 'ujr' ? b : a;
    MEDIA.photos = []; MEDIA.video = null; PH_KIND = kind;
    return view + (kind === 'usr' ? supBar(r, a) : '') + `<div class="card dl" id="supform" ${kind === 'usr' ? 'hidden' : ''} style="margin-top:10px"><b>${kind === 'usr' ? 'Correct the meter reader report' : (x ? 'Update ' : 'Fill ') + (kind === 'umr' ? 'meter reader report' : 'JE / TG2 report')}</b>${kind === 'ujr' && a && !b ? ' <span class="muted">(fill only if you find the MR report wrong)</span>' : ''}
      <label class="fl">Reason bill not made</label><select id="ssel" style="width:100%" onchange="BWT.newm(this.value)"><option value="">Choose reason…</option>${UB_REASONS.map((o) => `<option ${x && x.atr === o ? 'selected' : ''}>${o}</option>`).join('')}</select>
      ${newmBox(x)}
      <label class="fl">Meter no. (as seen on site)</label><input id="smno" style="width:100%" placeholder="Meter no." value="${esc((x && x.mno) || r.sn || '')}">
      ${readIn(x)}
      <label class="fl">Detailed remark</label><textarea id="srem" rows="3" maxlength="1000" style="width:100%" placeholder="साइट पर पाई गई कमी यहाँ लिखें">${x ? esc(x.rem || '') : ''}</textarea>
      ${phLabel()}<div class="row" style="gap:8px"><label class="phl grow" style="margin:4px 0"><input type="file" id="sph" accept="image/*" capture="environment" onchange="BWT.addPhoto(this)"><span>📷 Camera</span></label><label class="phl grow" style="margin:4px 0"><input type="file" id="sphg" accept="image/*" multiple onchange="BWT.addPhoto(this)"><span>🖼️ Gallery</span></label></div><div id="sphs" class="thumbs"></div>
      <div class="muted" style="margin-top:8px">Video (one short video)</div><div class="row" style="gap:8px"><button class="phl grow" style="margin:4px 0" type="button" onclick="BWT.recVideo()">🎥 Camera</button><label class="phl grow" style="margin:4px 0">🖼️ Gallery<input type="file" id="svf" accept="video/*" style="display:none" onchange="BWT.pickVideo(this)"></label></div><input type="file" id="svc" accept="video/*" capture="environment" style="display:none" onchange="BWT.pickVideo(this)"><div class="muted" style="font-size:12px">Camera records up to 20 s · gallery video up to 8 MB</div>
      <div id="svid" class="muted" style="margin-top:6px"></div>
      <button class="btn primary block" id="sgo" style="margin-top:10px" onclick="BWT.saveSite('${kind}')">✓ Save</button></div>`;
  }
  // ---- SEARCH & REPORT: find any non-smart consumer (account no., meter no., name, address, mobile) and fill a site
  // report in advance. The reporter first chooses the type: "Bill not made" (unbilled / PROV) or "Bill made wrong"
  // (RDF / CDF). The report is kept by account, so when the consumer later shows up in a list it is already there.
  const FIND = { q: '', type: {}, stat: null };
  async function findStatus() {
    if (FIND.stat) return FIND.stat;
    const m = new Map();
    const put = (a, v) => { if (!m.has(a)) m.set(a, v); };
    for (const r of await getRows('issues')) { if (isRC(r) && r.rv !== 'Resolved') put(r.a, { t: 'd', lbl: rcDefs(r).join(' / ') + ' bill', row: r }); else if (U(r.bb) === 'PROV') put(r.a, { t: 'u', lbl: 'PROV billed', row: { ...r, _ub: 'PROV', isd: undefined } }); }
    for (const r of await getRows('unbilled')) put(r.a, { t: 'u', lbl: 'Unbilled', row: { ...r, _ub: 'UNBILLED' } });
    { let jr = []; try { jr = await getRows('jrep'); } catch (e) { try { jr = await getRows('jrep2'); } catch (e2) { /* older data */ } } for (const r of jr) put(r.a, { t: 'd', lbl: 'Bill made wrong — with clerk / AE', row: r }); }
    for (const r of await getRows('carry')) { const mo = MON3(r._carry); if (r.k === 'D') put(r.a, { t: 'd', lbl: mo + ' pending ' + rcDefs(r).join(' / '), row: r }); else put(r.a, { t: 'u', lbl: mo + ' pending ' + (r.k === 'P' ? 'PROV' : 'unbilled'), row: { ...r, _ub: r.k === 'P' ? 'PROV' : 'UNBILLED', isd: undefined } }); }
    return (FIND.stat = m);
  }
  async function findRows() {
    let rows = await getRows('find');
    if (USER && USER.role === 'je') rows = rows.filter((r) => nameKey(r.je) === nameKey(USER.name));
    else if (USER && USER.role === 'tg2') rows = USER.subs && USER.subs.length ? rows.filter((r) => subIn(USER.subs, r.s)) : [];
    else if (USER && USER.role === 'sup') rows = rows.filter(supOk);
    if (S.div) rows = rows.filter((r) => r.d === S.div);
    return rows;
  }
  async function viewFind() {
    await atrRefresh();
    const el = $('view');
    el.innerHTML = `<div class="rchead"><b>🔍 Search consumer and fill site report</b></div>
      <input id="fq" type="search" style="width:100%;font-size:16px" placeholder="Account no., meter no., name, address or mobile" value="${esc(FIND.q)}" autocomplete="off">
      <div class="muted" style="font-size:12px;margin:4px 0 8px">Type at least 3 letters or digits.</div><div id="flist"><div class="muted">Loading consumers…</div></div>`;
    let rows, stat;
    try { [rows, stat] = await Promise.all([findRows(), findStatus()]); } catch (e) { $('flist').innerHTML = '<div class="bad">Could not load the consumer list. Check the internet and open this page again.</div>'; return; }
    const show = () => {
      const q = FIND.q.trim().toUpperCase(); const box = $('flist'); if (!box) return;
      if (q.replace(/\s/g, '').length < 3) { box.innerHTML = `<div class="muted">${N(rows.length)} consumers ready to search.</div>${newCaseBtn()}`; bindNew(box); return; }
      const toks = q.split(/\s+/).filter(Boolean); const dig = /^\d+$/.test(q);
      const hit = [];
      for (const r of rows) {
        let ok;
        if (dig) ok = String(r.a).includes(q) || String(r.sn || '').toUpperCase().includes(q) || String(r.m || '').includes(q);
        else { const hay = (r.n + ' ' + r.ad + ' ' + r.sn).toUpperCase(); ok = toks.every((t) => hay.includes(t)); }
        if (ok) { hit.push(r); if (hit.length >= 60) break; }
      }
      box.innerHTML = (hit.length ? hit.map((r, i) => { const st = stat.get(r.a); const rep = atrOk({ ...r, _find: 1 }, 'umr') || atrOk({ ...r, _find: 1 }, 'dmr') || atrOk({ ...r, _find: 1 }, 'ujr') || atrOk({ ...r, _find: 1 }, 'dsite');
        return `<div class="frow" data-i="${i}"><div class="grow"><b>${esc(r.n)}</b><div class="muted" style="font-size:13px">${esc(r.a)} · meter ${esc(r.sn)} · ${esc(r.l)} kW</div><div class="muted" style="font-size:12px">${esc(String(r.ad || '').slice(0, 70))}</div></div><div style="text-align:right">${st ? `<span class="tag ${st.t === 'd' ? 'red' : 'amber'}">${esc(st.lbl)}</span>` : ''}${rep ? '<br><span class="tag green">report filled</span>' : ''}</div></div>`; }).join('') + (hit.length >= 60 ? '<div class="muted" style="margin:8px 0">Showing the first 60 — type more to narrow down.</div>' : '')
        : '<div class="muted" style="margin:8px 0">No consumer found.</div>') + newCaseBtn();
      box.querySelectorAll('.frow').forEach((x) => (x.onclick = () => { const r = hit[+x.dataset.i]; const st = stat.get(r.a); detail({ ...(st ? st.row : {}), ...r, t: (st && st.row.t) || r.t, _find: 1, _ub: st && st.t === 'u' ? st.row._ub : undefined, _carry: st ? st.row._carry : undefined, bd: st ? st.row.bd : undefined, df: st ? st.row.df : '', isd: st && st.t === 'd' ? 1 : undefined, rv: st ? st.row.rv : '' }); }));
      bindNew(box);
    };
    const inp = $('fq'); let tm;
    inp.oninput = () => { FIND.q = inp.value; clearTimeout(tm); tm = setTimeout(show, 200); };
    show();
  }
  const newCaseBtn = () => !MRD.newCase ? '' : `<button class="btn block" id="fnew" style="margin-top:12px">➕ New site case (consumer not in the list)</button>`;
  function bindNew(box) {
    const b = box.querySelector('#fnew'); if (!b) return;
    b.onclick = () => { const q = FIND.q.trim(); const a = /^\d{6,}$/.test(q) ? q : 'NEW' + Date.now().toString().slice(-8); detail({ a, n: /^\d+$/.test(q) ? '' : q.toUpperCase(), ad: '', sn: '', s: '', l: '', _find: 1, _new: 1 }); };
  }
  function findBoxes(r) {
    const st = FIND.stat && FIND.stat.get(r.a);
    const auto = st ? st.t : '';
    const t = FIND.type[r.a] || auto;
    const role = USER ? USER.role : ROLE;
    const can = ['mr', 'je', 'tg2', 'admin'].includes(role);
    const head = `<div class="rcbox" style="margin-top:12px"><b>This month</b><div style="margin-top:6px">${st ? `<span class="tag ${st.t === 'd' ? 'red' : 'amber'}">${esc(st.lbl)}</span>` : '<span class="tag">Not in any list yet</span> <span class="muted">— your report will be attached automatically if the bill comes out wrong or is not made.</span>'}</div></div>
      ${r._new ? `<div class="card dl" style="margin-top:10px"><b>New site case</b><label class="fl">Consumer name</label><input id="nname" style="width:100%" placeholder="Name on site" value="${esc(r.n || '')}"><label class="fl">Address / landmark</label><input id="naddr" style="width:100%" placeholder="House no., street, landmark"><div class="muted" style="font-size:12px;margin-top:4px">Account no. is optional. These go to the office as "New site case".</div></div>` : ''}
      ${can ? `<div class="rcbox" style="margin-top:10px"><b>What are you reporting?</b><div class="row" style="gap:8px;margin-top:8px"><button class="btn grow ${t === 'u' ? 'primary' : ''}" onclick="BWT.ftype('${esc(r.a)}','u')">Bill not made</button><button class="btn grow ${t === 'd' ? 'primary' : ''}" onclick="BWT.ftype('${esc(r.a)}','d')">Bill made wrong</button></div>${auto && t !== auto ? '<div class="warnt" style="margin-top:6px">Note: this consumer is in the ' + (auto === 'd' ? 'RDF / CDF' : 'unbilled / PROV') + ' list.</div>' : ''}</div>` : ''}`;
    if (!t) return head + `<div class="rep2" style="margin-top:10px">${ubView(umrOf(r), 'MR report (bill not made)', false)}${repView(mrOf(r), 'MR report (bill made wrong)', false)}</div>`;
    const rr = { ...r, _ub: r._ub || (t === 'u' ? '' : undefined) };
    return head + (t === 'u' ? ubBoxes(rr) : rcBoxes({ ...rr, df: r.df || '' }));
  }
  // ---- MY WORK (meter reader / JE / TG2): all reports this person filled, newest first, grouped by date.
  // FIELD REPORTS (admin / supervisor): every reporter with counts for today and this month; tap a name for his list.
  // supervisor: Substations cell = DIV233511 / DIV233512 (one division) or BOTH / empty (both divisions)
  const supOk = (r) => { const t = [].concat((USER && USER.subs) || []).join(',').toUpperCase(); const ds = t.match(/DIV\d+/g); return !ds || /BOTH/.test(t) || ds.includes(String(r.d || '').toUpperCase()); };
  const MW = { who: null, f: 'm', q: '', sk: 'm', sd: -1, ty: '', st: '', d1: '', d2: '' };
  const REP_KINDS = { umr: 'u', ujr: 'u', dmr: 'd', dsite: 'd' };
  const todayIST = () => new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Kolkata' });
  async function nameMap() {
    if (MW.names) return MW.names;
    const m = new Map();
    for (const k of ['find', 'issues', 'unbilled', 'carry']) { try { for (const r of await getRows(k)) if (!m.has(r.a)) m.set(r.a, r); } catch (e) { /* not available for this login */ } }
    return (MW.names = m);
  }
  function allReports() {
    const out = [];
    for (const [k, x] of Object.entries(ATR.map)) { const [a, kind] = k.split('|'); if (REP_KINDS[kind]) out.push({ ...x, a, kind, t: REP_KINDS[kind], day: String(x.ts || '').slice(0, 10) }); }
    return out.sort((p, q) => String(q.ts).localeCompare(String(p.ts)));
  }
  const repOf = (x, u) => (x.uid ? x.uid === u.key : nameKey(x.by) === nameKey(u.name));
  let OUTC = new Map();
  async function loadOutcomes() { try { OUTC = new Map((await getRows('outcome')).map((r) => [r.a + '|' + r.k, r.o])); } catch (e) { OUTC = new Map(); } }
  function repTable(reps, names) {
    if (!reps.length) return '<div class="muted" style="padding:16px">No reports yet.</div>';
    let html = '', day = '';
    reps.forEach((x, i) => {
      if (x.day !== day) { day = x.day; const n = reps.filter((y) => y.day === day).length; html += `<tr class="rg"><td colspan="6" class="fz" style="background:#F2F5F9"><b>${day === todayIST() ? 'Today, ' : ''}${esc(ddmmyyyy(day))}</b> · ${n} report${n === 1 ? '' : 's'}</td></tr>`; }
      const c = names.get(x.a) || {}; const nm = c.n || (String(x.rem || '').startsWith('NEW SITE CASE:') ? String(x.rem).slice(15).split('|')[0].trim() + ' (new)' : '—');
      const ph = String(x.ph || '').split(',').filter(Boolean).length;
      const oc = OUTC.get(x.a + '|' + x.t);
      html += `<tr class="rcr" data-i="${i}"><td class="fz"><b>${esc(nm)}</b><small>${esc(x.a)}</small></td><td><span class="tag ${x.t === 'd' ? 'red' : 'amber'}" style="margin:0">${x.t === 'd' ? 'Bill made wrong' : 'Bill not made'}</span>${oc ? `<br><span class="tag green" style="margin:4px 0 0">${oc === 'made' ? 'Bill made ✓' : oc === 'billok' ? 'Bill OK ✓' : 'Bill revised ✓'}</span>` : `<br><span class="muted" style="font-size:11.5px">Pending</span>`}</td><td>${esc(x.atr)}</td><td>${x.kwh !== '' && x.kwh != null ? N(+x.kwh) + ' kWh' : '—'}</td><td>${esc(String(x.ts || '').slice(11, 16))}</td><td>${ph ? '📷 ' + ph : ''}${x.vd ? ' 🎥' : ''}${!ph && !x.vd ? '—' : ''}</td></tr>`;
    });
    return `<div class="rtw"><table class="rtab"><thead><tr><th class="fz">Consumer</th><th>Type</th><th>Reason</th><th>Reading</th><th>Time</th><th>Photo</th></tr></thead><tbody>${html}</tbody></table></div>`;
  }
  async function openRep(x, names) {
    await findStatus();
    const c = names.get(x.a) || { a: x.a, n: String(x.rem || '').startsWith('NEW SITE CASE:') ? String(x.rem).slice(15).split('|')[0].trim() : '' };
    FIND.type[x.a] = x.t;
    const st = FIND.stat.get(x.a);
    detail({ ...(st ? st.row : {}), ...c, a: x.a, _find: 1, _ub: st && st.t === 'u' ? st.row._ub : undefined, _carry: st ? st.row._carry : undefined, bd: st ? st.row.bd : undefined, df: st ? st.row.df : '', isd: st && st.t === 'd' ? 1 : undefined, rv: st ? st.row.rv : '', _new: !names.get(x.a) && String(x.rem || '').startsWith('NEW SITE CASE:') ? 1 : undefined });
  }
  async function repListView(el, reps, title, back) {
    const names = await nameMap(); await loadOutcomes(); const today = todayIST(), mon = today.slice(0, 7);
    const nT = reps.filter((x) => x.day === today).length, nM = reps.filter((x) => x.day.slice(0, 7) === mon).length;
    const draw = () => {
      const q = MW.q.trim().toUpperCase();
      const ocOf = (x) => OUTC.get(x.a + '|' + x.t) || '';
      let rs = reps.filter((x) => (MW.f === 't' ? x.day === today : MW.f === 'm' ? x.day.slice(0, 7) === mon : true));
      if (MW.ty) rs = rs.filter((x) => x.t === MW.ty);
      if (MW.st) rs = rs.filter((x) => (MW.st === 'pend' ? !ocOf(x) : MW.st === 'done' ? /made|revised/.test(ocOf(x)) : ocOf(x) === MW.st));
      if (MW.d1) rs = rs.filter((x) => x.day >= MW.d1); if (MW.d2) rs = rs.filter((x) => x.day <= MW.d2);
      if (q) rs = rs.filter((x) => (x.a + ' ' + ((names.get(x.a) || {}).n || '') + ' ' + x.atr + ' ' + (x.rem || '')).toUpperCase().includes(q));
      el.innerHTML = `${back ? `<button class="btn sm" id="mwback" style="margin-bottom:8px">← All reporters</button>` : ''}<div class="rchead"><b>${esc(title)}</b></div>
        <div class="kpis"><button class="kp ${MW.f === 't' ? 'on' : ''}" data-f="t"><b>${N(nT)}</b><span>Filled today</span></button><button class="kp ${MW.f === 'm' ? 'on' : ''}" data-f="m"><b>${N(nM)}</b><span>Filled this month</span></button><button class="kp ${MW.f === 'a' ? 'on' : ''}" data-f="a"><b>${N(reps.length)}</b><span>${back ? 'All reports' : 'All my reports'}</span></button></div>
        <div class="row" style="gap:8px;margin:6px 0"><input id="mwq" type="search" class="grow" placeholder="Search in these reports" value="${esc(MW.q)}"><button class="btn sm" id="mwdl">⬇ Excel</button></div>
        <div class="row" style="gap:6px;margin:0 0 6px;flex-wrap:wrap"><select id="mwty" style="width:auto;flex:1"><option value="">All types</option><option value="u" ${MW.ty === 'u' ? 'selected' : ''}>Bill not made</option><option value="d" ${MW.ty === 'd' ? 'selected' : ''}>Bill made wrong</option></select><select id="mwst" style="width:auto;flex:1"><option value="">All status</option><option value="pend" ${MW.st === 'pend' ? 'selected' : ''}>Pending</option><option value="done" ${MW.st === 'done' ? 'selected' : ''}>Bill made / revised</option><option value="billok" ${MW.st === 'billok' ? 'selected' : ''}>Bill OK</option></select></div>
        <div class="row" style="gap:6px;margin:0 0 6px"><span class="muted">From</span><input type="date" id="mwd1" value="${esc(MW.d1)}" style="flex:1"><span class="muted">to</span><input type="date" id="mwd2" value="${esc(MW.d2)}" style="flex:1"></div>
        <div class="muted" style="font-size:12px;margin-bottom:4px">${N(rs.length)} reports · newest first · tap a row to open</div>${repTable(rs, names)}`;
      el.querySelectorAll('button.kp[data-f]').forEach((b) => (b.onclick = () => { MW.f = b.dataset.f; draw(); }));
      const qi = el.querySelector('#mwq'); let tm; qi.oninput = () => { MW.q = qi.value; clearTimeout(tm); tm = setTimeout(() => { draw(); const n = document.getElementById('mwq'); if (n) { n.focus(); n.setSelectionRange(n.value.length, n.value.length); } }, 300); };
      el.querySelectorAll('tr.rcr[data-i]').forEach((t) => (t.onclick = () => openRep(rs[+t.dataset.i], names)));
      [['mwty', 'ty'], ['mwst', 'st'], ['mwd1', 'd1'], ['mwd2', 'd2']].forEach(([id, k]) => { const e2 = el.querySelector('#' + id); e2.onchange = () => { MW[k] = e2.value; if (k === 'd1' || k === 'd2') MW.f = 'a'; draw(); }; });
      el.querySelector('#mwdl').onclick = async () => { const fmt = { cols: [{ h: 'Date', w: 11, f: (x) => ddmmyyyy(x.day) }, { h: 'Time', w: 7, f: (x) => String(x.ts || '').slice(11, 16) }, { h: 'Account', w: 13, f: (x) => x.a }, { h: 'Consumer', w: 26, f: (x) => (names.get(x.a) || {}).n || '' }, { h: 'Substation', w: 20, f: (x) => (names.get(x.a) || {}).s || '' }, { h: 'Type', w: 15, f: (x) => (x.t === 'd' ? 'Bill made wrong' : 'Bill not made') }, { h: 'Reason', w: 22, f: (x) => x.atr }, { h: 'Meter no.', w: 13, f: (x) => x.mno || '' }, { h: 'New meter no.', w: 13, f: (x) => x.smn || '' }, { h: 'Import kWh', w: 10, f: (x) => x.kwh ?? '' }, { h: 'Export kWh', w: 10, f: (x) => x.exp ?? '' }, { h: 'Net kWh', w: 9, f: (x) => x.net ?? '' }, { h: 'MD kW', w: 7, f: (x) => x.md ?? '' }, { h: 'Remark', w: 34, f: (x) => x.rem || '' }, { h: 'By', w: 18, f: (x) => x.by || '' }, { h: 'Status', w: 18, f: (x) => { const o = ocOf(x); return o === 'made' ? 'Bill made' : o === 'revised' ? 'Bill revised' : o === 'billok' ? 'Bill OK' : 'Pending'; } }] };
        saveBlob(await xlsxBlob(fmt, rs), fname(title) + '.xlsx'); };
      const b = el.querySelector('#mwback'); if (b) b.onclick = () => { MW.who = null; viewMyWork(); };
    };
    draw();
  }
  // ------------------------------------------------------------ CLERK: bills to make / bills to revise (filled from the site reports)
  const UB_INFO = /^(TDC|PD|NOT TRACEABLE|HOUSE LOCK)$/i; // reasons with no bill to make yet
  const newer = (x, y) => !!x && (!y || String(x.ts) >= String(y.ts));
  const ubRep = (r) => { const a = umrOf(r), b = ujrOf(r); return b && newer(b, a) ? { ...b, who: 'JE' } : a ? { ...a, who: 'MR' } : null; };
  const rcRep = (r) => { const a = mrOf(r), b = jeOf(r); return b && newer(b, a) ? { ...b, who: 'JE' } : a ? { ...a, who: 'MR' } : null; };
  const ubBill = (r) => atrOk(r, 'ubill');
  // a bill can be made / revised only from a report that gives a reading (and the new meter no. when the meter was changed)
  const hasRead = (p) => !!p && p.kwh !== '' && p.kwh != null && (!NEWM_RE.test(p.atr || '') || !!p.smn);
  const MCN_RE = /METER DEFECTIVE|Meter defective|Display off|Meter burnt/i; // meter change needed
  const ntTag = (r) => (r.nt ? `<span class="tag teal">${r.nt === 'NB' ? 'Net billing' : 'Net metering'}</span>` : '');
  // where a clerk's case stands: ready | info | back (sent for recheck) | made (bill made / revised) | fixed | norep
  const aeBack = (r, b) => { const x = ATR.map[r.a + '|aebr']; return x && x.atr === 'Referred back' && b && newer(x, b) ? x : null; };
  const cmStat = (r) => { const p = ubRep(r), b = ubBill(r); if (aeBack(r, b)) return 'aeback'; if (b && newer(b, p)) return b.atr === 'Bill made' ? 'made' : 'back'; if (!p) return 'norep'; return UB_INFO.test(p.atr) ? 'info' : hasRead(p) ? 'ready' : 'wait'; };
  const repWaits = (r) => { const p = rcRep(r), b = billOf(r); return !!p && !(b && newer(b, p)); };
  const rvStat = (r) => { if (r.rv === 'Resolved' && !repWaits(r)) return 'fixed'; const b = billOf(r), p = rcRep(r); if (aeBack(r, b)) return 'aeback'; if (r._bc) return b && newer(b, atrOk(r, 'bchk')) ? (b.atr === 'Site report required' ? 'back' : 'made') : 'ready'; if (b && newer(b, p)) return b.atr === 'Site report required' ? 'back' : isOK(b) ? 'billok' : 'made'; return !p ? (r.ty === 'Smart' ? 'ready' : 'norep') : hasRead(p) ? 'ready' : 'wait'; };
  const clsOf = { wait: 'info', aeback: 'back', billok: 'fixed' };
  const repDays = (p) => (p ? Math.max(0, Math.round((new Date(todayIST()) - new Date(String(p.ts).slice(0, 10))) / 86400000)) : 0);
  async function clerkUbRows() {
    const C2 = (await getRows('carry')).filter((r) => r.k === 'U' || r.k === 'P').map((r) => ({ ...r, _ub: r.k === 'U' ? 'UNBILLED' : 'PROV', isd: undefined }));
    const inC = new Set(C2.map((r) => r.a));
    const U2 = (await getRows('unbilled')).map((r) => ({ ...r, _ub: 'UNBILLED' }));
    const P2 = (await getRows('issues')).filter((r) => U(r.bb) === 'PROV').map((r) => ({ ...r, _ub: 'PROV', isd: undefined }));
    const rows = C2.concat(U2.filter((r) => !inC.has(r.a)), P2.filter((r) => !inC.has(r.a))).filter((r) => !isTD(r));
    return USER && USER.role === 'clerk' ? rows.filter((r) => nameKey(r.cl) === nameKey(USER.name)) : rows;
  }
  const CLS = { m: { f: 'ready', q: '', so: 1, mon: 0, n: 100 }, r: { f: 'ready', q: '', so: 1, mon: 0, n: 100 } };
  let CLROWS = [];
  function clCard(r, i, mode) {
    const p = mode === 'm' ? ubRep(r) : rcRep(r); const st = mode === 'm' ? cmStat(r) : rvStat(r); const b = mode === 'm' ? ubBill(r) : billOf(r);
    const m = ubMo(r);
    const tag = mode === 'm' ? `<span class="tag amber">${r._carry ? MON3(r._carry) + ' · ' : ''}${r._ub === 'PROV' ? 'PROV' : 'Unbilled'}${m !== '' && m != null ? ' ' + esc(m) + ' m' : ''}</span>` : `<span class="tag red">${r._carry ? MON3(r._carry) + ' · ' : ''}${r._bc ? 'Bill check · ₹' + N(r.ca) : rcDefs(r).join(' / ')}${r.bd ? ' · ' + ddmmyyyy(String(r.bd).slice(0, 10)) : ''}</span>${r.ty === 'Smart' && !p ? ' <span class="tag blue">Smart meter — reading from CC&B / MDM, no site report needed</span>' : ''}`;
    const rd = (k, v, u) => (v === '' || v == null ? '' : `${k} <b class="notr">${esc(v)}</b>${u ? ' ' + u : ''}`);
    const reading = p ? [rd('Imp', p.kwh), rd('Exp', p.exp), rd('Net', p.net), rd('MD', p.md, 'kW')].filter(Boolean).join(' · ') : '';
    const ph = p ? String(p.ph || '').split(',').filter(Boolean).length : 0;
    const status = st === 'made' ? `<span class="tag green">${esc(b.atr)} · ${ddmmyyyy(String(b.ts).slice(0, 10))}</span><span class="muted">waiting for next data</span>`
      : st === 'fixed' ? '<span class="tag green">Corrected ✓</span>'
      : st === 'billok' ? `<span class="tag green">Bill OK · ${ddmmyyyy(String(b.ts).slice(0, 10))}</span>${b.rem ? `<span class="muted notr">${esc(b.rem)}</span>` : ''}`
      : st === 'wait' ? `<span class="tag">${MCN_RE.test(p.atr || '') ? 'Meter change needed' : 'Reading not given'}</span><span class="muted">waiting for the site report with reading</span>`
      : st === 'aeback' ? (() => { const x = aeBack(r, b); return `<span class="tag red">AE referred back</span><span class="muted notr">${esc(x.rem || '')}</span>`; })()
      : st === 'back' ? `<span class="tag red">Sent back for recheck</span>${b.rem ? `<span class="muted notr">${esc(b.rem)}</span>` : ''}` : '';
    const acts = st === 'ready' || st === 'aeback' || st === 'info' || st === 'norep' || st === 'wait' ? `<div class="clb"><button class="btn sm" data-o="${i}">Open</button>${st === 'ready' || st === 'aeback' ? `<button class="btn sm primary" data-d="${i}">✓ ${mode === 'm' ? 'Bill made' : 'Bill revised'}</button>` : ''}${mode === 'r' ? `<button class="btn sm" data-k="${i}">Bill OK</button>` : ''}${p ? `<button class="btn sm" data-b="${i}">${mode === 'r' ? 'Entry wrong – send back' : 'Need recheck'}</button>` : ''}</div><div class="clrb" id="clrb${i}" hidden><input id="clrr${i}" placeholder="What is wrong? (optional) — goes to the meter reader and JE/TG2" maxlength="200"><button class="btn sm primary" data-s="${i}">Send back</button></div><div class="clrb" id="clok${i}" hidden><input id="clokr${i}" placeholder="Why is the bill OK? (optional)" maxlength="200"><button class="btn sm primary" data-ok="${i}">Save: Bill OK</button></div>`
      : `<div class="clb"><button class="btn sm" data-o="${i}">Open</button></div>`;
    return `<div class="clc ${clsOf[st] || st}"><div class="clh"><b class="notr grow">${esc(r.n || '—')}</b>${tag}</div>
      <div class="cls"><span class="notr">${esc(r.a)}</span>${r.l !== '' && r.l != null ? ` · <span class="notr">${esc(r.l)} kW</span>` : ''}${r.t ? ` · <span class="notr">${esc(r.t)}</span>` : ''} ${ntTag(r)}</div>
      ${r._bc ? `<div class="cls">Sent by AE: <span class="notr">${esc(r.why)}</span> · his usual ${r.uu ? N(r.uu) + ' units' : '—'}${r.ua ? ' · ₹' + N(r.ua) : ''}</div>` : ''}${mode === 'r' && r.df && !r._bc ? `<div class="cls">Defect: <span class="notr">${esc(r.df)}</span>${r.ap !== undefined && r.ap !== '' ? ` · bill ₹<span class="notr">${N(r.ap)}</span>` : ''}</div>` : ''}
      ${p ? `<div class="clr"><span class="tag ${UB_INFO.test(p.atr) ? '' : 'green'}">${p.who}: ${esc(p.atr)}</span>${p.smn ? ` New meter <b class="notr">${esc(p.smn)}</b>` : ''}</div>${reading ? `<div class="cls">${reading}</div>` : ''}
      <div class="cls">By <span class="notr">${esc(p.by || '—')}</span>${callBtn(phoneOfRep(p))} · ${ddmmyyyy(String(p.ts).slice(0, 10))}${ph ? ` · 📷 ${ph}` : ''}${p.vd ? ' · 🎥' : ''}${mode === 'r' && jeOf(r) && p.who === 'MR' ? ' · JE ✓' : ''}</div>` : `<div class="cls muted">No site report yet</div>`}
      ${status ? `<div class="row" style="gap:6px;margin-top:6px">${status}</div>` : ''}${acts}</div>`;
  }
  async function viewClerk(mode) {
    await atrRefresh();
    const el = $('view'); const st = CLS[mode];
    await loadOutcomes(); // a case the bill report shows as billed / corrected (MU) leaves the clerk's list
    const rows = (mode === 'm' ? await clerkUbRows() : (await rcRows()).concat(await bcForClerk())).filter((r) => r._bc || !OUTC.has(r.a + '|' + (mode === 'm' ? 'u' : 'd')));
    const stat = mode === 'm' ? cmStat : rvStat; const repOfR = mode === 'm' ? ubRep : rcRep; const billK = mode === 'm' ? ubBill : billOf; const doneW = mode === 'm' ? 'Bill made' : 'Bill revised';
    const today = todayIST();
    const X = rows.map((r) => ({ r, s: stat(r) }));
    const cnt = (s) => X.filter((x) => x.s === s).length;
    const doneT = rows.filter((r) => { const b = billK(r); return b && b.atr === doneW && String(b.ts).slice(0, 10) === today; }).length;
    const over = X.filter((x) => x.s === 'ready' && repDays(repOfR(x.r)) > 3).length;
    const hasCarry = rows.some((r) => r._carry) && rows.some((r) => !r._carry); /* chip only when last month's and this month's cases are mixed */ const cm = MON3(MRD.carryM);
    const draw = () => {
      const q = st.q.trim().toUpperCase();
      let rs = X.filter((x) => (st.f === 'over' ? x.s === 'ready' && repDays(repOfR(x.r)) > 3 : st.f === 'today' ? (() => { const b = billK(x.r); return b && b.atr === doneW && String(b.ts).slice(0, 10) === today; })() : x.s === st.f || (st.f === 'ready' && x.s === 'aeback')) && (!st.mon || x.r._carry) && (!q || (x.r.a + ' ' + x.r.n + ' ' + (x.r.sn || '')).toUpperCase().includes(q))).map((x) => x.r);
      const age = mode === 'm' ? (r) => +ubMo(r) || 0 : (r) => ageD(r) || 0;
      rs.sort((a, b) => (age(b) - age(a)) * st.so || String(a.n || '').localeCompare(String(b.n || '')));
      CLROWS = rs;
      const kp = (f, n, l, cls = '') => `<button class="kp ${st.f === f ? 'on' : ''}" data-f="${f}"><b class="${cls}">${N(n)}</b><span>${l}</span></button>`;
      const chip = (f, n, l) => `<button class="fchip ${st.f === f ? 'on' : ''}" data-f="${f}">${l} ${N(n)}</button>`;
      el.innerHTML = `<div class="rchead"><b>${mode === 'm' ? '🧾 Bills to make' : '🛠 Bills to revise'}</b><span class="muted">${N(rows.length)} cases on your ID</span></div>
        <div class="kpis k4">${kp('ready', cnt('ready') + cnt('aeback'), mode === 'm' ? 'Ready to bill' : 'Ready to revise') + kp('wait', cnt('wait'), 'Waiting for reading / meter change')}${kp('today', doneT, 'Done today')}${kp('over', over, 'Over 3 days', over ? 'bad' : '')}</div>
        <div class="fchips">${cnt('aeback') ? chip('aeback', cnt('aeback'), 'AE referred back') : ''}${chip('back', cnt('back'), 'Sent back')}${chip('made', cnt('made'), mode === 'm' ? 'Bill made' : 'Bill revised')}${mode === 'r' ? chip('billok', cnt('billok'), 'Bill OK') : ''}${mode === 'm' ? chip('info', cnt('info'), 'For information') : ''}${chip('norep', cnt('norep'), 'No report yet')}${mode === 'r' ? chip('fixed', cnt('fixed'), 'Corrected') : ''}${hasCarry ? `<button class="fchip ${st.mon ? 'on' : ''}" id="clmon">${cm || 'Last month'} pending</button>` : ''}<button class="fchip" id="clso">${st.so > 0 ? 'Oldest first' : 'Newest first'} ⇅</button></div>
        <input id="clq" type="search" style="width:100%;margin:6px 0" placeholder="Account no., name or meter no." value="${esc(st.q)}">
        <div class="muted" style="font-size:12px;margin-bottom:6px">${N(rs.length)} shown</div>
        ${rs.length ? rs.slice(0, st.n).map((r, i) => clCard(r, i, mode)).join('') + (rs.length > st.n ? `<button class="btn block" id="clmore">Show more (${N(rs.length - st.n)})</button>` : '') : '<div class="empty">Nothing here.</div>'}`;
      el.querySelectorAll('[data-f]').forEach((b) => (b.onclick = () => { st.f = b.dataset.f; st.n = 100; draw(); }));
      const mo = el.querySelector('#clmon'); if (mo) mo.onclick = () => { st.mon = st.mon ? 0 : 1; draw(); };
      el.querySelector('#clso').onclick = () => { st.so = -st.so; draw(); };
      const more = el.querySelector('#clmore'); if (more) more.onclick = () => { st.n += 100; draw(); };
      const qi = el.querySelector('#clq'); let tm; qi.oninput = () => { st.q = qi.value; clearTimeout(tm); tm = setTimeout(() => { draw(); const n2 = document.getElementById('clq'); if (n2) { n2.focus(); n2.setSelectionRange(n2.value.length, n2.value.length); } }, 300); };
      el.querySelectorAll('[data-o]').forEach((b) => (b.onclick = () => detail(CLROWS[+b.dataset.o])));
      el.querySelectorAll('[data-b]').forEach((b) => (b.onclick = () => { const x = document.getElementById('clrb' + b.dataset.b); x.hidden = !x.hidden; if (!x.hidden) document.getElementById('clrr' + b.dataset.b).focus(); }));
      const act = async (btn, i, atr, rem) => { const r = CLROWS[i]; btn.disabled = true; const t = btn.textContent; btn.textContent = 'Saving…';
        try { await atrSave(r.a, mode === 'm' ? 'ubill' : 'dbill', atr, rem, '', {}); toast(atr === 'Site report required' || atr === 'Need recheck' ? 'Sent back to the meter reader and JE / TG2' : 'Saved: ' + atr); const y = window.scrollY; await viewClerk(mode); setTimeout(() => window.scrollTo(0, y), 50); }
        catch (e) { toast('Not saved: ' + e.message, 8000); btn.disabled = false; btn.textContent = t; } };
      el.querySelectorAll('[data-d]').forEach((b) => (b.onclick = () => act(b, +b.dataset.d, doneW, '')));
      el.querySelectorAll('[data-s]').forEach((b) => (b.onclick = () => { const v = document.getElementById('clrr' + b.dataset.s).value.trim(); act(b, +b.dataset.s, mode === 'm' ? 'Need recheck' : 'Site report required', v); }));
      el.querySelectorAll('[data-k]').forEach((b) => (b.onclick = () => { const x = document.getElementById('clok' + b.dataset.k); x.hidden = !x.hidden; if (!x.hidden) document.getElementById('clokr' + b.dataset.k).focus(); }));
      el.querySelectorAll('[data-ok]').forEach((b) => (b.onclick = () => act(b, +b.dataset.ok, 'Bill OK – no revision needed', document.getElementById('clokr' + b.dataset.ok).value.trim())));
    };
    draw();
  }
  // the clerk's own form inside an unbilled / PROV consumer
  function clerkUbBox(r) {
    const b = ubBill(r);
    return `<div class="card dl" style="margin-top:10px"><b>Your action</b>${b ? `<div style="margin-top:6px"><span class="tag ${b.atr === 'Bill made' ? 'green' : 'red'}">${esc(b.atr)}</span>${b.rem ? ' ' + esc(b.rem) : ''}<br>${stampOf(b)}</div>` : ''}
      <select id="cbsel" style="margin-top:8px;width:100%"><option value="">Choose…</option>${['Bill made', 'Need recheck'].map((o) => `<option ${b && b.atr === o ? 'selected' : ''}>${o}</option>`).join('')}</select>
      <input id="cbrem" placeholder="Remark (optional; for recheck: what is wrong — goes to MR and JE/TG2)" maxlength="200" style="margin-top:8px;width:100%" value="${b ? esc(b.rem || '') : ''}">
      <button class="btn primary block" id="cbgo" style="margin-top:8px" onclick="BWT.saveUbill()">✓ Save</button></div>`;
  }
  async function viewClerkWork() {
    await atrRefresh();
    const el = $('view'); const today = todayIST(), mon = today.slice(0, 7);
    const mine = Object.entries(ATR.map).map(([k, x]) => { const [a, kind] = k.split('|'); return { ...x, a, kind, day: String(x.ts || '').slice(0, 10) }; })
      .filter((x) => (x.kind === 'ubill' || x.kind === 'dbill') && (x.uid ? x.uid === USER.key : nameKey(x.by) === nameKey(USER.name))).sort((p, q) => String(q.ts).localeCompare(String(p.ts)));
    let done = new Set(); try { done = new Set((await getRows('atrdone')).map((r) => r.a + '|' + r.k)); } catch (e) {}
    const names = new Map(); for (const k of ['carry', 'unbilled', 'issues']) { try { for (const r of await getRows(k)) if (!names.has(r.a)) names.set(r.a, r); } catch (e) {} }
    const ub = await clerkUbRows(), rc = await rcRows();
    const pend = ub.filter((r) => cmStat(r) === 'ready').length + rc.filter((r) => rvStat(r) === 'ready').length;
    const back = mine.filter((x) => x.day.slice(0, 7) === mon && (x.atr === 'Need recheck' || x.atr === 'Site report required')).length;
    const MWc = (viewClerkWork.f = viewClerkWork.f || 'm'); const CF = (viewClerkWork.cf = viewClerkWork.cf || { ty: '', ac: '', d1: '', d2: '' });
    const isBack = (x) => x.atr === 'Need recheck' || x.atr === 'Site report required';
    const acOf = (x) => (isBack(x) ? 'Sent back' : /^Bill OK/.test(x.atr || '') ? 'Bill OK' : x.atr);
    let rs = mine.filter((x) => (MWc === 't' ? x.day === today : MWc === 'm' ? x.day.slice(0, 7) === mon : true));
    if (CF.ty) rs = rs.filter((x) => x.kind === CF.ty); if (CF.ac) rs = rs.filter((x) => acOf(x) === CF.ac);
    if (CF.d1) rs = rs.filter((x) => x.day >= CF.d1); if (CF.d2) rs = rs.filter((x) => x.day <= CF.d2);
    const acts = [...new Set(mine.map(acOf))].filter(Boolean).sort();
    let html = '', day = '';
    rs.forEach((x) => {
      if (x.day !== day) { day = x.day; html += `<tr class="rg"><td colspan="4" class="fz" style="background:#F2F5F9"><b>${day === today ? 'Today, ' : ''}${esc(ddmmyyyy(day))}</b></td></tr>`; }
      const c = names.get(x.a) || {}; const ok = done.has(x.a + '|' + x.kind) || (x.kind === 'dbill' && c.rv === 'Resolved');
      const back2 = x.atr === 'Need recheck' || x.atr === 'Site report required';
      html += `<tr><td class="fz"><b class="notr">${esc(c.n || '—')}</b><small class="notr">${esc(x.a)}</small></td><td>${x.kind === 'ubill' ? 'Bill not made' : 'Bill made wrong'}</td><td>${back2 ? 'Sent back' : esc(x.atr)}</td><td>${back2 ? '—' : ok ? '<span class="tag green" style="margin:0">Fixed ✓</span>' : '<span class="muted">Waiting</span>'}</td></tr>`;
    });
    const kp = (f, n, l) => `<button class="kp ${MWc === f ? 'on' : ''}" data-f="${f}"><b>${N(n)}</b><span>${l}</span></button>`;
    el.innerHTML = `<div class="rchead"><b>📋 My Work</b></div>
      <div class="kpis k4">${kp('t', mine.filter((x) => x.day === today).length, 'Today')}${kp('m', mine.filter((x) => x.day.slice(0, 7) === mon).length, 'This month')}<div class="kp"><b>${N(pend)}</b><span>Pending</span></div><div class="kp"><b>${N(back)}</b><span>Sent back</span></div></div>
      <div class="row" style="gap:6px;margin:6px 0;flex-wrap:wrap"><button class="kp ${MWc === 'a' ? 'on' : ''}" data-f="a" style="flex:0 0 auto;padding:6px 10px"><span>All</span></button><select id="cwty" style="width:auto;flex:1"><option value="">All types</option><option value="ubill" ${CF.ty === 'ubill' ? 'selected' : ''}>Bill not made</option><option value="dbill" ${CF.ty === 'dbill' ? 'selected' : ''}>Bill made wrong</option></select><select id="cwac" style="width:auto;flex:1"><option value="">All actions</option>${acts.map((a) => `<option ${CF.ac === a ? 'selected' : ''}>${esc(a)}</option>`).join('')}</select></div>
      <div class="row" style="gap:6px;margin:0 0 6px"><span class="muted">From</span><input type="date" id="cwd1" value="${esc(CF.d1)}" style="flex:1"><span class="muted">to</span><input type="date" id="cwd2" value="${esc(CF.d2)}" style="flex:1"><button class="btn sm" id="cwdl">⬇ Excel</button></div>
      <div class="muted" style="font-size:12px;margin:6px 0">${N(rs.length)} shown · newest first. Fixed ✓ appears after the next data update confirms the bill.</div>
      ${rs.length ? `<div class="rtw"><table class="rtab narrow"><thead><tr><th class="fz">Consumer</th><th>Type</th><th>Action</th><th>Status</th></tr></thead><tbody>${html}</tbody></table></div>` : '<div class="empty">Nothing yet.</div>'}`;
    el.querySelectorAll('button.kp[data-f]').forEach((b) => (b.onclick = () => { viewClerkWork.f = b.dataset.f; viewClerkWork(); }));
    [['cwty', 'ty'], ['cwac', 'ac'], ['cwd1', 'd1'], ['cwd2', 'd2']].forEach(([id, k]) => { const e2 = el.querySelector('#' + id); e2.onchange = () => { CF[k] = e2.value; if (k === 'd1' || k === 'd2') viewClerkWork.f = 'a'; viewClerkWork(); }; });
    el.querySelector('#cwdl').onclick = async () => {
      const fmt = { cols: [{ h: 'Date', w: 11, f: (x) => ddmmyyyy(x.day) }, { h: 'Time', w: 7, f: (x) => String(x.ts || '').slice(11, 16) }, { h: 'Account', w: 13, f: (x) => x.a }, { h: 'Consumer', w: 26, f: (x) => (names.get(x.a) || {}).n || '' }, { h: 'Substation', w: 20, f: (x) => (names.get(x.a) || {}).s || '' }, { h: 'Load kW', w: 8, f: (x) => (names.get(x.a) || {}).l ?? '' }, { h: 'Type', w: 15, f: (x) => (x.kind === 'ubill' ? 'Bill not made' : 'Bill made wrong') }, { h: 'Action', w: 26, f: acOf }, { h: 'Remark', w: 34, f: (x) => x.rem || '' }, { h: 'Status', w: 12, f: (x) => (isBack(x) ? '—' : done.has(x.a + '|' + x.kind) || (x.kind === 'dbill' && (names.get(x.a) || {}).rv === 'Resolved') ? 'Fixed' : 'Waiting') }] };
      saveBlob(await xlsxBlob(fmt, rs), 'My_work_' + nameKey(USER.name || 'clerk') + '_' + todayIST() + '.xlsx');
    };
  }
  // ------------------------------------------------------------ PD (permanent disconnection) tracker — tracking only; the work itself is done in CC&B / office.
  // ATR kinds: pdapp (case: type, application date, clerk), pdind (indent), pdf9 (Form 9: TD / PD date), pd5m (5M no. / reading), pdamt (amounts),
  // pdfb / pdab / pdam (checked in CC&B by the PD desk), pds3 (Section 3 no. & date, or No dues), pds5 (Section 5 no. & date).
  // Case types: req = on request (indent -> Form 9 + 5M), force = forced for dues (starts at Form 9, no indent), old = application not on record (starts at the first of Form 9 / 5M).
  const PD_ST = [['ind', 'Indent pending', 'Clerk'], ['f9', 'Form 9 pending', 'JE'], ['m5', '5M pending', 'JE / AE Meter'], ['fb', 'PD final bill pending', 'Clerk'], ['ab', 'Abolish in CC&B pending', 'Clerk'], ['am', 'Amount match pending', 'Clerk'], ['s3', 'Section 3 / no dues pending', 'Clerk'], ['s5', 'Section 5 pending', 'Clerk']];
  const PD_K = { ind: 'pdind', f9: 'pdf9', m5: 'pd5m', fb: 'pdfb', ab: 'pdab', am: 'pdam', s3: 'pds3', s5: 'pds5', amt: 'pdamt' };
  const PD_TY = { req: 'On request', force: 'Forced (dues)', old: 'Old case' };
  const PD_SLAB = [['0–7 days', 0, 7], ['8–15 days', 8, 15], ['16–30 days', 16, 30], ['30+ days', 31, 1e9]];
  const pdJ = (s) => { try { const o = JSON.parse(s || '{}'); return o && typeof o === 'object' ? o : {}; } catch (e) { return {}; } };
  const pdDays = (d) => (d ? Math.max(0, Math.round((Date.parse(todayIST()) - Date.parse(String(d).slice(0, 10))) / 864e5)) : 0);
  const pdSlab = (n) => PD_SLAB.findIndex((s) => n >= s[1] && n <= s[2]);
  const pdRole = () => (USER ? USER.role : ROLE);
  const pdLbl = (s) => (PD_ST.find((x) => x[0] === s) || [s, s])[1];
  async function pdCases() {
    await atrRefresh();
    let pub = []; try { pub = (await load('list-pd')).rows || []; } catch (e) {}
    const by = new Map(pub.map((c) => [c.a, { ...c, x: { ...(c.x || {}) } }]));
    for (const [k, v] of Object.entries(ATR.map)) {
      const [a, kind] = k.split('|'); if (!/^pd/.test(kind)) continue;
      let c = by.get(a); if (!c) by.set(a, (c = { a, n: '', s: '', x: {} }));
      const o = c.x[kind]; if (!o || String(v.ts) >= String(o[3])) c.x[kind] = [v.atr, v.rem, v.by, v.ts];
    }
    const out = [];
    for (const c of by.values()) {
      const x = c.x; if (!x.pdapp || x.pdapp[0] === 'Deleted') continue;
      const ap = pdJ(x.pdapp[1]); const ty = PD_TY[ap.ty] ? ap.ty : 'req';
      const got = (s) => (x[PD_K[s]] && x[PD_K[s]][0] !== 'Cleared' ? { ...pdJ(x[PD_K[s]][1]), by: x[PD_K[s]][2], atr: x[PD_K[s]][0] } : null);
      const st = {}; for (const s of Object.keys(PD_K)) st[s] = got(s);
      const d0 = ap.d || String(x.pdapp[3]).slice(0, 10);
      const di = ty === 'req' ? (st.ind ? st.ind.d : '') : ty === 'force' ? (st.f9 ? st.f9.d : d0) : [st.f9 && st.f9.d, st.m5 && st.m5.d].filter(Boolean).sort()[0] || d0;
      const dr = st.f9 && st.m5 ? [st.f9.d, st.m5.d].sort().pop() : '';
      const pend = [];
      if (ty === 'req' && !st.ind) pend.push(['ind', d0]);
      else { if (!st.f9) pend.push(['f9', di]); if (!st.m5) pend.push(['m5', di]); }
      if (st.f9 && st.m5) for (const s of ['fb', 'ab', 'am', 's3']) if (!st[s]) pend.push([s, dr]);
      if (st.s3 && st.s3.atr === 'Section 3 issued' && !st.s5) pend.push(['s5', st.s3.sd || st.s3.d]);
      out.push({ ...c, ap, ty, cl: ap.cl || '', je: (MRD.je || {})[c.s] || '', d0, di, dr, st, pend: pend.map(([s, d]) => ({ s, d, n: pdDays(d) })), closed: !pend.length, reg: !!st.s3 });
    }
    const r = pdRole();
    if (USER && r === 'clerk') return out.filter((c) => nameKey(c.cl) === nameKey(USER.name));
    if (USER && r === 'je') return out.filter((c) => nameKey(c.je) === nameKey(USER.name));
    if (USER && r === 'tg2') return USER.subs && USER.subs.length ? out.filter((c) => subIn(USER.subs, c.s)) : [];
    return out;
  }
  // the closed-cases register, in the column order of the office PD register (clerk last, so each clerk filters his own)
  const PD_REG = { cols: [{ h: 'Account ID', w: 13, f: (c) => c.a }, { h: 'Name', w: 26, f: (c) => c.n }, { h: 'Address', w: 34, f: (c) => c.ad || '' }, { h: 'Category', w: 9, f: (c) => c.c || '' }, { h: 'Load (kW)', w: 8, f: (c) => c.l },
    { h: 'Substation', w: 18, f: (c) => cleanNet(c.s) }, { h: 'Case type', w: 13, f: (c) => PD_TY[c.ty] }, { h: 'Application date', w: 12, f: (c) => (c.ty === 'req' ? ddmmyyyy(c.d0) : 'Not on record') },
    { h: 'Indent no. & date', w: 18, f: (c) => (c.st.ind ? c.st.ind.no + ' / ' + ddmmyyyy(c.st.ind.d) : c.ty === 'req' ? '' : 'Not required') },
    { h: 'TD date', w: 11, f: (c) => (c.st.f9 && c.st.f9.td ? ddmmyyyy(c.st.f9.td) : '') }, { h: 'PD date', w: 11, f: (c) => (c.st.f9 && c.st.f9.pdd ? ddmmyyyy(c.st.f9.pdd) : '') },
    { h: '5M no.', w: 10, f: (c) => (c.st.m5 ? c.st.m5.no || '' : '') }, { h: '5M reading', w: 10, f: (c) => (c.st.m5 ? c.st.m5.rd ?? '' : '') },
    { h: 'Online bill amount', w: 12, f: (c) => (c.st.amt ? c.st.amt.on ?? '' : '') }, { h: 'Actual bill amount', w: 12, f: (c) => (c.st.amt ? c.st.amt.act ?? '' : '') }, { h: 'Fictitious amount (inoperative)', w: 14, f: (c) => (c.st.amt ? c.st.amt.fic ?? '' : '') },
    { h: 'Section 3 no. & date', w: 18, f: (c) => (!c.st.s3 ? '' : c.st.s3.atr === 'No dues' ? 'No dues' : (c.st.s3.no || '') + ' / ' + ddmmyyyy(c.st.s3.sd || c.st.s3.d)) },
    { h: 'Section 5 no. & date', w: 18, f: (c) => (c.st.s5 ? (c.st.s5.no || '') + ' / ' + ddmmyyyy(c.st.s5.sd || c.st.s5.d) : c.st.s3 && c.st.s3.atr === 'No dues' ? 'Not required' : '') },
    { h: 'Clerk', w: 16, f: (c) => c.cl }] };
  async function viewPD() {
    const el = $('view'); el.innerHTML = '<div class="spinner"></div>';
    const r = pdRole(), all = await pdCases(), me = USER ? USER.name : '';
    const isDesk = ['admin', 'pd'].includes(r), isCl = r === 'clerk', viewOnly = ['je', 'tg2'].includes(r);
    const mine = (c) => isDesk || (isCl && nameKey(c.cl) === nameKey(me));
    const stages = viewOnly ? PD_ST.filter((s) => s[0] === 'f9' || s[0] === 'm5') : isCl ? PD_ST.filter((s) => s[2] === 'Clerk') : PD_ST;
    const open = all.filter((c) => !c.closed), F = (viewPD.f = viewPD.f || 'all');
    const cnt = (s) => open.filter((c) => c.pend.some((p) => p.s === s)).length;
    let rows = F === 'closed' ? all.filter((c) => c.closed) : F === 'all' ? open : open.filter((c) => c.pend.some((p) => p.s === F));
    if (viewOnly) rows = rows.filter((c) => c.pend.some((p) => p.s === 'f9' || p.s === 'm5'));
    if (viewPD.ty) rows = rows.filter((c) => c.ty === viewPD.ty);
    const q = String(viewPD.q || '').trim(); if (q) rows = rows.filter((c) => (c.a + ' ' + c.n).toUpperCase().includes(q.toUpperCase()));
    const maxN = (c) => Math.max(0, ...c.pend.filter((p) => F === 'all' || p.s === F).map((p) => p.n));
    rows.sort((p, q2) => maxN(q2) - maxN(p));
    const slabCls = (n) => ['green', 'amber', 'amber', 'red'][pdSlab(n)] || '';
    const kp = (f, n, l) => `<button class="kp ${F === f ? 'on' : ''}" data-f="${f}"><b>${N(n)}</b><span>${l}</span></button>`;
    let trk = '';
    if (isDesk) {
      const head = `<tr><th class="fz">Stage</th><th>Pending on</th>${PD_SLAB.map((s) => `<th>${s[0]}</th>`).join('')}<th>Total</th></tr>`;
      const body = PD_ST.map(([s, l, on]) => { const ns = open.flatMap((c) => c.pend.filter((p) => p.s === s).map((p) => p.n)); return `<tr><td class="fz">${l}</td><td>${on}</td>${PD_SLAB.map((sl, i) => { const k = ns.filter((n) => pdSlab(n) === i).length; return `<td${i === 3 && k ? ' style="color:#B42318;font-weight:700"' : ''}>${k || '—'}</td>`; }).join('')}<td><b>${ns.length || '—'}</b></td></tr>`; }).join('');
      const byP = (who, sts) => { const m = new Map(); for (const c of open) for (const p of c.pend) if (sts.includes(p.s)) { const w = (who === 'cl' ? c.cl : c.je) || 'Not set'; const o = m.get(w) || { t: 0, old: 0 }; o[p.s] = (o[p.s] || 0) + 1; o.t++; if (p.n > 30) o.old++; m.set(w, o); }
        return [...m.entries()].sort((a, b) => b[1].t - a[1].t).map(([w, o]) => `<tr><td class="fz notr">${esc(w)}</td>${sts.map((s) => `<td>${o[s] || '—'}</td>`).join('')}<td><b>${o.t}</b></td><td${o.old ? ' style="color:#B42318;font-weight:700"' : ''}>${o.old || '—'}</td></tr>`).join('') || `<tr><td colspan="${sts.length + 3}" class="muted">Nothing pending</td></tr>`; };
      trk = `<div class="rcbox" style="margin:8px 0"><b>Where cases are stuck</b> <span class="muted">(indent: from application · Form 9 / 5M: from indent; forced: 5M from Form 9; old case: from the first received · CC&B steps: from the later of Form 9 / 5M · Section 5: from Section 3 date)</span>
        <div class="rtw"><table class="rtab narrow"><thead>${head}</thead><tbody>${body}</tbody></table></div>
        <b style="display:block;margin-top:8px">By clerk</b><div class="rtw"><table class="rtab narrow"><thead><tr><th class="fz">Clerk</th><th>Indent</th><th>Final bill</th><th>Abolish</th><th>Amount</th><th>Sec 3</th><th>Sec 5</th><th>Total</th><th>30+ days</th></tr></thead><tbody>${byP('cl', ['ind', 'fb', 'ab', 'am', 's3', 's5'])}</tbody></table></div>
        <b style="display:block;margin-top:8px">By JE</b><div class="rtw"><table class="rtab narrow"><thead><tr><th class="fz">JE</th><th>Form 9</th><th>5M</th><th>Total</th><th>30+ days</th></tr></thead><tbody>${byP('je', ['f9', 'm5'])}</tbody></table></div></div>`;
    }
    const clerks = [...new Set((MRD.users || []).filter((u) => u.role === 'clerk').map((u) => u.name))].sort();
    const clSel = (id, v) => `<select id="${id}" style="flex:1">${['', ...clerks].map((n) => `<option value="${esc(n)}" ${v && nameKey(n) === nameKey(v) ? 'selected' : ''}>${n ? esc(n) : '— choose clerk —'}</option>`).join('')}</select>`;
    const T = todayIST();
    const f9F = (p) => `<span class="muted">Form 9 received</span><input type="date" id="${p}d" value="${T}" style="flex:1"><span class="muted">TD date</span><input type="date" id="${p}td" style="flex:1"><span class="muted">PD date</span><input type="date" id="${p}pd" style="flex:1">`;
    const m5F = (p) => `<span class="muted">5M received</span><input type="date" id="${p}d" value="${T}" style="flex:1"><input id="${p}no" placeholder="5M no." style="flex:1;min-width:90px"><input id="${p}rd" inputmode="decimal" placeholder="5M reading" style="flex:1;min-width:90px">`;
    const NT = viewPD.nt || 'req';
    const tyOpts = Object.entries(PD_TY).filter(([k]) => k !== 'old' || isDesk);
    const addBox = isDesk || isCl ? `<details class="rcbox" style="margin:8px 0" id="pdNew" ${viewPD.openAdd ? 'open' : ''}><summary><b>➕ New PD case</b></summary>
      <div class="row" style="gap:6px;margin-top:8px;flex-wrap:wrap"><select id="pdT" style="flex:1">${tyOpts.map(([k, l]) => `<option value="${k}" ${k === NT ? 'selected' : ''}>${l}</option>`).join('')}</select><input id="pdA" inputmode="numeric" placeholder="Account no. (10 digits)" style="flex:2;min-width:160px"></div>
      ${NT === 'req' ? `<div class="row" style="gap:6px;margin-top:6px"><span class="muted">Applied on</span><input type="date" id="pdD" value="${T}" style="flex:1"></div>` : ''}
      ${NT === 'force' ? `<div class="row" style="gap:6px;margin-top:6px;flex-wrap:wrap">${f9F('nf9')}</div><div class="muted" style="font-size:12px">Forced PD: no indent — the meter is already removed. The case starts from the Form 9 received date.</div>` : ''}
      ${NT === 'old' ? `<div class="muted" style="font-size:12px;margin-top:6px">Application not on record — fill whichever has come (Form 9, 5M or both).</div><div class="row" style="gap:6px;margin-top:4px;flex-wrap:wrap"><label><input type="checkbox" id="nof9"> Form 9</label>${f9F('nof9')}</div><div class="row" style="gap:6px;margin-top:4px;flex-wrap:wrap"><label><input type="checkbox" id="nom5"> 5M</label>${m5F('nom5')}</div>` : ''}
      <div class="row" style="gap:6px;margin-top:6px">${isDesk ? clSel('pdC', '') : `<span class="muted">Clerk: <b class="notr">${esc(me)}</b></span>`}</div>
      <input id="pdR" placeholder="Remark (optional)" style="width:100%;margin-top:6px"><button class="btn primary block" id="pdAdd" style="margin-top:8px">Save case</button></details>` : '';
    const dt = (d) => (d ? esc(ddmmyyyy(d)) : '');
    const card = (c) => {
      const S = c.st, A = c.a, line = (k, v) => `<div><div class="cc-k">${k}</div><div class="cc-v">${v}</div></div>`, no = '<span class="muted">—</span>';
      const chips = c.pend.map((p) => `<span class="tag ${slabCls(p.n)}">${pdLbl(p.s)} · ${p.n} d</span>`).join(' ');
      const vInd = S.ind ? `✓ <span class="notr">${esc(S.ind.no)}</span> · ${dt(S.ind.d)}` : c.ty === 'req' ? no : '<span class="muted">Not required</span>';
      const vF9 = S.f9 ? `✓ ${dt(S.f9.d)}${S.f9.td ? ' · TD ' + dt(S.f9.td) : ''}${S.f9.pdd ? ' · PD ' + dt(S.f9.pdd) : ''}` : no;
      const vM5 = S.m5 ? `✓ ${dt(S.m5.d)}${S.m5.no ? ' · No. <span class="notr">' + esc(S.m5.no) + '</span>' : ''}${S.m5.rd !== undefined && S.m5.rd !== '' ? ' · Rdg ' + esc(S.m5.rd) : ''}` : no;
      const vAmt = S.amt ? `Online ₹${N(S.amt.on)} · Actual ₹${N(S.amt.act)} · Fictitious ₹${N(S.amt.fic)}` : no;
      const vS3 = S.s3 ? (S.s3.atr === 'No dues' ? '✓ No dues' : `✓ No. <span class="notr">${esc(S.s3.no || '')}</span> · ${dt(S.s3.sd || S.s3.d)}`) : no;
      const vS5 = S.s5 ? `✓ No. <span class="notr">${esc(S.s5.no || '')}</span> · ${dt(S.s5.sd || S.s5.d)}` : S.s3 && S.s3.atr === 'No dues' ? '<span class="muted">Not required</span>' : no;
      let act = '';
      if (c.ty === 'req' && !S.ind && mine(c) && (isCl || r === 'admin')) act += `<div class="row" style="gap:6px;margin-top:8px;flex-wrap:wrap"><input id="pi_${A}" placeholder="Dispatch no." style="flex:1;min-width:110px"><input type="date" id="pid_${A}" value="${T}" style="flex:1"><button class="btn primary" data-pd="ind" data-a="${A}">Indent sent</button></div>`;
      const canDocs = isDesk && (c.ty !== 'req' || S.ind);
      if (canDocs && !S.f9) act += `<div class="row" style="gap:6px;margin-top:8px;flex-wrap:wrap">${f9F('p9_' + A)}<button class="btn primary" data-pd="f9" data-a="${A}">Save</button></div>`;
      if (canDocs && !S.m5) act += `<div class="row" style="gap:6px;margin-top:8px;flex-wrap:wrap">${m5F('p5_' + A)}<button class="btn primary" data-pd="m5" data-a="${A}">Save</button></div>`;
      if (S.f9 && S.m5 && mine(c)) act += `<div class="row" style="gap:6px;margin-top:8px;flex-wrap:wrap"><span class="muted">Amounts ₹</span><input id="pon_${A}" inputmode="decimal" placeholder="Online bill" value="${esc(S.amt ? S.amt.on ?? '' : '')}" style="flex:1;min-width:90px"><input id="pac_${A}" inputmode="decimal" placeholder="Actual bill" value="${esc(S.amt ? S.amt.act ?? '' : '')}" style="flex:1;min-width:90px"><input id="pfi_${A}" inputmode="decimal" placeholder="Fictitious (inoperative)" value="${esc(S.amt ? S.amt.fic ?? '' : '')}" style="flex:1;min-width:120px"><button class="btn" data-pd="amt" data-a="${A}">Save amounts</button></div>`;
      if (S.f9 && S.m5 && isDesk) { const b = [['fb', 'Final bill made'], ['ab', 'Abolished in CC&B'], ['am', 'Amount matched']].filter(([s]) => !S[s]).map(([s, l]) => `<button class="btn" data-pd="${s}" data-a="${A}">✓ ${l}</button>`);
        if (b.length) act += `<div class="muted" style="margin-top:8px;font-size:12px">After checking in CC&B:</div><div class="row" style="gap:6px;flex-wrap:wrap">${b.join('')}</div>`; }
      if (S.f9 && S.m5 && !S.s3 && mine(c)) act += `<div class="row" style="gap:6px;margin-top:8px;flex-wrap:wrap"><span class="muted">Section 3</span><input id="s3n_${A}" placeholder="Section 3 no." style="flex:1;min-width:100px"><input type="date" id="s3d_${A}" value="${T}" style="flex:1"><button class="btn primary" data-pd="s3" data-a="${A}">Save Section 3</button><button class="btn" data-pd="nodues" data-a="${A}">✓ No dues</button></div>`;
      if (S.s3 && S.s3.atr === 'Section 3 issued' && !S.s5 && mine(c)) act += `<div class="row" style="gap:6px;margin-top:8px;flex-wrap:wrap"><span class="muted">Section 5</span><input id="s5n_${A}" placeholder="Section 5 no." style="flex:1;min-width:100px"><input type="date" id="s5d_${A}" value="${T}" style="flex:1"><button class="btn primary" data-pd="s5" data-a="${A}">Save Section 5</button></div>`;
      if (isDesk && !c.closed) act += `<div class="row" style="gap:6px;margin-top:8px">${clSel('pc_' + A, c.cl)}<button class="btn" data-pd="cl" data-a="${A}">Change clerk</button><button class="btn" data-pd="del" data-a="${A}" title="Entered by mistake">✕</button></div>`;
      return `<div class="ccard" style="margin:8px 0"><div class="cc-hd"><div class="grow"><div class="cc-n notr">${esc(c.n || '(details after next data update)')}</div><div class="cc-a"><span class="notr">A/c ${esc(A)}</span>${c.s ? ` · <span class="notr">${esc(cleanNet(c.s))}</span>` : ''} · ${PD_TY[c.ty]}</div></div>${c.l !== '' && c.l != null ? `<div class="cc-ld"><b class="notr">${esc(c.l)}</b><span>kW</span></div>` : ''}</div>
        <div class="cc-b">${c.closed ? '<span class="tag green">Closed</span>' : chips}${c.g ? ' <span class="tag">ℹ Not in this month\'s bill reports — looks abolished</span>' : ''}
        <div class="cc-g" style="margin-top:8px">${line(c.ty === 'req' ? 'Applied' : 'Case added', c.ty === 'req' ? dt(c.d0) : dt(String(c.x.pdapp[3]).slice(0, 10)))}${line('Clerk', `<span class="notr">${esc(c.cl || 'Not set')}</span>`)}${line('JE', `<span class="notr">${esc(c.je || '—')}</span>`)}${line('Indent', vInd)}${line('Form 9', vF9)}${line('5M', vM5)}${viewOnly ? '' : line('Final bill', S.fb ? '✓ ' + dt(S.fb.d) : no) + line('Abolished', S.ab ? '✓ ' + dt(S.ab.d) : no) + line('Amounts', vAmt) + line('Amount matched', S.am ? '✓ ' + dt(S.am.d) : no) + line('Section 3', vS3) + line('Section 5', vS5)}</div>
        ${c.ap.rem ? `<div class="muted" style="margin-top:6px">${esc(c.ap.rem)}</div>` : ''}${act}</div></div>`;
    };
    const regRows = all.filter((c) => c.reg);
    const months = [...new Set(regRows.map((c) => String(c.st.s3.sd || c.st.s3.d).slice(0, 7)))].sort().reverse();
    el.innerHTML = `<div class="rchead"><b>🔌 PD tracker</b><button class="btn" id="pdXl" style="margin-left:auto">⬇ Excel</button></div>
      <div class="kpis k4">${kp('all', viewOnly ? rows.length : open.length, viewOnly ? 'Pending on you' : 'Open cases')}${stages.map(([s, l]) => kp(s, cnt(s), l)).join('')}${viewOnly ? '' : kp('closed', all.length - open.length, 'Closed')}</div>
      ${trk}${viewOnly ? '' : `<div class="rcbox" style="margin:8px 0"><b>📒 PD register</b> <span class="muted">— cases with Section 3 / No dues, in register column order${isCl ? ' (your cases)' : ''}</span>
        <div class="row" style="gap:6px;margin-top:6px"><select id="pdRm" style="flex:1"><option value="">All months (${regRows.length})</option>${months.map((m) => `<option value="${m}">${MON3 ? MON3(m) : m} ${m.slice(0, 4)} (${regRows.filter((c) => String(c.st.s3.sd || c.st.s3.d).startsWith(m)).length})</option>`).join('')}</select><button class="btn primary" id="pdReg">⬇ Download register</button></div></div>`}
      ${addBox}
      <div class="row" style="gap:6px;margin:6px 0"><input id="pdQ" placeholder="Search account / name" value="${esc(q)}" style="flex:2"><select id="pdTy" style="flex:1"><option value="">All types</option>${Object.entries(PD_TY).map(([k, l]) => `<option value="${k}" ${viewPD.ty === k ? 'selected' : ''}>${l}</option>`).join('')}</select></div>
      <div class="muted" style="font-size:12px">${N(rows.length)} shown · longest pending first · <span class="tag green">0–7</span> <span class="tag amber">8–30</span> <span class="tag red">30+ days</span></div>
      ${rows.length ? rows.map(card).join('') : '<div class="empty">Nothing here.</div>'}`;
    el.querySelectorAll('button.kp[data-f]').forEach((b) => (b.onclick = () => { viewPD.f = b.dataset.f; viewPD(); }));
    const qi = el.querySelector('#pdQ'); qi.onchange = () => { viewPD.q = qi.value; viewPD(); };
    el.querySelector('#pdTy').onchange = (e) => { viewPD.ty = e.target.value; viewPD(); };
    const tsel = el.querySelector('#pdT'); if (tsel) tsel.onchange = () => { viewPD.nt = tsel.value; viewPD.openAdd = true; viewPD(); };
    const nd = el.querySelector('#pdNew'); if (nd) nd.ontoggle = () => { viewPD.openAdd = nd.open; };
    const v = (id) => String((el.querySelector('#' + id) || {}).value || '').trim();
    const num = (id) => { const s = v(id).replace(/,/g, ''); return s === '' ? '' : +s; };
    const post = async (list, msg) => { try { toast('Saving…', 20000); for (const [a, kind, atr, o] of list) await atrSave(a, kind, atr, JSON.stringify(o), null); toast(msg); viewPD(); } catch (e) { toast(e.message, 6000); } };
    const f9Of = (p) => { const d = v(p + 'd'); if (!d) return null; return { d, td: v(p + 'td'), pdd: v(p + 'pd') }; };
    const m5Of = (p) => { const d = v(p + 'd'); if (!d) return null; return { d, no: v(p + 'no'), rd: v(p + 'rd') }; };
    const addB = el.querySelector('#pdAdd');
    if (addB) addB.onclick = () => {
      const a = v('pdA').replace(/\D/g, '').replace(/^0+/, ''), ty = v('pdT') || 'req', cl = isDesk ? v('pdC') : me, rem = v('pdR');
      if (a.length < 9) return toast('Type the 10-digit account number'); if (!cl) return toast('Choose the clerk');
      if (all.some((c) => c.a === a && !c.closed)) return toast('This account is already in the PD tracker');
      const list = [];
      if (ty === 'req') { const d = v('pdD'); if (!d) return toast('Give the date of application'); list.push([a, 'pdapp', 'Applied', { ty, d, cl, rem }]); }
      if (ty === 'force') { const f = f9Of('nf9'); if (!f) return toast('Give the Form 9 received date'); if (!f.td || !f.pdd) return toast('Give the TD date and PD date from Form 9'); list.push([a, 'pdapp', 'Applied', { ty, d: f.d, cl, rem }], [a, 'pdf9', 'Received', f]); }
      if (ty === 'old') { const g9 = el.querySelector('#nof9').checked, g5 = el.querySelector('#nom5').checked; if (!g9 && !g5) return toast('Tick Form 9 and / or 5M — whichever has come');
        const f = g9 ? f9Of('nof9') : null, m = g5 ? m5Of('nom5') : null; if (g9 && (!f || !f.td || !f.pdd)) return toast('Give the Form 9 date, TD date and PD date'); if (g5 && (!m || !m.no)) return toast('Give the 5M date and 5M no.');
        list.push([a, 'pdapp', 'Applied', { ty, d: [f && f.d, m && m.d].filter(Boolean).sort()[0], cl, rem }]); if (f) list.push([a, 'pdf9', 'Received', f]); if (m) list.push([a, 'pd5m', 'Received', m]); }
      viewPD.openAdd = false; post(list, 'PD case saved');
    };
    el.querySelectorAll('button[data-pd]').forEach((b) => (b.onclick = () => {
      const a = b.dataset.a, s = b.dataset.pd, c = all.find((x) => x.a === a);
      if (s === 'ind') { const no = v('pi_' + a), d = v('pid_' + a); if (!no) return toast('Type the dispatch number'); if (!d) return toast('Give the indent date'); return post([[a, 'pdind', 'Sent', { no, d }]], 'Indent saved'); }
      if (s === 'f9') { const f = f9Of('p9_' + a + ''); if (!f) return toast('Give the Form 9 received date'); if (!f.td || !f.pdd) return toast('Give the TD date and PD date from Form 9'); if (c.ty === 'req' && f.d < c.di) return toast('Date is before the indent date'); return post([[a, 'pdf9', 'Received', f]], 'Form 9 saved'); }
      if (s === 'm5') { const m = m5Of('p5_' + a + ''); if (!m) return toast('Give the 5M received date'); if (!m.no) return toast('Type the 5M no.'); if (m.rd === '') return toast('Type the 5M reading'); if (c.ty === 'req' && m.d < c.di) return toast('Date is before the indent date'); return post([[a, 'pd5m', 'Received', m]], '5M saved'); }
      if (s === 'amt') { const o = { on: num('pon_' + a), act: num('pac_' + a), fic: num('pfi_' + a) }; if (o.on === '' || o.act === '' || o.fic === '' || [o.on, o.act, o.fic].some((x) => isNaN(x))) return toast('Fill all three amounts (numbers only)'); return post([[a, 'pdamt', 'Saved', { ...o, d: T }]], 'Amounts saved'); }
      if (s === 's3') { const no = v('s3n_' + a), sd = v('s3d_' + a); if (!no || !sd) return toast('Give the Section 3 no. and date'); return post([[a, 'pds3', 'Section 3 issued', { no, sd, d: T }]], 'Section 3 saved'); }
      if (s === 'nodues') { if (!confirm('Mark this case as No dues (no Section 3 / 5)?')) return; return post([[a, 'pds3', 'No dues', { d: T }]], 'Saved — case closed'); }
      if (s === 's5') { const no = v('s5n_' + a), sd = v('s5d_' + a); if (!no || !sd) return toast('Give the Section 5 no. and date'); return post([[a, 'pds5', 'Section 5 issued', { no, sd, d: T }]], 'Section 5 saved'); }
      if (s === 'cl') { const cl = v('pc_' + a); if (!cl) return toast('Choose the clerk'); return post([[a, 'pdapp', 'Applied', { ...c.ap, ty: c.ty, d: c.d0, cl }]], 'Clerk changed'); }
      if (s === 'del') { if (!confirm('Remove this PD case (entered by mistake)?')) return; return post([[a, 'pdapp', 'Deleted', { ...c.ap, ty: c.ty, d: c.d0 }]], 'Removed'); }
      post([[a, PD_K[s], 'Done', { d: T }]], 'Saved');
    }));
    const rb = el.querySelector('#pdReg');
    if (rb) rb.onclick = async () => { const m = v('pdRm'); const rs = regRows.filter((c) => !m || String(c.st.s3.sd || c.st.s3.d).startsWith(m)).sort((p, q2) => String(p.st.s3.sd || p.st.s3.d).localeCompare(String(q2.st.s3.sd || q2.st.s3.d)));
      if (!rs.length) return toast('No cases in the register yet'); saveBlob(await xlsxBlob(PD_REG, rs), 'PD_register_' + (isCl ? nameKey(me) + '_' : '') + (m || 'all') + '.xlsx'); };
    el.querySelector('#pdXl').onclick = async () => {
      const fmt = { cols: [...PD_REG.cols, { h: 'Pending stages (days)', w: 40, f: (c) => (c.closed ? 'Closed' : c.pend.map((p) => pdLbl(p.s) + ' ' + p.n + 'd').join(', ')) }, { h: 'Max days', w: 8, f: (c) => (c.closed ? '' : Math.max(...c.pend.map((p) => p.n))) }, { h: 'Not in bill reports', w: 10, f: (c) => (c.g ? 'Yes' : '') }] };
      saveBlob(await xlsxBlob(fmt, rows), 'PD_tracker_' + T + '.xlsx');
    };
  }
  // ------------------------------------------------------------ JE / TG2: My work (unbilled site work, defective site work, TDC / PD to feed in CC&B)
  const TDCPD = /^(TDC|PD)$/i;
  const billReasonU = (atr) => !/^(TDC|PD|HOUSE LOCK|NOT TRACEABLE)$/i.test(atr || '');
  const billReasonD = (atr) => !/^(House locked|Meter not found)/i.test(atr || '');
  const tdcOf = (r) => atrOk(r, 'utdc');
  const jeUbStat = (r) => {
    const m = umrOf(r), j = ujrOf(r), c = ubBill(r), t = tdcOf(r), p = ubRep(r);
    if (p && TDCPD.test(p.atr)) { if (t && newer(t, p)) return /^Not/.test(t.atr) ? 'norep' : 'fed'; return 'tdc'; }
    if (c && c.atr === 'Need recheck' && newer(c, p)) return 'back';
    if (m && !newer(j, m) && billReasonU(m.atr)) return 'verify';
    return p ? 'ok' : 'norep';
  };
  const jeRcStat = (r) => {
    const m = mrOf(r), j = jeOf(r), b = billOf(r), p = rcRep(r);
    if ((r.rv === 'Resolved' && !repWaits(r)) || (isOK(b) && newer(b, p))) return 'fixed';
    if (b && b.atr === 'Site report required' && newer(b, p)) return 'back';
    if (m && !newer(j, m) && billReasonD(m.atr)) return 'verify';
    return p ? 'ok' : 'norep';
  };
  const jeOwn = (r) => (USER.role === 'tg2' ? !!(USER.subs && USER.subs.length && subIn(USER.subs, r.s)) : nameKey(r.je) === nameKey(USER.name));
  const JH = { card: 'u', f: 'verify', view: 'home', seg: 'all', open: {}, n: 50, list: null, mp: 'm' };
  let JROWS = [];
  function jeCard(r, i, ro) {
    const rc = isRC(r); const st = rc ? jeRcStat(r) : jeUbStat(r); const p = rc ? rcRep(r) : ubRep(r);
    const m = ubMo(r);
    const tag = rc ? `<span class="tag red">${r._carry ? MON3(r._carry) + ' · ' : ''}${rcDefs(r).join(' / ')}</span>` : `<span class="tag amber">${r._carry ? MON3(r._carry) + ' · ' : ''}${r._ub === 'PROV' ? 'PROV' : 'Unbilled'}${m !== '' && m != null ? ' ' + esc(m) + ' m' : ''}</span>`;
    const rd = (k, v, u) => (v === '' || v == null ? '' : `${k} <b class="notr">${esc(v)}</b>${u ? ' ' + u : ''}`);
    const reading = p ? [rd('Imp', p.kwh), rd('Exp', p.exp), rd('Net', p.net), rd('MD', p.md, 'kW')].filter(Boolean).join(' · ') : '';
    const ph = p ? String(p.ph || '').split(',').filter(Boolean).length : 0;
    const c = rc ? billOf(r) : ubBill(r), t = tdcOf(r);
    const extra = st === 'back' ? `<div class="clr"><span class="tag red">Clerk asks recheck</span> <span class="notr">${esc(c.rem || '')}</span></div>`
      : st === 'fed' ? `<div class="clr"><span class="tag green">Fed in CC&B · ${ddmmyyyy(String(t.ts).slice(0, 10))}</span>${repDays(t) > 3 ? ' <span class="tag red">still unbilled</span>' : ''}</div>` : '';
    const B = (k, l, pri) => `<button class="btn sm${pri ? ' primary' : ''}" data-j${k}="${i}">${l}</button>`;
    const acts = ro ? B('o', 'Open') : st === 'verify' ? B('o', 'Open') + B('a', '✓ Agree', 1) + B('o', 'Fill my report')
      : st === 'tdc' ? B('o', 'Open') + B('t', '✓ Fed in CC&B', 1) + B('n', 'Not ' + esc(p.atr))
      : st === 'back' || st === 'norep' ? B('o', 'Open') + B('o', 'Fill my report', 1) : B('o', 'Open');
    return `<div class="clc ${st === 'verify' || st === 'tdc' || st === 'back' ? 'ready' : st === 'fed' || st === 'fixed' ? 'made' : 'info'}"><div class="clh"><b class="notr grow">${esc(r.n || '—')}</b>${tag}</div>
      <div class="cls"><span class="notr">${esc(r.a)}</span> · <span class="notr">${esc(shortSub(r.s))}</span>${r.l !== '' && r.l != null ? ` · <span class="notr">${esc(r.l)} kW</span>` : ''} ${ntTag(r)}</div>
      ${p ? `<div class="clr"><span class="tag ${TDCPD.test(p.atr) || !(rc ? billReasonD(p.atr) : billReasonU(p.atr)) ? '' : 'green'}">${p.who}: ${esc(p.atr)}</span>${p.smn ? ` New meter <b class="notr">${esc(p.smn)}</b>` : ''}</div>${reading ? `<div class="cls">${reading}</div>` : ''}<div class="cls">By <span class="notr">${esc(p.by || '—')}</span>${callBtn(phoneOfRep(p))} · ${ddmmyyyy(String(p.ts).slice(0, 10))}${ph ? ` · 📷 ${ph}` : ''}${p.vd ? ' · 🎥' : ''}</div>`
        : `<div class="cls muted">No site report yet${r.ag ? ` · MR <span class="notr">${esc(mrName(r.ag) || r.ag)}</span>${callBtn(phoneOfMr(r.ag))}` : ''}</div>`}
      ${extra}<div class="clb">${acts}</div></div>`;
  }
  function jeBind(el, redraw) {
    el.querySelectorAll('[data-jo]').forEach((b) => (b.onclick = () => detail(JROWS[+b.dataset.jo])));
    const save = async (btn, r, kind, atr, rem, extra) => { btn.disabled = true; const t0 = btn.textContent; btn.textContent = 'Saving…';
      try { await atrSave(r.a, kind, atr, rem, '', extra || {}); toast('Saved'); const y = window.scrollY; await redraw(); setTimeout(() => window.scrollTo(0, y), 50); }
      catch (e) { toast('Not saved: ' + e.message, 8000); btn.disabled = false; btn.textContent = t0; } };
    el.querySelectorAll('[data-ja]').forEach((b) => (b.onclick = () => { const r = JROWS[+b.dataset.ja]; const rc = isRC(r); const m = rc ? mrOf(r) : umrOf(r);
      save(b, r, rc ? 'dsite' : 'ujr', m.atr, 'Agreed with meter reader report', { mno: m.mno || '', kwh: m.kwh ?? '', md: m.md ?? '', exp: m.exp ?? '', net: m.net ?? '', smn: m.smn || '' }); }));
    el.querySelectorAll('[data-jt]').forEach((b) => (b.onclick = () => save(b, JROWS[+b.dataset.jt], 'utdc', 'Fed in CC&B', '')));
    el.querySelectorAll('[data-jn]').forEach((b) => (b.onclick = () => { const r = JROWS[+b.dataset.jn]; save(b, r, 'utdc', 'Not ' + ubRep(r).atr, '').then(() => toast('Now fill your site report for this consumer')); }));
  }
  function jeCards(rows, el, redraw) {
    JROWS = rows;
    return rows.length ? rows.slice(0, JH.n).map((r, i) => jeCard(r, i)).join('') + (rows.length > JH.n ? `<button class="btn block" id="jmore">Show more (${N(rows.length - JH.n)})</button>` : '') : '<div class="empty">Nothing here.</div>';
  }
  async function jeData() {
    const ub = (await ubRows()).filter(jeOwn), rc = (await rcRows()).filter(jeOwn);
    let done = []; try { done = (await getRows('atrdone')).filter((r) => r.k === 'utdc' && /^Fed/.test(r.atr) && jeOwn(r)); } catch (e) {}
    return { ub, rc, done };
  }
  async function viewJE() {
    await atrRefresh();
    const el = $('view'); const D = await jeData();
    if (JH.view === 'subs') return jeSubs(el, D);
    if (JH.view === 'mrs') return jeMrs(el, D);
    if (JH.view === 'list') return jeList(el);
    const U2 = D.ub.map((r) => ({ r, s: jeUbStat(r) })), R2 = D.rc.map((r) => ({ r, s: jeRcStat(r) }));
    const c = (X, s) => X.filter((x) => x.s === s).length;
    const ubNoTdc = U2.filter((x) => x.s !== 'tdc' && x.s !== 'fed');
    const tdAlready = UB_TD.filter(jeOwn).filter((r) => { const p = ubRep(r); return p && TDCPD.test(p.atr); });
    const mon = curYM(); const cleared = D.done.filter((r) => String(r.ats || '').slice(0, 7) >= (MRD.carryM || mon));
    const ageU = (r) => +ubMo(r) || 0, ageR = (r) => ageD(r) || 0;
    const draw = () => {
      let rows, chips;
      const chip = (f, n, l) => `<button class="fchip ${JH.f === f ? 'on' : ''}" data-f="${f}">${l} ${N(n)}</button>`;
      if (JH.card === 't') {
        chips = chip('tdc', c(U2, 'tdc'), 'To feed') + chip('fed', c(U2, 'fed'), 'Fed, waiting') + chip('clr', cleared.length, 'Cleared') + chip('tdcb', tdAlready.length, 'Already TD in CC&B');
        rows = JH.f === 'tdcb' ? tdAlready : JH.f === 'clr' ? null : U2.filter((x) => x.s === JH.f).map((x) => x.r).sort((a, b) => ageU(b) - ageU(a));
      } else {
        const X = JH.card === 'u' ? ubNoTdc : R2;
        const mcn = (x) => { const p = isRC(x.r) ? rcRep(x.r) : ubRep(x.r); return !!p && MCN_RE.test(p.atr || '') && !hasRead(p); };
        chips = chip('verify', c(X, 'verify'), 'To verify') + chip('back', c(X, 'back'), 'Clerk rechecks') + chip('mcn', X.filter(mcn).length, 'Meter change needed') + chip('norep', c(X, 'norep'), 'No report yet') + chip('all', X.length, 'All pending');
        rows = X.filter((x) => JH.f === 'all' || (JH.f === 'mcn' ? mcn(x) : x.s === JH.f)).map((x) => x.r).sort((a, b) => (JH.card === 'u' ? ageU(b) - ageU(a) : ageR(b) - ageR(a)));
      }
      const card = (k, title, big, nums, red) => `<button class="jcard ${JH.card === k ? 'on' : ''}" data-c="${k}"><div class="jch"><b>${title}</b><span class="${red ? 'bad' : ''}">${N(big)}</span></div><div class="jcn">${nums}</div></button>`;
      const nm = (n, l) => `<span><b>${N(n)}</b> ${l}</span>`;
      el.innerHTML = `<div class="jcards">${card('u', '1 · Unbilled / PROV', ubNoTdc.length, nm(ubNoTdc.filter((x) => umrOf(x.r)).length, 'MR reported') + nm(c(ubNoTdc, 'verify'), 'to verify') + nm(c(ubNoTdc, 'norep'), 'no report'))}
        ${card('d', '2 · Defective bills (RDF / CDF)', R2.filter((x) => x.s !== 'fixed').length, nm(R2.filter((x) => mrOf(x.r)).length, 'MR reported') + nm(c(R2, 'verify'), 'to verify') + nm(c(R2, 'back'), 'clerk rechecks'))}
        ${card('t', '3 · TDC / PD to feed in CC&B', c(U2, 'tdc'), nm(c(U2, 'fed'), 'fed, waiting') + nm(cleared.length, 'cleared') + nm(tdAlready.length, 'already TD in CC&B'), c(U2, 'tdc') > 0)}</div>
        <div class="fchips">${chips}</div>
        <div id="jlist">${rows ? jeCards(rows) : cleared.length ? cleared.map((r) => `<div class="clc made"><div class="clh"><b class="notr grow">${esc(r.n || '—')}</b><span class="tag green">Cleared ✓</span></div><div class="cls"><span class="notr">${esc(r.a)}</span> · <span class="notr">${esc(shortSub(r.s))}</span> · fed ${ddmmyyyy(r.ats)}</div></div>`).join('') : '<div class="empty">Nothing here.</div>'}</div>
        <button class="jlink" id="jsubs"><span>Substation-wise</span><span class="muted">›</span></button>
        <button class="jlink" id="jmrs"><span>Meter readers in my area</span><span class="muted">bills made / wrong / not made ›</span></button>`;
      el.querySelectorAll('[data-c]').forEach((b) => (b.onclick = () => { JH.card = b.dataset.c; JH.f = JH.card === 't' ? 'tdc' : 'verify'; JH.n = 50; draw(); }));
      el.querySelectorAll('.fchip[data-f]').forEach((b) => (b.onclick = () => { JH.f = b.dataset.f; JH.n = 50; draw(); }));
      const mo = el.querySelector('#jmore'); if (mo) mo.onclick = () => { JH.n += 50; draw(); };
      el.querySelector('#jsubs').onclick = () => { JH.view = 'subs'; viewJE(); };
      el.querySelector('#jmrs').onclick = () => { JH.view = 'mrs'; viewJE(); };
      jeBind(el, viewJE);
    };
    draw();
  }
  const jeBack = (el) => { const b = el.querySelector('#jback'); if (b) b.onclick = () => { JH.view = JH.prev || 'home'; JH.prev = ''; viewJE(); }; };
  function jeOpenList(title, rows, from) { JH.list = { title, rows }; JH.prev = from; JH.view = 'list'; JH.n = 50; viewJE(); }
  function jeList(el) {
    const L = JH.list || { title: '', rows: [] };
    el.innerHTML = `<div class="rchead"><button class="btn sm" id="jback">‹ Back</button><b class="grow" style="margin-left:8px">${esc(L.title)}</b><span class="muted">${N(L.rows.length)}</span></div>${jeCards(L.rows)}`;
    jeBack(el); const mo = el.querySelector('#jmore'); if (mo) mo.onclick = () => { JH.n += 50; jeList(el); };
    jeBind(el, viewJE);
  }
  function jeSubs(el, D) {
    const inSeg = (r) => (JH.seg === 'all' ? true : JH.seg === 'nov' ? !!r._carry : !r._carry);
    const all = D.ub.filter(inSeg).map((r) => ({ r, k: r._ub === 'PROV' ? 'p' : 'u' })).concat(D.rc.filter((r) => r.rv !== 'Resolved' && inSeg(r)).map((r) => ({ r, k: 'd' })));
    const subs = {}; for (const x of all) { const s2 = shortSub(x.r.s) || 'Unknown'; const o = (subs[s2] = subs[s2] || { u: [], p: [], d: [], mr: {} }); o[x.k].push(x.r); const ag = x.r.ag || ''; const q = (o.mr[ag] = o.mr[ag] || { u: [], p: [], d: [] }); q[x.k].push(x.r); }
    const keys = Object.keys(subs).sort((a, b) => (subs[b].u.length + subs[b].p.length + subs[b].d.length) - (subs[a].u.length + subs[a].p.length + subs[a].d.length));
    const LST = []; const cell = (rows, title) => { if (!rows.length) return '<td>0</td>'; LST.push([title, rows]); return `<td class="ck" data-l="${LST.length - 1}">${N(rows.length)}</td>`; };
    const sg = (k, l) => `<button class="fchip ${JH.seg === k ? 'on' : ''}" data-s="${k}">${l}</button>`;
    let body = '';
    for (const s2 of keys) { const o = subs[s2]; const open = !!JH.open[s2];
      body += `<tr class="jsr"><td class="fz"><div class="jsn"><button class="jpl" data-x="${esc(s2)}">${open ? '−' : '+'}</button><b>${esc(s2)}</b></div></td>${cell(o.u, s2 + ' · Unbilled')}${cell(o.p, s2 + ' · PROV')}${cell(o.d, s2 + ' · Defective')}</tr>`;
      if (open) for (const [ag, q] of Object.entries(o.mr).sort((a, b) => (b[1].u.length + b[1].p.length + b[1].d.length) - (a[1].u.length + a[1].p.length + a[1].d.length))) {
        const nm2 = ag ? `${mrName(ag) || ag}` : 'No MR found';
        body += `<tr class="jmr"><td class="fz"><b class="notr" style="font-weight:500">${esc(nm2)}</b>${callBtn(phoneOfMr(ag))}${ag && mrName(ag) ? `<small class="notr">${esc(ag)}</small>` : ''}</td>${cell(q.u, nm2 + ' · ' + s2 + ' · Unbilled')}${cell(q.p, nm2 + ' · ' + s2 + ' · PROV')}${cell(q.d, nm2 + ' · ' + s2 + ' · Defective')}</tr>`; }
    }
    const tot = (k) => keys.reduce((n, s2) => n + subs[s2][k].length, 0);
    el.innerHTML = `<div class="rchead"><button class="btn sm" id="jback">‹ Back</button><b class="grow" style="margin-left:8px">Substation-wise</b></div>
      <div class="fchips">${sg('all', 'All')}${sg('nov', (MON3(MRD.carryM) || 'Last month') + ' pending')}${sg('cur', 'This month')}</div>
      <div class="rtw"><table class="rtab narrow"><thead><tr><th class="fz">Substation</th><th>Unbilled</th><th>PROV</th><th>Defective</th></tr></thead><tbody>${body}<tr class="jtot"><td class="fz"><b>Total</b></td><td><b>${N(tot('u'))}</b></td><td><b>${N(tot('p'))}</b></td><td><b>${N(tot('d'))}</b></td></tr></tbody></table></div>
      <div class="muted" style="font-size:12px;margin-top:6px">Tap + to see meter readers, a number to open its list. Unbilled is linked to the reader who billed the consumer last time (or the reader of its book).</div>`;
    jeBack(el);
    el.querySelectorAll('[data-s]').forEach((b) => (b.onclick = () => { JH.seg = b.dataset.s; jeSubs(el, D); }));
    el.querySelectorAll('[data-x]').forEach((b) => (b.onclick = () => { const k = b.dataset.x; JH.open[k] = !JH.open[k]; jeSubs(el, D); }));
    el.querySelectorAll('td[data-l]').forEach((t) => (t.onclick = () => { const [title, rows] = LST[+t.dataset.l]; jeOpenList(title, rows, 'subs'); }));
  }
  function jeMrs(el, D) {
    const J = MRD.je || {}; const latest = String(MRD.reportDate || '').slice(0, 10); const mon = curYM();
    const mineSub = (s2) => (USER.role === 'tg2' ? !!(USER.subs && USER.subs.length && subIn(USER.subs, s2)) : nameKey(J[s2]) === nameKey(USER.name));
    const inP = (bd) => (JH.mp === 't' ? String(bd).slice(0, 10) === latest : String(bd).slice(0, 7) === mon);
    const P = {}; const g = (ag) => (P[ag] = P[ag] || { ag, made: 0, wrong: 0, w: { rdf: 0, cdf: 0, idf: 0, prov: 0 }, not: [], wr: [], rep: 0 });
    for (const r of cube()) { if (!r.ag || !mineSub(r.s) || !inP(r.bd)) continue; const o = g(r.ag); o.made += +r.n || 0; for (const k of ['rdf', 'cdf', 'idf', 'prov']) { o.w[k] += +r[k] || 0; o.wrong += +r[k] || 0; } }
    for (const r of D.ub) if (r.ag && r._ub !== 'PROV') g(r.ag).not.push(r);
    for (const r of D.ub.filter((x) => x._ub === 'PROV').concat(D.rc)) if (r.ag && P[r.ag]) P[r.ag].wr.push(r);
    const accts = new Set(D.ub.concat(D.rc).map((r) => r.a));
    const uidOf = {}; for (const u of MRD.users || []) if (u.mr) uidOf[idKey(u.id)] = u.mr;
    for (const [k, x] of Object.entries(ATR.map)) { const [a, kind] = k.split('|'); if ((kind === 'umr' || kind === 'dmr') && accts.has(a) && String(x.ts || '').slice(0, 7) >= (MRD.carryM || mon)) { const ag = uidOf[x.uid] || ''; if (ag) g(ag).rep++; } }
    const rows = Object.values(P).sort((a, b) => (b.not.length + b.wrong) / Math.max(1, b.made) - (a.not.length + a.wrong) / Math.max(1, a.made));
    const sg = (k, l) => `<button class="fchip ${JH.mp === k ? 'on' : ''}" data-p="${k}">${l}</button>`;
    if (JH.mr) { const o = P[JH.mr]; if (o) { const nm2 = mrName(o.ag) || o.ag;
      const ln = (l, n, cls = '') => `<div class="jrow"><span>${l}</span><b class="${cls}">${N(n)}</b></div>`;
      el.innerHTML = `<div class="rchead"><button class="btn sm" id="jmback">‹ Back</button><b class="grow notr" style="margin-left:8px">${esc(nm2)} · ${esc(o.ag)}</b>${callBtn(phoneOfMr(o.ag))}</div><div class="muted" style="font-size:12px">${JH.mp === 't' ? 'Latest day' : 'This month'} · in your substations</div>
        <div class="kpis"><div class="kp"><b>${N(o.made)}</b><span>Bills made</span></div><button class="kp" id="jmw"><b class="${o.wrong ? 'bad' : ''}">${N(o.wrong)}</b><span>Made wrong</span></button><button class="kp" id="jmn"><b class="${o.not.length ? 'bad' : ''}">${N(o.not.length)}</b><span>Not made</span></button></div>
        ${ln('RDF', o.w.rdf)}${ln('CDF', o.w.cdf)}${ln('IDF', o.w.idf)}${ln('PROV', o.w.prov)}${ln('Site reports filled', o.rep)}`;
      el.querySelector('#jmback').onclick = () => { JH.mr = ''; jeMrs(el, D); };
      el.querySelector('#jmw').onclick = () => jeOpenList(nm2 + ' · PROV / defective pending', o.wr, 'mrs');
      el.querySelector('#jmn').onclick = () => jeOpenList(nm2 + ' · Not made', o.not, 'mrs');
      return; } JH.mr = ''; }
    el.innerHTML = `<div class="rchead"><button class="btn sm" id="jback">‹ Back</button><b class="grow" style="margin-left:8px">Meter readers in my area</b></div>
      <div class="fchips">${sg('m', 'This month')}${sg('t', 'Latest day')}</div>
      <div class="rtw"><table class="rtab narrow"><thead><tr><th class="fz">Meter reader</th><th>Bills made</th><th>Made wrong</th><th>Not made</th><th>Reports</th></tr></thead><tbody>${rows.map((o, i) => `<tr class="rcr" data-i="${i}"><td class="fz"><b class="notr">${esc(mrName(o.ag) || o.ag)}</b>${callBtn(phoneOfMr(o.ag))}${mrName(o.ag) ? `<small class="notr">${esc(o.ag)}</small>` : ''}</td><td>${N(o.made)}</td><td class="${o.wrong ? 'bad' : ''}">${N(o.wrong)}</td><td class="${o.not.length ? 'bad' : ''}">${N(o.not.length)}</td><td>${N(o.rep)}</td></tr>`).join('')}</tbody></table></div>
      <div class="muted" style="font-size:12px;margin-top:6px">Weakest first. Made wrong = RDF, CDF, IDF, PROV bills. Not made = unbilled consumers linked to the reader who billed them last time (or the reader of their book). Tap a reader to open.</div>`;
    jeBack(el);
    el.querySelectorAll('[data-p]').forEach((b) => (b.onclick = () => { JH.mp = b.dataset.p; jeMrs(el, D); }));
    el.querySelectorAll('tr.rcr[data-i]').forEach((t) => (t.onclick = () => { JH.mr = rows[+t.dataset.i].ag; jeMrs(el, D); }));
  }
  // ------------------------------------------------------------ ADMIN: Bill check (odd high bills) and Staff pending
  const BC = { f: 'open', c: 'all', t: '', n: 60 };
  const bcSt = (r) => { const x = atrOk(r, 'bchk'); return !x ? 'open' : /correct/i.test(x.atr) ? 'ok' : 'sent'; };
  const histTxt = (h) => String(h || '').split(';').filter(Boolean).map((p) => { const [ym, u, a] = p.split(':'); return `<span class="bch"><b>${MON3(ym)}</b>${u !== '' ? N(+u) + ' u' : '—'}${a !== '' ? ' · ₹' + N(+a) : ''}</span>`; }).join('');
  async function viewBillChk() {
    await atrRefresh();
    const el = $('view'); let rows = []; try { rows = await getRows('billchk'); } catch (e) { el.innerHTML = '<div class="empty">Bill check data is not published yet. Run Publish Web.bat.</div>'; return; }
    if (S.div && S.div !== 'BOTH') rows = rows.filter((r) => r.d === S.div);
    const X = rows.map((r) => ({ r, s: bcSt(r) }));
    const cats = [...new Set(rows.map((r) => r.t))].sort();
    const draw = () => {
      const rs = X.filter((x) => x.s === BC.f && (BC.c === 'all' || x.r.dg === BC.c) && (!BC.t || x.r.t === BC.t)).map((x) => x.r);
      JROWS = rs;
      const sum = (a) => a.reduce((s, r) => s + (+r.ca || 0), 0);
      const kp = (f, n, l) => `<button class="kp ${BC.f === f ? 'on' : ''}" data-f="${f}"><b>${N(n)}</b><span>${l}</span></button>`;
      const chip = (c, l) => `<button class="fchip ${BC.c === c ? 'on' : ''}" data-c="${c}">${l} ${N(X.filter((x) => x.s === BC.f && (c === 'all' || x.r.dg === c) && (!BC.t || x.r.t === BC.t)).length)}</button>`;
      el.innerHTML = `<div class="rchead"><b>🧪 Bill check</b><span class="muted">high bills that are odd for this consumer and for his category</span></div>
        <div class="kpis k4">${kp('open', X.filter((x) => x.s === 'open').length, 'To check')}<div class="kp"><b>₹${N(Math.round(sum(X.filter((x) => x.s === 'open').map((x) => x.r)) / 1000))}k</b><span>Amount to check</span></div>${kp('sent', X.filter((x) => x.s === 'sent').length, 'Sent to clerk')}${kp('ok', X.filter((x) => x.s === 'ok').length, 'Marked correct')}</div>
        <div class="fchips">${chip('all', 'All')}${chip('Likely wrong reading', 'Wrong reading?')}${chip('Likely wrong tariff / charges / assessment', 'Wrong tariff / charges?')}${chip('Check reading', 'Check reading')}${chip('Check bill', 'Check bill')}${chip('No history', 'No history')}</div>
        <div class="row" style="gap:6px;margin:6px 0"><select id="bct" style="flex:1"><option value="">All categories</option>${cats.map((c) => `<option ${BC.t === c ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select><button class="btn sm" id="bcdl">⬇ Excel</button></div>
        <div class="muted" style="font-size:12px;margin-bottom:6px">${N(rs.length)} bills · LMV1 / LMV2 from ₹10,000, other categories from ₹20,000 · highest first</div>
        ${rs.length ? rs.slice(0, BC.n).map((r, i) => bcCard(r, i)).join('') + (rs.length > BC.n ? `<button class="btn block" id="bcmore">Show more (${N(rs.length - BC.n)})</button>` : '') : '<div class="empty">Nothing here.</div>'}`;
      el.querySelectorAll('.kp[data-f]').forEach((b) => (b.onclick = () => { BC.f = b.dataset.f; BC.n = 60; draw(); }));
      el.querySelectorAll('.fchip[data-c]').forEach((b) => (b.onclick = () => { BC.c = b.dataset.c; BC.n = 60; draw(); }));
      el.querySelector('#bct').onchange = (e) => { BC.t = e.target.value; draw(); };
      const mo = el.querySelector('#bcmore'); if (mo) mo.onclick = () => { BC.n += 60; draw(); };
      el.querySelector('#bcdl').onclick = () => { const H = ['Account', 'Name', 'Category', 'Load kW', 'Division', 'Substation', 'Meter reader', 'Clerk', 'Bill date', 'Basis', 'Units', 'Current bill', 'Amount payable', 'His usual units', 'His usual bill', 'Category 95% bill', 'Caught by', 'Likely cause', 'Reason', 'Last months (units / bill)'];
        const lines = [H].concat(rs.map((r) => [r.a, r.n, r.t, r.l, r.d, r.s, r.ag, r.cl, r.bd, r.bb, r.u, r.ca, r.ap, r.uu, r.ua, r.cp, r.by, r.dg, r.why, String(r.h || '').replace(/;/g, ' | ')]));
        const csv = '﻿' + lines.map((l) => l.map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`).join(',')).join('\r\n'); const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' })); a.download = 'bill-check.csv'; a.click(); };
      el.querySelectorAll('[data-bo]').forEach((b) => (b.onclick = () => detail(JROWS[+b.dataset.bo])));
      const save = async (btn, r, atr) => { btn.disabled = true; const t0 = btn.textContent; btn.textContent = 'Saving…'; try { await atrSave(r.a, 'bchk', atr, '', '', {}); toast(atr === 'Bill is correct' ? 'Marked correct' : 'Sent to ' + (r.cl || 'clerk')); const y = window.scrollY; await viewBillChk(); setTimeout(() => window.scrollTo(0, y), 50); } catch (e) { toast('Not saved: ' + e.message, 8000); btn.disabled = false; btn.textContent = t0; } };
      el.querySelectorAll('[data-bk]').forEach((b) => (b.onclick = () => save(b, JROWS[+b.dataset.bk], 'Bill is correct')));
      el.querySelectorAll('[data-bs]').forEach((b) => (b.onclick = () => save(b, JROWS[+b.dataset.bs], 'Send to clerk')));
      el.querySelectorAll('[data-bu]').forEach((b) => (b.onclick = () => save(b, JROWS[+b.dataset.bu], 'Reopened')));
    };
    draw();
  }
  function bcCard(r, i) {
    const st = bcSt(r); const tel = phoneOfMr(r.ag);
    const wa = tel ? `https://wa.me/91${tel}?text=${encodeURIComponent(`${mrName(r.ag) || r.ag} — please re-check this bill on site\nConsumer: ${r.a} · ${r.n} · ${shortSub(r.s)}\nDec bill: ${N(r.u)} units · ₹${N(r.ca)} (his usual ${r.uu ? N(r.uu) + ' units' : '—'}${r.ua ? ' · ₹' + N(r.ua) : ''})\nMeter: ${r.sn || ''}\nPlease send the current reading with a photo.`)}` : '';
    return `<div class="clc ${st === 'open' ? 'ready' : st === 'ok' ? 'made' : 'info'}"><div class="clh"><b class="notr grow">${esc(r.n || '—')}</b><span class="tag red">₹${N(r.ca)}</span></div>
      <div class="cls"><span class="notr">${esc(r.a)}</span> · ${esc(r.t)} · ${esc(r.l)} kW · <span class="notr">${esc(shortSub(r.s))}</span> · ${esc(r.ty || '')}</div>
      <div class="clr"><span class="tag ${/reading/i.test(r.dg) ? 'amber' : /tariff/i.test(r.dg) ? 'blue' : ''}">${esc(r.dg)}</span> <span class="muted">${esc(r.by)}</span></div>
      <div class="bcx"><div><small>This bill</small><b>${N(r.u)} u · ₹${N(r.ca)}</b></div><div><small>His usual</small><b>${r.uu ? N(r.uu) + ' u' : '—'}${r.ua ? ' · ₹' + N(r.ua) : ''}</b></div><div><small>Category 95%</small><b>₹${N(r.cp)}</b></div></div>
      <div class="bchs">${histTxt(r.h)}</div>
      <div class="cls">${esc(r.why)}</div>
      <div class="cls">MR <span class="notr">${esc(mrName(r.ag) || r.ag || '—')}</span>${tel ? `<a class="callb" href="tel:+91${tel}">📞</a><a class="callb wa" target="_blank" rel="noopener" href="${wa}">💬</a>` : ''} · Clerk <span class="notr">${esc(r.cl || '—')}</span> · ${esc(r.bb)} ${esc(ddmmyyyy(r.bd))}</div>
      <div class="clb"><button class="btn sm" data-bo="${i}">Open</button>${st === 'open' ? `<button class="btn sm" data-bk="${i}">✓ Bill is correct</button><button class="btn sm primary" data-bs="${i}">Send to clerk</button>` : `<span class="tag ${st === 'ok' ? 'green' : 'amber'}">${st === 'ok' ? 'Marked correct' : 'Sent to ' + esc(r.cl || 'clerk')}</span><button class="btn sm" data-bu="${i}">Undo</button>`}</div></div>`;
  }
  // bill-check cases the admin sent to a clerk join his Bills to revise
  async function bcForClerk() {
    let rows = []; try { rows = await getRows('billchk'); } catch (e) { return []; }
    return rows.filter((r) => bcSt(r) === 'sent' && (!USER || USER.role !== 'clerk' || nameKey(r.cl) === nameKey(USER.name))).map((r) => ({ ...r, _bc: 1, df: 'Bill check', rv: '' }));
  }

  // ---------- Staff pending: what is waiting on each clerk and each JE / TG2
  const SP = { tab: 'cl', who: '' };
  async function viewStaff() {
    await atrRefresh();
    const el = $('view');
    const ub = await clerkUbRows(), rc = (await rcRows()).concat(await bcForClerk());
    const ubA = await ubRows(), rcA = await rcRows();
    const today = todayIST(), mon = today.slice(0, 7);
    const acts = Object.entries(ATR.map).map(([k, x]) => { const [a, kind] = k.split('|'); return { ...x, a, kind, day: String(x.ts || '').slice(0, 10) }; });
    // clerks
    const C = {}; const cg = (n) => (C[nameKey(n)] = C[nameKey(n)] || { name: n, make: [], rev: [], over: [], wait: [], t: 0, m: 0 });
    for (const r of ub) { const s = cmStat(r); if (!r.cl) continue; const o = cg(r.cl); if (s === 'ready') { o.make.push(r); if (repDays(ubRep(r)) > 3) o.over.push(r); } else if (s === 'wait') o.wait.push(r); }
    for (const r of rc) { const s = rvStat(r); if (!r.cl) continue; const o = cg(r.cl); if (s === 'ready') { o.rev.push(r); if (repDays(rcRep(r) || {}) > 3 && !r._bc) o.over.push(r); } else if (s === 'wait') o.wait.push(r); }
    for (const x of acts) if ((x.kind === 'ubill' && x.atr === 'Bill made') || (x.kind === 'dbill' && x.atr === 'Bill revised')) { const o = C[nameKey(x.by)]; if (o) { if (x.day === today) o.t++; if (x.day.slice(0, 7) === mon) o.m++; } }
    for (const u of MRD.users || []) if (String(u.role).toUpperCase() === 'CLERK') cg(u.name || u.id);
    // JE / TG2
    const Jm = {}; const jg = (n, subs) => (Jm[nameKey(n)] = Jm[nameKey(n)] || { name: n, subs, ver: [], back: [], mcn: [], tdc: [], m: 0 });
    const jusers = (MRD.users || []).filter((u) => ['JE', 'TG2'].includes(String(u.role).toUpperCase()));
    for (const u of jusers) jg(u.name || u.id, String(u.role).toUpperCase() === 'TG2' ? (u.subs || []) : null);
    for (const n of new Set(Object.values(MRD.je || {}).filter(Boolean))) jg(n, null);
    const ownerOf = (r) => Object.values(Jm).filter((o) => (o.subs ? o.subs.length && subIn(o.subs, r.s) : nameKey(o.name) === nameKey(r.je)));
    const mcnP = (r) => { const p = isRC(r) ? rcRep(r) : ubRep(r); return !!p && MCN_RE.test(p.atr || '') && !hasRead(p); };
    for (const r of ubA) { const s = jeUbStat(r); for (const o of ownerOf(r)) { if (s === 'verify') o.ver.push(r); if (s === 'back') o.back.push(r); if (s === 'tdc') o.tdc.push(r); if (mcnP(r)) o.mcn.push(r); } }
    for (const r of rcA) { const s = jeRcStat(r); for (const o of ownerOf(r)) { if (s === 'verify') o.ver.push(r); if (s === 'back') o.back.push(r); if (mcnP(r)) o.mcn.push(r); } }
    for (const x of acts) if (['ujr', 'dsite', 'utdc'].includes(x.kind) && x.day.slice(0, 7) === mon) { const o = Jm[nameKey(x.by)]; if (o) o.m++; }
    const telOfName = (n) => { const u = (MRD.users || []).find((x) => nameKey(x.name) === nameKey(n)); return u ? telOf(u.m) : ''; };
    const callI = (n) => { const t = telOfName(n); return t && t.length === 10 ? `<a class="callb" href="tel:+91${t}" onclick="event.stopPropagation()">📞</a>` : ''; };
    if (SP.who) return staffOne(el, SP.tab === 'cl' ? C[SP.who] : Jm[SP.who], telOfName);
    const cl = Object.entries(C).sort((a, b) => b[1].over.length - a[1].over.length || (b[1].make.length + b[1].rev.length) - (a[1].make.length + a[1].rev.length));
    const je = Object.entries(Jm).sort((a, b) => (b[1].ver.length + b[1].tdc.length + b[1].back.length) - (a[1].ver.length + a[1].tdc.length + a[1].back.length));
    const S2 = (a, k) => a.reduce((s, [, o]) => s + (Array.isArray(o[k]) ? o[k].length : o[k]), 0);
    el.innerHTML = `<div class="rchead"><b>👥 Staff pending</b></div>
      <div class="seg2"><button class="${SP.tab === 'cl' ? 'on' : ''}" data-t="cl">Clerks</button><button class="${SP.tab === 'je' ? 'on' : ''}" data-t="je">JE &amp; TG2</button></div>
      ${SP.tab === 'cl' ? `<div class="kpis"><div class="kp"><b>${N(S2(cl, 'make'))}</b><span>Bills to make</span></div><div class="kp"><b>${N(S2(cl, 'rev'))}</b><span>Bills to revise</span></div><div class="kp"><b class="${S2(cl, 'over') ? 'bad' : ''}">${N(S2(cl, 'over'))}</b><span>Over 3 days</span></div></div>
        <div class="rtw"><table class="rtab narrow"><thead><tr><th class="fz">Clerk</th><th>To make</th><th>To revise</th><th>Over 3 days</th><th>Done today</th><th>This month</th></tr></thead><tbody>${cl.map(([k, o]) => `<tr class="rcr" data-k="${esc(k)}"><td class="fz"><b class="notr">${esc(o.name)}</b>${callI(o.name)}</td><td>${N(o.make.length)}</td><td>${N(o.rev.length)}</td><td class="${o.over.length ? 'bad' : ''}">${N(o.over.length)}</td><td>${N(o.t)}</td><td>${N(o.m)}</td></tr>`).join('')}</tbody></table></div>
        <div class="muted" style="font-size:12px;margin-top:6px">Counts only bills that can be done now (site report with a reading, or a bill you sent from Bill check). Most overdue first. Tap a clerk to open.</div>`
      : `<div class="kpis"><div class="kp"><b>${N(S2(je, 'ver'))}</b><span>To verify</span></div><div class="kp"><b class="${S2(je, 'tdc') ? 'bad' : ''}">${N(S2(je, 'tdc'))}</b><span>TDC / PD to feed</span></div><div class="kp"><b>${N(S2(je, 'back'))}</b><span>Clerk rechecks</span></div></div>
        <div class="rtw"><table class="rtab narrow"><thead><tr><th class="fz">JE / TG2</th><th>To verify</th><th>Rechecks</th><th>Meter change</th><th>TDC / PD</th><th>Done month</th></tr></thead><tbody>${je.map(([k, o]) => `<tr class="rcr" data-k="${esc(k)}"><td class="fz"><b class="notr">${esc(o.name)}</b>${callI(o.name)}</td><td>${N(o.ver.length)}</td><td>${N(o.back.length)}</td><td>${N(o.mcn.length)}</td><td class="${o.tdc.length ? 'bad' : ''}">${N(o.tdc.length)}</td><td>${N(o.m)}</td></tr>`).join('')}</tbody></table></div>
        <div class="muted" style="font-size:12px;margin-top:6px">Only their own substations. Most pending first. Tap a JE to open.</div>`}`;
    el.querySelectorAll('.seg2 [data-t]').forEach((b) => (b.onclick = () => { SP.tab = b.dataset.t; viewStaff(); }));
    el.querySelectorAll('tr.rcr[data-k]').forEach((t) => (t.onclick = () => { SP.who = t.dataset.k; viewStaff(); }));
  }
  function staffOne(el, o, telOfName) {
    if (!o) { SP.who = ''; return viewStaff(); }
    const tel = telOfName(o.name); const isC = SP.tab === 'cl';
    const L = isC ? [['Ready to bill', o.make], ['Ready to revise', o.rev], ['Over 3 days', o.over, 1], ['Waiting for reading / meter change', o.wait]] : [['To verify', o.ver], ['Clerk rechecks', o.back], ['Meter change needed', o.mcn], ['TDC / PD to feed', o.tdc, 1]];
    const pend = isC ? o.over.concat(o.make.filter((r) => !o.over.includes(r)), o.rev.filter((r) => !o.over.includes(r))) : o.tdc.concat(o.ver, o.back);
    const msg = `${o.name} — pending on your ID in the billing app (${N(pend.length)}):\n` + pend.slice(0, 20).map((r, i) => `${i + 1}. ${r.a} ${r.n || ''}`).join('\n') + (pend.length > 20 ? `\n…and ${pend.length - 20} more` : '') + '\nPlease complete these today.';
    el.innerHTML = `<div class="rchead"><button class="btn sm" id="spb">‹ Back</button><b class="grow notr" style="margin-left:8px">${esc(o.name)}</b></div>
      <div class="clb" style="margin-bottom:10px">${tel ? `<a class="btn sm" href="tel:+91${tel}">📞 Call</a><a class="btn sm wa" style="background:#25D366;border-color:#25D366;color:#fff" target="_blank" rel="noopener" href="https://wa.me/91${tel}?text=${encodeURIComponent(msg)}">WhatsApp list</a>` : '<span class="muted">No mobile in USERS sheet</span>'}</div>
      ${L.map(([l, rows, red], i) => `<button class="jlink" data-i="${i}"><span class="${red && rows.length ? 'bad' : ''}">${l}</span><span class="muted">${N(rows.length)} ›</span></button>`).join('')}
      ${isC ? `<div class="jrow"><span>Done today / this month</span><b>${N(o.t)} / ${N(o.m)}</b></div>` : `<div class="jrow"><span>Reports done this month</span><b>${N(o.m)}</b></div>`}`;
    el.querySelector('#spb').onclick = () => { SP.who = ''; viewStaff(); };
    el.querySelectorAll('.jlink[data-i]').forEach((b) => (b.onclick = () => { const [l, rows] = L[+b.dataset.i]; JROWS = rows; el.innerHTML = `<div class="rchead"><button class="btn sm" id="spb2">‹ Back</button><b class="grow" style="margin-left:8px">${esc(o.name)} · ${esc(l)}</b><span class="muted">${N(rows.length)}</span></div>${rows.length ? rows.slice(0, 200).map((r, i) => jeCard(r, i, true)).join('') : '<div class="empty">Nothing here.</div>'}`;
      el.querySelector('#spb2').onclick = () => staffOne(el, o, telOfName); el.querySelectorAll('[data-jo]').forEach((x) => (x.onclick = () => detail(JROWS[+x.dataset.jo]))); }));
  }
  async function viewMyWork() {
    await atrRefresh();
    const el = $('view'); const all = allReports();
    if (USER && USER.role !== 'sup') return repListView(el, all.filter((x) => repOf(x, USER)), 'My site reports');
    // admin / supervisor: everyone who reports, with today / this month counts
    const today = todayIST(), mon = today.slice(0, 7);
    const people = new Map();
    for (const u of MRD.users || []) if (['MR', 'JE', 'TG2'].includes(String(u.role).toUpperCase())) people.set(idKey(u.id), { key: idKey(u.id), name: u.name || u.id, id: u.id, role: String(u.role).toUpperCase(), mr: u.mr || '' });
    for (const x of all) { const k = x.uid || 'N:' + nameKey(x.by); if (!people.has(k)) people.set(k, { key: x.uid || '', name: x.by || '—', id: x.uid || '', role: x.role ? String(x.role).toUpperCase() : '', mr: '' }); }
    const rows = [...people.values()].map((p) => { const reps = all.filter((x) => (p.key ? x.uid === p.key || (!x.uid && nameKey(x.by) === nameKey(p.name)) : nameKey(x.by) === nameKey(p.name))); return { ...p, reps, t: reps.filter((x) => x.day === today).length, m: reps.filter((x) => x.day.slice(0, 7) === mon).length }; });
    if (MW.who) { const p = rows.find((r) => r.key === MW.who || r.name === MW.who); if (p) return repListView(el, p.reps, `${p.name}${p.mr ? ' · ' + p.mr : ''}`, true); MW.who = null; }
    const draw = () => {
      const q = MW.q2 ? MW.q2.toUpperCase() : '';
      const rs = rows.filter((r) => !q || (r.name + ' ' + r.id + ' ' + r.mr).toUpperCase().includes(q)).sort((a, b) => (MW.sk === 'n' ? String(a.name).localeCompare(String(b.name)) * MW.sd * -1 : (b[MW.sk] - a[MW.sk]) * -MW.sd) || b.m - a.m || String(a.name).localeCompare(String(b.name)));
      const arrow = (k) => (MW.sk === k ? (MW.sd < 0 ? '▼' : '▲') : '⇅');
      const tT = rows.reduce((s, r) => s + r.t, 0), tM = rows.reduce((s, r) => s + r.m, 0);
      el.innerHTML = `<div class="rchead"><b>📋 Field reports by person</b><span class="muted">${N(rows.filter((r) => r.m).length)} reported this month</span></div>
        <div class="kpis"><div class="kp"><b>${N(tT)}</b><span>Reports today</span></div><div class="kp"><b>${N(tM)}</b><span>Reports this month</span></div></div>
        <input id="mwq2" type="search" style="width:100%;margin:6px 0" placeholder="Find a meter reader / JE" value="${esc(MW.q2 || '')}">
        <div class="rtw"><table class="rtab narrow"><thead><tr><th class="rk">#</th><th class="fz" data-k="n">Name ${arrow('n')}</th><th data-k="t">Today ${arrow('t')}</th><th data-k="m">This month ${arrow('m')}</th><th>Role</th></tr></thead><tbody>${rs.map((r, i) => `<tr class="rcr" data-i="${i}"><td class="rk">${i + 1}</td><td class="fz"><b>${esc(r.name)}</b>${personBtns(r)}<small>${esc(r.mr || r.id)}</small></td><td><b>${N(r.t)}</b></td><td><b>${N(r.m)}</b></td><td>${esc(r.role)}</td></tr>`).join('')}</tbody></table></div>`;
      el.querySelectorAll('th[data-k]').forEach((h) => (h.onclick = () => { const k = h.dataset.k; if (MW.sk === k) MW.sd = -MW.sd; else { MW.sk = k; MW.sd = -1; } draw(); }));
      el.querySelectorAll('tr.rcr[data-i]').forEach((t) => (t.onclick = () => { const p = rs[+t.dataset.i]; MW.who = p.key || p.name; MW.f = 'm'; MW.q = ''; repListView(el, p.reps, `${p.name}${p.mr ? ' · ' + p.mr : ''}`, true); }));
      const qi = el.querySelector('#mwq2'); let tm; qi.oninput = () => { MW.q2 = qi.value; clearTimeout(tm); tm = setTimeout(() => { draw(); const n = document.getElementById('mwq2'); if (n) { n.focus(); n.setSelectionRange(n.value.length, n.value.length); } }, 300); };
    };
    draw();
  }
  async function rcCards() {
    // admin view: where every RDF / CDF bill stands, by clerk and by JE, and which meter readers make them
    const all = await rcRows(); const cols = RC_ORDER;
    const tbl = (keyOf, label, specKey) => { const g = {}; all.forEach((r) => { const k = keyOf(r) || '—'; const o = (g[k] = g[k] || { k, n: 0 }); o.n++; const s2 = rcStat(r); o[s2] = (o[s2] || 0) + 1; });
      const rows = Object.values(g).sort((a, b) => a.k.localeCompare(b.k)); const T = { n: all.length }; cols.forEach((c) => { T[c] = all.filter((r) => rcStat(r) === c).length; });
      const cell = (o, c, sp) => ck(o[c] || 0, { st: 'rcw', rcs: c, ...sp });
      return `<table class="t"><thead><tr><th>${label}</th>${cols.map((c, i) => `<th class="${i >= 4 ? 'ga' : i >= 1 ? 'gs' : 'gn'}">${esc(c)}</th>`).join('')}<th class="ga">Total</th></tr></thead><tbody>
        ${rows.map((o) => `<tr><td style="text-align:left">${esc(o.k)}</td>${cols.map((c) => cell(o, c, { [specKey]: o.k })).join('')}${ck(o.n, { st: 'rcw', [specKey]: o.k })}</tr>`).join('')}
        <tr class="tot"><td>Grand Total</td>${cols.map((c) => cell(T, c, {})).join('')}${ck(T.n, { st: 'rcw' })}</tr></tbody></table>`; };
    const m = {}; all.forEach((r) => { const k = r.ag || '(no MR ID)'; const o = (m[k] = m[k] || { k, name: r.ag ? mrLabel(r) : '', RDF: 0, CDF: 0, n: 0, ok: 0, rep: 0, cor: 0 }); o.n++; rcDefs(r).forEach((d) => { o[d]++; }); if (jeOf(r) && /^Reading taken/.test(jeOf(r).atr)) o.ok++; if (mrOf(r)) o.rep++; if (r.rv === 'Resolved') o.cor++; });
    const mrs = Object.values(m).sort((a, b) => b.n - a.n || a.k.localeCompare(b.k)); const MT = { RDF: 0, CDF: 0, n: 0, ok: 0, rep: 0, cor: 0 }; mrs.forEach((o) => { for (const k in MT) MT[k] += o[k]; });
    const mrSp = (o) => (o.k === '(no MR ID)' ? { agent: '(blank)' } : { agent: o.k });
    const mrTbl = `<table class="t"><thead><tr><th>Meter reader</th><th>MR ID</th><th class="gn">RDF</th><th class="gn">CDF</th><th class="ga">Total</th><th class="gn">JE found meter OK</th><th class="gs">MR reports given</th><th class="gs">Corrected</th></tr></thead><tbody>
      ${mrs.map((o) => `<tr><td style="text-align:left">${esc(o.name)}</td><td>${esc(o.k)}</td>${ck(o.RDF, { st: 'rcw', dt: 'RDF', ...mrSp(o) })}${ck(o.CDF, { st: 'rcw', dt: 'CDF', ...mrSp(o) })}${ck(o.n, { st: 'rcw', ...mrSp(o) })}${ck(o.ok, { st: 'rcw', jeok: 1, ...mrSp(o) }, o.ok ? 'bad' : '')}${ck(o.rep, { st: 'rcw', mrrep: 1, ...mrSp(o) })}${ck(o.cor, { st: 'rcw', rcs: 'Corrected', ...mrSp(o) })}</tr>`).join('')}
      <tr class="tot"><td colspan="2">Grand Total</td>${ck(MT.RDF, { st: 'rcw', dt: 'RDF' })}${ck(MT.CDF, { st: 'rcw', dt: 'CDF' })}${ck(MT.n, { st: 'rcw' })}${ck(MT.ok, { st: 'rcw', jeok: 1 })}${ck(MT.rep, { st: 'rcw', mrrep: 1 })}${ck(MT.cor, { st: 'rcw', rcs: 'Corrected' })}</tr></tbody></table>`;
    return card('RDF / CDF Work — Clerk-Wise', tbl((r) => r.cl, 'Billing Clerk', 'clerk'), 'Each bill is counted once, in the queue it has reached. "Corrected" = the defect is gone in the latest billed data.')
      + card('RDF / CDF Work — JE-Wise', tbl((r) => r.je || 'No JE', 'JE', 'je'))
      + card('Meter Readers — RDF / CDF Bills Made', mrTbl, '"JE found meter OK" = the JE / TG2 took a reading on a bill this meter reader billed as RDF / CDF, so the RDF / CDF was avoidable.');
  }
  // ---- boxes inside a bill
  const fileBtns = (x) => `${x && x.ph ? String(x.ph).split(',').filter(Boolean).map((id, n) => `<button class="btn sm" onclick="BWT.media('photo','${esc(id)}',this)">📷 Photo ${n + 1}</button>`).join('') : ''}${x && x.vd ? `<button class="btn sm" onclick="BWT.media('video','${esc(x.vd)}',this)">🎥 Video</button>` : ''}`;
  // phone of whoever filled a report (the USERS sheet mobile, else the meter reader's mobile from MR details)
  const userOf = (uid) => (MRD.users || []).find((u) => idKey(u.id) === idKey(uid));
  const telOf = (m) => String(m || '').replace(/\D/g, '').slice(-10);
  const phoneOfMr = (ag) => { if (!ag) return ''; const u = (MRD.users || []).find((x) => String(x.mr || '').toUpperCase() === String(ag).toUpperCase()); return telOf((u && u.m) || ((MRD.mrs || {})[ag] || [])[1]); };
  const phoneOfRep = (x) => { if (!x) return ''; const u = x.uid ? userOf(x.uid) : null; if (u) return telOf(u.m) || phoneOfMr(u.mr); const ag = Object.keys(MRD.mrs || {}).find((k) => nameKey((MRD.mrs[k] || [])[0]) === nameKey(x.by)); return phoneOfMr(ag); };
  const canCall = () => !USER || ['clerk', 'je', 'tg2', 'sup'].includes(USER.role);
  const isAdmin = () => !USER && ROLE === 'admin';
  const callBtn = (tel) => (tel && tel.length === 10 && canCall() ? `<a class="callb" href="tel:+91${tel}" onclick="event.stopPropagation()" title="Call">📞</a>` : '');
  const waText = (x, r) => { const c = r || {}; const lines = [`${x.by || ''} — please check / correct your site report`, `Consumer: ${c.a || x.a || ''} · ${c.n || ''}${c.s ? ' · ' + shortSub(c.s) : ''}`, `You filled: ${x.atr || ''}${x.kwh !== '' && x.kwh != null ? ' · Import ' + x.kwh : ''}${x.exp !== '' && x.exp != null ? ' · Export ' + x.exp : ''}${x.md !== '' && x.md != null ? ' · MD ' + x.md : ''}${x.mno ? ' · Meter ' + x.mno : ''}${x.smn ? ' · New meter ' + x.smn : ''} · ${ddmmyyyy(String(x.ts).slice(0, 10))}`]; if (x.rem) lines.push('Remark: ' + x.rem); lines.push('Correction: '); return lines.join('\n'); };
  const waBtns = (x) => { if (!isAdmin() || !x) return ''; const tel = phoneOfRep(x); const k = 'w' + Math.random().toString(36).slice(2, 8); WA[k] = x;
    return `<div class="wab">${tel ? `<a class="btn sm" href="tel:+91${tel}">📞 Call</a><a class="btn sm wa" target="_blank" rel="noopener" href="https://wa.me/91${tel}?text=${encodeURIComponent(waText(x, DET))}">WhatsApp</a>` : '<span class="muted">No mobile in USERS sheet</span>'}<button class="btn sm" onclick="BWT.sharePic('${k}')">📷 Share as picture</button></div>`; };
  const WA = {};
  const personBtns = (p) => { if (!isAdmin()) return ''; const u = p.key ? userOf(p.key) : null; const tel = (u && telOf(u.m)) || phoneOfMr(p.mr); if (!tel || tel.length !== 10) return '';
    return `<a class="callb" href="tel:+91${tel}" onclick="event.stopPropagation()" title="Call">📞</a><a class="callb wa" target="_blank" rel="noopener" href="https://wa.me/91${tel}" onclick="event.stopPropagation()" title="WhatsApp">💬</a>`; };
  const stampOf = (x) => `<span class="muted">${esc(x.by || '—')} · ${ddmmyyyy(String(x.ts).slice(0, 10))} ${String(x.ts).slice(11, 16)}</span>${isAdmin() ? '' : callBtn(phoneOfRep(x))}${waBtns(x)}`;
  const newmBox = (x) => `<div id="smnbox" ${x && NEWM_RE.test(x.atr || '') ? '' : 'hidden'}><label class="fl" id="smnlbl">${x && /SMART/i.test(x.atr || '') ? 'Smart meter no. (new meter on site)' : 'New meter no. (installed on site)'}</label><input id="ssmn" style="width:100%" placeholder="New meter no." value="${esc((x && x.smn) || '')}"><div class="muted" style="font-size:12px">Write the old meter's final reading in the remark, if known.</div></div>`;
  const expKv = (x) => (x.exp !== '' && x.exp != null ? `<div class="k">Export</div><div><b>${esc(x.exp)} kWh</b></div>` : '') + (x.net !== '' && x.net != null ? `<div class="k">Net</div><div><b>${esc(x.net)} kWh</b></div>` : '');
  // reading boxes: import kWh, export kWh (net meter only), MD kW
  const numIn = (id, ph, v) => `<input id="${id}" style="width:100%" type="number" inputmode="decimal" step="any" min="0" placeholder="${ph}" value="${v !== '' && v != null ? esc(v) : ''}">`;
  const readIn = (x) => { const hasNet = x && ((x.exp !== '' && x.exp != null) || (x.net !== '' && x.net != null));
    return `<div class="rd3"><div><label class="fl">Import kWh</label>${numIn('skwh', 'kWh', x && x.kwh)}</div><div><label class="fl">MD (kW)</label>${numIn('smd', 'kW', x && x.md)}</div></div>
    <a class="netlink" onclick="BWT.netbox()">+ Net meter? Add export / net reading</a><div id="netbox" class="rd3" ${hasNet ? '' : 'hidden'}><div><label class="fl">Export kWh</label>${numIn('sexp', 'kWh', x && x.exp)}</div><div><label class="fl">Net kWh</label>${numIn('snet', 'kWh', x && x.net)}</div></div>`; };
  function repView(x, title, verified) {
    return `<div class="rcbox ${verified && x ? 'ver' : ''}"><div class="row"><b class="grow">${title}</b>${verified && x ? '<span class="tag green">verified</span>' : ''}</div>
      ${x ? `${stampOf(x)}<div class="kv" style="margin-top:6px"><div class="k">Finding</div><div><span class="tag ${defFind(x) ? 'red' : 'green'}">${esc(x.atr)}</span></div><div class="k">Meter no.</div><div>${esc(x.mno || '—')}</div><div class="k">Reading</div><div><b>${x.kwh === '' || x.kwh == null ? '—' : esc(x.kwh) + ' kWh'}</b></div><div class="k">MD</div><div><b>${x.md === '' || x.md == null ? '—' : esc(x.md) + ' kW'}</b></div>${expKv(x)}${x.smn ? `<div class="k">New meter no.</div><div><b>${esc(x.smn)}</b></div>` : ''}${x.rem ? `<div class="k">Remark</div><div>${esc(x.rem)}</div>` : ''}</div><div class="row" style="margin-top:6px">${fileBtns(x)}</div>` : '<div class="muted" style="margin-top:6px">Not filled yet</div>'}</div>`;
  }
  function rcBoxes(r) {
    const b = billOf(r), je = jeOf(r), mr = mrOf(r); const role = USER ? USER.role : ROLE;
    const canBill = role === 'clerk' || role === 'admin'; const myKind = role === 'mr' ? 'dmr' : ['je', 'tg2', 'admin'].includes(role) ? 'dsite' : role === 'sup' ? 'dsr' : '';
    const top = `<div class="row" style="margin-top:12px;gap:6px">${rcDefs(r).map((x) => `<span class="tag red">${x}</span>`).join('')}<span class="tag ${r.ty === 'Smart' ? 'blue' : ''}">${r.ty === 'Smart' ? 'Smart' : 'Non-smart'}</span>${ntTag(r)}${mismatch(r) ? '<span class="tag red">Readings don\'t match</span>' : ''}${meterDef(r) ? '<span class="tag red">Meter defective</span>' : ''}${r.rv === 'Resolved' ? '<span class="tag green">Corrected in billed data</span>' : ''}</div>`;
    const billView = `<div class="rcbox"><b>Bill ATR (clerk)</b>${b ? `<div style="margin-top:6px"><span class="tag ${b.atr === 'Bill revised' || isOK(b) ? 'green' : b.atr === 'Meter defective' ? 'red' : 'amber'}">${esc(BILL_LBL[b.atr] || b.atr)}</span>${b.rem ? ' ' + esc(b.rem) : ''}<br>${stampOf(b)}</div>` : `<div class="muted" style="margin-top:6px">No clerk ATR yet</div>`}</div>`;
    const reports = `<div class="rep2">${repView(mr, 'Meter reader report', false)}${repView(je, 'JE / TG2 report', true)}</div>` + supNote(r, atrOk(r, 'dmr'), atrOk(r, 'dsr'));
    if (!MRD.atr) return top + reports + billView + '<div class="muted">ATR entry is not switched on yet.</div>';
    const billForm = canBill ? `<div class="card dl" style="margin-top:10px"><b>${b ? 'Update' : 'Give'} bill ATR</b>
      <select id="bsel" style="margin-top:8px;width:100%"><option value="">Choose…</option>${BILL_ATR.map((o) => `<option value="${o}" ${b && b.atr === o ? 'selected' : ''}>${BILL_LBL[o] || o}</option>`).join('')}</select>
      <input id="brem" placeholder="Remark (optional — revision case no., what is wrong, why bill is OK)" maxlength="300" style="margin-top:8px;width:100%" value="${b ? esc(b.rem || '') : ''}">
      <button class="btn primary block" id="bgo" style="margin-top:8px" onclick="BWT.saveBill()">✓ Save</button></div>` : '';
    const mine = myKind === 'dmr' || myKind === 'dsr' ? mr : je; PH_KIND = myKind;
    const siteForm = myKind === 'dsr' && !mr ? supBar(r, mr) : myKind ? (myKind === 'dsr' ? supBar(r, mr) : '') + `<div class="card dl" id="supform" ${myKind === 'dsr' ? 'hidden' : ''} style="margin-top:10px"><b>${myKind === 'dsr' ? 'Correct the meter reader report' : (mine ? 'Update ' : 'Fill ') + (myKind === 'dmr' ? 'meter reader report' : 'JE / TG2 site report')}</b>${(b || {}).atr === 'Site report required' && newer(b, mine) ? ` <span class="tag red">↩ returned by the clerk — please correct</span>${b.rem ? ' <span class="muted">' + esc(b.rem) + '</span>' : ''}` : ''}
      <select id="ssel" style="margin-top:8px;width:100%" onchange="BWT.newm(this.value)"><option value="">Site finding…</option>${SITE_FIND.map((o) => `<option ${mine && mine.atr === o ? 'selected' : ''}>${o}</option>`).join('')}</select>
      ${newmBox(mine)}
      <label class="fl">Meter no. (as seen on site)</label><input id="smno" style="width:100%" placeholder="Meter no." value="${esc((mine && mine.mno) || r.sn || '')}">
      ${readIn(mine)}
      <label class="fl">Remark</label><input id="srem" placeholder="साइट पर पाई गई कमी यहाँ लिखें" maxlength="300" style="width:100%" value="${mine ? esc(mine.rem || '') : ''}">
      ${phLabel()}<div class="row" style="gap:8px"><label class="phl grow" style="margin:4px 0"><input type="file" id="sph" accept="image/*" capture="environment" onchange="BWT.addPhoto(this)"><span>📷 Camera</span></label><label class="phl grow" style="margin:4px 0"><input type="file" id="sphg" accept="image/*" multiple onchange="BWT.addPhoto(this)"><span>🖼️ Gallery</span></label></div><div id="sphs" class="thumbs"></div>
      <div class="muted" style="margin-top:8px">Video (one short video)</div><div class="row" style="gap:8px"><button class="phl grow" style="margin:4px 0" type="button" onclick="BWT.recVideo()">🎥 Camera</button><label class="phl grow" style="margin:4px 0">🖼️ Gallery<input type="file" id="svf" accept="video/*" style="display:none" onchange="BWT.pickVideo(this)"></label></div><input type="file" id="svc" accept="video/*" capture="environment" style="display:none" onchange="BWT.pickVideo(this)"><div class="muted" style="font-size:12px">Camera records up to 20 s · gallery video up to 8 MB</div>
      <div id="svid" class="muted" style="margin-top:6px"></div>
      ${myKind === 'dsite' ? '<div class="muted" style="margin-top:8px">Site inspection report (optional)</div><div class="row" style="gap:8px"><label class="phl grow" style="margin:4px 0"><input type="file" accept="image/*,application/pdf" onchange="BWT.addSir(this)"><span>📄 Site inspection report (photo / PDF)</span></label></div><div class="muted" style="font-size:12px">UPPCL site inspection report page — a PDF is saved as page photos. Add reading and MD photos with 📷 above.</div>' : ''}
      <button class="btn primary block" id="sgo" style="margin-top:10px" onclick="BWT.saveSite('${myKind}')">✓ Save</button></div>` : '';
    MEDIA.photos = []; MEDIA.video = null; SIR_ADDED = false;
    return top + reports + billView + billForm + siteForm;
  }
  const MEDIA = { photos: [], video: null, rec: null, stream: null };
  const PROOF_KINDS = ['umr', 'ujr', 'dmr', 'dsite']; // site reports that must carry a photo or video (not TDC / PD feeding, not supervisor edits)
  let PH_KIND = '';
  const phLabel = () => (PROOF_KINDS.includes(PH_KIND) ? `<div style="margin-top:8px"><span class="muted">Photos</span> <span class="req">★</span> <span class="muted">(up to ${PH_MAX()})</span></div><div class="reqnote">Please upload meter / reading / site / error photo</div>${CAMHELP}` : `<div class="muted" style="margin-top:8px">Photos (up to ${PH_MAX()})</div>${CAMHELP}`);
  const CAMHELP = '<a href="#" class="camhelp notr" onclick="event.preventDefault();BWT.camHelp()">❓ कैमरा / गैलरी नहीं खुल रहा? मदद देखें</a>';
  // Opened inside WhatsApp / another app's built-in browser (Android WebView): photo buttons often do nothing there
  const INAPP = /; wv\)|WhatsApp|FBAN|FBAV|Instagram|Snapchat|Line\//i.test(navigator.userAgent || '');
  const chromeUrl = () => 'intent://' + location.host + location.pathname + location.search + '#Intent;scheme=https;package=com.android.chrome;end';
  function inappBar() {
    if (!INAPP || document.getElementById('inappbar')) return;
    const d = document.createElement('div'); d.id = 'inappbar'; d.className = 'inappbar notr';
    d.innerHTML = `⚠ <b>यह पेज WhatsApp / किसी ऐप के अंदर खुला है</b><br>यहाँ फोटो / वीडियो नहीं लगेगी<div class="row" style="gap:8px;margin-top:6px"><a class="btn sm" href="${chromeUrl()}">🌐 Chrome में खोलें</a><button class="btn sm" onclick="BWT.copyLink()">🔗 लिंक कॉपी करें</button></div>`;
    document.body.insertBefore(d, document.body.firstChild);
  }
  const PH_MAX = () => (MRD && +MRD.atrV >= 7 ? 5 : 3); // 5 photos once the new Google script is in
  const blobB64 = (blob) => new Promise((res, rej) => { const fr = new FileReader(); fr.onload = () => res(String(fr.result).split(',')[1]); fr.onerror = () => rej(fr.error); fr.readAsDataURL(blob); });
  function showThumbs() { const el = $('sphs'); if (el) el.innerHTML = MEDIA.photos.map((p, i) => `<span class="th"><img src="data:image/jpeg;base64,${p}"><button onclick="BWT.dropPhoto(${i})">✕</button></span>`).join(''); }
  function showVideo() { const el = $('svid'); if (!el) return; const v = MEDIA.video; el.innerHTML = v ? `🎥 Video ready — ${(v.blob.size / 1048576).toFixed(1)} MB${v.secs ? ', ' + v.secs + ' s' : ''} <button class="btn sm" onclick="BWT.dropVideo()">Remove</button>` : ''; }

  // ------------------------------------------------------------ BILLING QUALITY
  const BB = [['idf', 'IDF'], ['rdf', 'RDF'], ['cdf', 'CDF'], ['mu', 'MU'], ['prov', 'PROV'], ['um', 'UM']];
  function billBasisTable(rows, dim, head) {
    const blk = (b, val, mt) => BB.map(([k, L]) => ck(b[k], { st: 'billed', ...(val !== undefined ? { dim, val } : {}), ...(mt ? { mt } : {}), base: L })).join('') + ck(b.total, { st: 'billed', ...(val !== undefined ? { dim, val } : {}), ...(mt ? { mt } : {}) });
    const z = () => ({ idf: 0, rdf: 0, cdf: 0, mu: 0, prov: 0, um: 0, total: 0 });
    const g = { smart: z(), nonSmart: z(), all: z() };
    rows.forEach((r) => ['smart', 'nonSmart', 'all'].forEach((m) => Object.keys(g[m]).forEach((k) => { g[m][k] += (r[m] || {})[k] || 0; })));
    const sub = ['gs', 'gn', 'ga'].map((c) => BB.map(([, L]) => `<th class="${c}">${L}</th>`).join('') + `<th class="${c}">Total</th>`).join('');
    return `<table class="t"><thead><tr><th rowspan="2">${head}</th><th colspan="7" class="gs">Smart Meter</th><th colspan="7" class="gn">Non-Smart Meter</th><th colspan="7" class="ga">All Meter</th></tr><tr>${sub}</tr></thead><tbody>
      ${rows.map((r) => `<tr><td>${esc(r.key)}</td>${blk(r.smart, r.key, 'Smart')}${blk(r.nonSmart, r.key, 'Non-Smart')}${blk(r.all, r.key, '')}</tr>`).join('')}
      <tr class="tot"><td>Grand Total</td>${blk(g.smart, undefined, 'Smart')}${blk(g.nonSmart, undefined, 'Non-Smart')}${blk(g.all, undefined, '')}</tr></tbody></table>`;
  }
  function ageingTable(data, dim, head, st) {
    const B = data.bucketLabels || [];
    const g = Object.fromEntries(B.map((b) => [b, 0])); let gt = 0;
    data.rows.forEach((r) => { B.forEach((b) => { g[b] += r[b] || 0; }); gt += r.total; });
    const sp = (extra) => ({ st, ...extra });
    return `<table class="t"><thead><tr><th>${head}</th>${B.map((b) => `<th>${b}</th>`).join('')}<th>Total</th></tr></thead><tbody>
      ${data.rows.map((r) => `<tr><td>${esc(r.key)}</td>${B.map((b) => ck(r[b] || 0, sp({ dim, val: r.key, age: b }))).join('')}${ck(r.total, sp({ dim, val: r.key }))}</tr>`).join('')}
      <tr class="tot"><td>Grand Total</td>${B.map((b) => ck(g[b], sp({ age: b }))).join('')}${ck(gt, sp({}))}</tr></tbody></table>`;
  }
  async function viewQuality() {
    const inf = rep('billing-quality/load-wise-inflated') || { rows: [], categoryList: [] };
    const cats = inf.categoryList.filter((c) => inf.rows.some((r) => r.categories[c]));
    const gc = cats.map((c) => inf.rows.reduce((x, r) => x + (r.categories[c] || 0), 0));
    const infT = `<table class="t"><thead><tr><th>Load Range</th>${cats.map((c) => `<th>${c}</th>`).join('')}<th>Total</th></tr></thead><tbody>
      ${inf.rows.map((r) => `<tr><td>${esc(r.key)}</td>${cats.map((c) => ck(r.categories[c] || 0, { st: 'billed', inf: 1, dim: 'load', val: r.key, cat: c })).join('')}${ck(r.total, { st: 'billed', inf: 1, dim: 'load', val: r.key })}</tr>`).join('')}
      <tr class="tot"><td>Grand Total</td>${gc.map((v, i) => ck(v, { st: 'billed', inf: 1, cat: cats[i] })).join('')}${ck(gc.reduce((x, y) => x + y, 0), { st: 'billed', inf: 1 })}</tr></tbody></table>`;
    const e = { rows: [], bucketLabels: [] };
    $('view').innerHTML = tabTools('Billing Quality')
      + card('Load-Wise Bill Basis Report', billBasisTable(rep('billing-quality/load-wise-bill-basis') || [], 'load', 'Load Range'))
      + card('Category-Wise Bill Basis Report', billBasisTable(rep('billing-quality/category-wise-bill-basis') || [], 'category', 'Category'))
      + card('Load-Wise Inflated Bill Report', infT)
      + card('PROV Billed + Unbilled — Ageing, Load-Wise', ageingTable(rep('billing-quality/prov-unbilled-ageing/load') || e, 'load', 'Load Range', 'provunb'), 'Months since last proper (MU) bill.')
      + card('PROV Billed + Unbilled — Ageing, Category-Wise', ageingTable(rep('billing-quality/prov-unbilled-ageing/category') || e, 'category', 'Category', 'provunb'))
      + card('PROV Billed + Unbilled — Ageing, Substation-Wise', ageingTable(rep('billing-quality/prov-unbilled-ageing/substation') || e, 'substation', 'Substation', 'provunb'));
  }

  // ------------------------------------------------------------ SMART METER
  async function viewSmart() {
    const ag = rep('smart-meter/not-fed-ageing') || { rows: [], totalNotFed: 0 };
    const sa = rep('smart-meter/not-fed-substation-ageing') || { rows: [], bucketLabels: [] };
    const er = rep('smart-meter/unbilled-error-breakdown') || { rows: [], totalUnbilledSmart: 0 };
    $('view').innerHTML = tabTools('Smart Meter')
      + card('Smart Meter Not Fed — Month-Wise (Ageing)', `<table class="t"><thead><tr><th>Ageing</th><th>Count</th></tr></thead><tbody>${ag.rows.map((r) => `<tr><td>${esc(r.key)}</td>${ck(r.count, { st: 'notfed', age: r.key })}</tr>`).join('')}<tr class="tot"><td>Grand Total</td>${ck(ag.totalNotFed, { st: 'notfed' })}</tr></tbody></table>`, 'Months from installation date to today, for meters installed but not in the billed or unbilled reports.')
      + card('Smart Meter Not Fed — Substation-Wise (with Ageing)', ageingTable(sa, 'substation', 'Substation', 'notfed'))
      + card('Smart Meter Not Billed — Error Breakdown', `<table class="t"><thead><tr><th>Error / Reason</th><th>Count</th></tr></thead><tbody>${er.rows.map((r) => `<tr><td>${esc(r.key)}</td>${ck(r.count, { st: 'smarterr', err: r.key })}</tr>`).join('')}<tr class="tot"><td>Grand Total</td>${ck(er.totalUnbilledSmart || er.rows.reduce((x, r) => x + r.count, 0), { st: 'smarterr' })}</tr></tbody></table>`, 'Unbilled smart-meter consumers by CM 225 reason. "READ NOT SHARED" = no exception logged.');
  }

  // ------------------------------------------------------------ UPPCL BILLING ANOMALIES (Shakti Bhawan billing-quality checks): JE / TG2 site ATR
  const ANOM_COMMON = ['House lock', 'Premises vacant / closed', 'Bypass / theft found', 'Meter defective / stuck', 'Meter burnt / damaged', 'Display off', 'Meter OK – reading correct', 'Meter change not fed', 'Wrong meter no. in system', 'Meter not found at site', 'Other'];
  const ANOM_OPT = {
    'Zero consumption': ['House lock', 'Premises vacant / closed', 'Low usage (genuine)', 'Bypass / theft found', 'Meter defective / stuck', 'Meter burnt / damaged', 'Display off', 'Supply disconnected at site', 'Meter OK – reading correct', 'Meter change not fed', 'Wrong meter no. in system', 'Meter not found at site', 'Other'],
    'Low consumption': ['Low usage (genuine)', 'House lock', 'Premises vacant / closed', 'Bypass / theft found', 'Meter defective / stuck', 'Meter burnt / damaged', 'Display off', 'Load less than sanctioned', 'Meter OK – reading correct', 'Meter change not fed', 'Wrong meter no. in system', 'Other'],
    'Defective meter': ['Meter defective – to replace', 'Meter burnt / damaged', 'Display off', 'Meter already replaced – not fed', 'Meter OK – reading taken', 'House lock', 'Bypass / theft found', 'Meter not found at site', 'Other'],
    'Load higher than sanctioned': ['Load found more than sanctioned', 'Load as sanctioned – reading correct', 'Wrong MF / reading', 'Other connections on this meter', 'Bypass / theft found', 'House lock', 'Other'],
    'Disconnected but billed': ['Supply disconnected – PD to finalise', 'Supply running – reconnect in CC&B', 'Premises demolished / not existing', 'House lock', 'Other'],
    'Reading mismatch': ['Meter changed – old / new reading noted', 'Reading correct now', 'Meter defective / stuck', 'Display off', 'Other'],
    'Duplicate meter': ['Meter belongs to this account', 'Meter belongs to another account', 'Two connections on one meter', 'Meter not found at site', 'Other'],
    'Shared mobile': ['Consumer mobile no. collected', 'Consumer not available', 'House lock', 'Other'],
    'Govt code missing': ['Govt connection – department confirmed', 'Private connection (not govt)', 'Premises closed', 'Other'],
    'Large dues unpaid': ['Supply running – to disconnect', 'Disconnected at site', 'Consumer agreed to pay / instalment', 'Premises closed / vacant', 'Other'],
  };
  const ANOM_FIND = ['Meter defective', 'Meter OK – reading taken', 'House lock', 'TDC', 'PD', 'Meter not found at site', 'Not traceable'];
  const ANOM_IRR = ['Bypass / theft found', 'Load more than sanctioned', 'Seal not OK / meter tampered', 'Wrong tariff / category', 'Store reading', 'Meter output cable not connected', 'Other connection on this meter', 'Service cable faulty'];
  const anomOpts = () => ANOM_FIND;
  const ANOM_MOBILE = /mobile no\. collected/i, ANOM_LOAD = /^Load found|Load less/i, ANOM_DEPT = /department confirmed/i, ANOM_READ = /reading|Meter OK|Low usage|Load/i;
  const AN = { cat: '', mt: '', st: 'pend', sub: '', q: '', n: 60 };
  let AROWS = [];
  const anomRep = (r) => { const x = ATR.map[r.a + '|anom']; return x && String(x.ts || '') >= '2026-12' ? x : undefined; };
  const anomMine = (rows) => { if (!USER) return rows; if (USER.role === 'tg2') return rows.filter((r) => USER.subs && USER.subs.length && subIn(USER.subs, r.s)); if (USER.role === 'je') return rows.filter((r) => nameKey(r.je) === nameKey(USER.name)); return []; };
  async function anomRows() {
    if (DATA.anom) return DATA.anom;
    let t; try { t = await load('list-anom'); } catch (e) { t = { cols: [], rows: [] }; }
    return (DATA.anom = rowsOf(t).map((r) => { r.je = r.je || (MRD.je || {})[r.s] || ''; r.s0 = r.s; if (USER) r.s = cleanNet(r.s); return r; }));
  }
  function anomCard(r, i) {
    const x = anomRep(r);
    const ph = x ? String(x.ph || '').split(',').filter(Boolean).length : 0;
    return `<div class="clc ${x ? 'made' : 'ready'}"><div class="clh"><b class="notr grow">${esc(r.n || '—')}</b><span class="tag red">${esc(r.cat)}</span></div>
      <div class="cls"><span class="notr">${esc(r.a)}</span> · <span class="notr">${esc(shortSub(r.s) || 'No substation')}</span>${r.l !== '' && r.l != null ? ` · <span class="notr">${esc(r.l)} kW</span>` : ''} · <span class="tag ${r.mt === 'Smart' ? 'blue' : 'amber'}">${r.mt === 'Smart' ? 'Smart' : 'Non-smart'}</span></div>
      <div class="cls notr">Meter <b>${esc(r.sn || '—')}</b>${r.u !== '' ? ` · ${esc(r.u)} units` : ''}${r.ca !== '' ? ` · bill ₹${N(r.ca)}` : ''}${r.pm !== '' ? ` · similar ₹${N(r.pm)}` : ''}</div>
      ${x ? `<div class="clr"><span class="tag green">${esc(x.atr)}</span> <span class="muted">by <span class="notr">${esc(x.by || '—')}</span> · ${ddmmyyyy(String(x.ts).slice(0, 10))}${ph ? ` · 📷 ${ph}` : ''}${x.vd ? ' · 🎥' : ''}</span></div>` : '<div class="cls muted">No site ATR yet</div>'}
      <div class="clb"><button class="btn sm${x ? '' : ' primary'}" data-an="${i}">${x ? 'Update ATR' : 'Fill site ATR'}</button>${r.m ? `<a class="btn sm" href="tel:${esc(r.m)}">📞</a>` : ''}</div></div>`;
  }
  async function viewAnom() {
    await atrRefresh();
    const el = $('view'); const all = await anomRows(); const admin = !USER;
    const mine = admin ? all : anomMine(all);
    if (!all.length) { el.innerHTML = '<div class="empty">No billing anomaly list has been published yet.</div>'; return; }
    const draw = () => {
      const subs = [...new Set(mine.map((r) => r.s || 'No substation'))].sort();
      const base = mine.filter((r) => (!AN.mt || r.mt === AN.mt) && (!AN.sub || (r.s || 'No substation') === AN.sub));
      const cats = {}; base.forEach((r) => { cats[r.cat] = (cats[r.cat] || 0) + 1; });
      const q = AN.q.trim().toUpperCase();
      const rows = base.filter((r) => (!AN.cat || r.cat === AN.cat) && (AN.st === 'all' || (AN.st === 'done') === !!anomRep(r)) && (!q || [r.a, r.n, r.sn].some((v) => String(v || '').toUpperCase().includes(q))))
        .sort((p, r2) => String(p.s).localeCompare(String(r2.s)) || String(p.cat).localeCompare(String(r2.cat)));
      AROWS = rows;
      const done = base.filter((r) => (!AN.cat || r.cat === AN.cat) && anomRep(r)).length, tot = base.filter((r) => !AN.cat || r.cat === AN.cat).length;
      const chip = (k, v, l) => `<button class="fchip ${AN[k] === v ? 'on' : ''}" data-k="${k}" data-v="${esc(v)}">${l}</button>`;
      let adminT = '';
      if (admin) {
        const g = {}; mine.forEach((r) => { const k = r.s || 'No substation'; const o = (g[k] = g[k] || { je: r.je || '', t: 0, d: 0, sm: 0, ns: 0 }); o.t++; if (anomRep(r)) o.d++; if (r.mt === 'Smart') o.sm++; else o.ns++; });
        const at = {}; mine.forEach((r) => { const x = anomRep(r); if (x) at[x.atr] = (at[x.atr] || 0) + 1; });
        adminT = card('Billing anomalies — substation-wise site ATR', `<table class="t"><thead><tr><th>Substation</th><th>JE</th><th>Smart</th><th>Non-smart</th><th>Total</th><th>ATR filled</th><th>Pending</th></tr></thead><tbody>${Object.entries(g).sort().map(([k, o]) => `<tr><td>${esc(k)}</td><td>${esc(o.je)}</td><td>${N(o.sm)}</td><td>${N(o.ns)}</td><td>${N(o.t)}</td><td>${N(o.d)}</td><td>${N(o.t - o.d)}</td></tr>`).join('')}</tbody></table>`, 'NOV 2026 UPPCL billing-quality checks, solar net-meter false flags and Nov unbilled cases left out.')
          + card('Site findings so far', Object.keys(at).length ? `<table class="t"><thead><tr><th>Site ATR</th><th>Cases</th></tr></thead><tbody>${Object.entries(at).sort((a, b) => b[1] - a[1]).map(([k, v]) => `<tr><td>${esc(k)}</td><td>${N(v)}</td></tr>`).join('')}</tbody></table>` : '<p class="muted">No site ATR filled yet.</p>')
          + `<button class="btn block" id="anx" style="margin-bottom:10px">⬇ Download Excel (all cases with site ATR)</button>`;
      }
      el.innerHTML = adminT + `<div class="rchead"><b>UPPCL billing anomalies ${esc(String((all[0] && all[0].mon) || '').replace('_', ' '))} ${admin ? '' : '— your substations'}</b><span class="muted">${N(done)} of ${N(tot)} ATR filled</span></div>
        <div class="fchips">${chip('st', 'pend', 'Pending')}${chip('st', 'done', 'ATR filled')}${chip('st', 'all', 'All')}<span style="width:8px"></span>${chip('mt', '', 'All meters')}${chip('mt', 'Smart', 'Smart')}${chip('mt', 'Non-smart', 'Non-smart')}</div>
        <div class="fchips">${chip('cat', '', 'All types ' + N(base.length))}${Object.entries(cats).sort((a, b) => b[1] - a[1]).map(([k, v]) => chip('cat', k, esc(k) + ' ' + N(v))).join('')}</div>
        <div class="row" style="gap:6px;margin-bottom:8px">${subs.length > 1 ? `<select id="ansub" class="grow"><option value="">All substations</option>${subs.map((s) => `<option ${AN.sub === s ? 'selected' : ''}>${esc(s)}</option>`).join('')}</select>` : ''}<input id="anq" class="grow" placeholder="Account / name / meter no." value="${esc(AN.q)}"></div>
        <div id="anlist">${rows.length ? rows.slice(0, AN.n).map(anomCard).join('') + (rows.length > AN.n ? `<button class="btn block" id="anmore">Show more (${N(rows.length - AN.n)})</button>` : '') : '<div class="empty">Nothing here.</div>'}</div>`;
      el.querySelectorAll('.fchip[data-k]').forEach((b) => (b.onclick = () => { AN[b.dataset.k] = b.dataset.v; AN.n = 60; draw(); }));
      el.querySelectorAll('[data-an]').forEach((b) => (b.onclick = () => anomForm(AROWS[+b.dataset.an])));
      const s = el.querySelector('#ansub'); if (s) s.onchange = () => { AN.sub = s.value; AN.n = 60; draw(); };
      const qi = el.querySelector('#anq'); qi.onchange = () => { AN.q = qi.value; AN.n = 60; draw(); };
      const mo = el.querySelector('#anmore'); if (mo) mo.onclick = () => { AN.n += 60; draw(); };
      const ax = el.querySelector('#anx'); if (ax) ax.onclick = () => anomExcel(mine);
      trNode(el);
    };
    draw();
  }
  async function anomExcel(rows) {
    await lib('xlsx');
    const H = ['Account', 'Name', 'Division', 'Substation', 'JE', 'Feeder', 'Load kW', 'Meter type', 'Meter no.', 'Anomaly type', 'UPPCL checks', 'UPPCL detail', 'Office reason', 'Units', 'Bill ₹', 'Similar-load median ₹', 'Site ATR', 'Irregularity', 'ATR remark', 'Meter no. at site', 'Reading kWh', 'MD kW', 'ATR by', 'ATR date', 'Photos'];
    const aoa = [H, ...rows.map((r) => { const x = anomRep(r) || {}; return [r.a, r.n, r.d, r.s, r.je, r.f, r.l, r.mt, r.sn, r.cat, r.cd, r.det, r.why, r.u, r.ca, r.pm, x.atr || '', ((String(x.rem || '').match(/Irregularity: ([^|]*)/) || [])[1] || '').trim(), x.rem || '', x.mno || '', x.kwh ?? '', x.md ?? '', x.by || '', x.ts ? ddmmyyyy(String(x.ts).slice(0, 10)) : '', x.ph ? String(x.ph).split(',').filter(Boolean).length : '']; })];
    const ws = XLSX.utils.aoa_to_sheet(aoa); const wb = XLSX.utils.book_new(); XLSX.utils.book_append_sheet(wb, ws, 'Anomaly ATR');
    saveBlob(new Blob([XLSX.write(wb, { type: 'array', bookType: 'xlsx' })], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' }), 'Billing_anomaly_site_ATR_' + todayIST() + '.xlsx');
  }
  function anomForm(r) {
    DET = r; const x = anomRep(r); const opts = anomOpts(r.cat);
    const mapQ = encodeURIComponent(String(r.ad || '').replace(/\s+IND$/, ''));
    const kv = (k, v) => (v === '' || v == null ? '' : `<div class="k">${k}</div><div>${v}</div>`);
    const remOld = x ? String(x.rem || '').split(' | ').filter((t) => !/^(Mobile|Load found|Department|Irregularity): /.test(t)).join(' | ') : '';
    const irrOld = x ? ((String(x.rem || '').match(/Irregularity: ([^|]*)/) || [])[1] || '').split(',').map((t) => t.trim()).filter(Boolean) : [];
    const pick = (re) => { const m = x && String(x.rem || '').match(re); return m ? m[1].trim() : ''; };
    $('sheetIn').innerHTML = `<div class="row"><div class="grow"><div class="muted notr" style="font-family:monospace">${esc(r.a)}</div><h2 style="margin:2px 0" class="notr">${esc(r.n || '—')}</h2></div><button class="btn sm" onclick="BWT.close()">✕</button></div>
      ${r.ad ? `<div class="muted notr" style="margin-bottom:8px">${esc(r.ad)}</div>` : ''}
      <div class="row" style="margin-bottom:10px">${r.m ? `<a class="btn sm" href="tel:${esc(r.m)}">📞 ${esc(r.m)}</a>` : ''}${r.ad ? `<a class="btn sm" target="_blank" href="https://www.google.com/maps/search/?api=1&query=${mapQ}">🗺 Map</a>` : ''}</div>
      <div class="kv">${kv('Anomaly', `<span class="tag red">${esc(r.cat)}</span>`)}${kv('Substation', esc(r.s))}${kv('Feeder', esc(r.f))}${kv('Load', r.l !== '' ? esc(r.l) + ' kW' : '')}${kv('Meter', `<span class="notr">${esc(r.sn || '—')}</span> (${esc(r.mt)})`)}${kv('Units billed', esc(r.u))}${kv('Bill', r.ca !== '' ? '₹' + N(r.ca) : '')}${kv('Similar loads', r.pm !== '' ? '₹' + N(r.pm) + ' (median)' : '')}${kv('Status', esc(r.st))}
        ${kv('UPPCL finding', `<span class="notr">${esc(r.det)}</span>`)}${kv('Office view', `<span class="notr">${esc(r.why)}</span>`)}</div>
      ${x ? `<div class="good" style="margin-top:10px">Site ATR: <b>${esc(x.atr)}</b>${x.rem ? ' — <span class="notr">' + esc(x.rem) + '</span>' : ''}<br><span class="muted">by <span class="notr">${esc(x.by || '—')}</span> on ${ddmmyyyy(String(x.ts).slice(0, 10))}</span></div>` : ''}
      ${USER && !['je', 'tg2'].includes(USER.role) ? '' : `<div class="card dl" style="margin-top:10px"><b>${x ? 'Update site ATR' : 'Fill site ATR'}</b>
      <label class="fl">Site finding</label><select id="ansel" style="width:100%"><option value="">Choose…</option>${opts.map((o) => `<option value="${esc(o)}" ${x && x.atr === o ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select>
      <label class="fl">Meter no. (as seen on site)</label><input id="smno" style="width:100%" placeholder="Meter no." value="${esc((x && x.mno) || r.sn || '')}">
      <div class="rd3"><div><label class="fl">Reading kWh</label><input id="skwh" inputmode="decimal" placeholder="kWh" value="${x && x.kwh !== '' && x.kwh != null ? esc(x.kwh) : ''}"></div><div><label class="fl">MD (kW)</label><input id="smd" inputmode="decimal" placeholder="kW" value="${x && x.md !== '' && x.md != null ? esc(x.md) : ''}"></div></div>
      <label class="fl">Irregularity found?</label><select id="anirr" style="width:100%"><option value="NO" ${irrOld.length ? '' : 'selected'}>No</option><option value="YES" ${irrOld.length ? 'selected' : ''}>Yes</option></select>
      <div id="anirrbox" ${irrOld.length ? '' : 'hidden'}>${ANOM_IRR.map((o, k) => `<label class="row" style="gap:8px;margin:6px 0;align-items:center"><input type="checkbox" class="anirr" value="${esc(o)}" ${irrOld.includes(o) ? 'checked' : ''} style="width:auto"> <span>${esc(o)}</span></label>`).join('')}
        <div id="anloadbox" ${irrOld.includes('Load more than sanctioned') ? '' : 'hidden'}><label class="fl">Connected load found (kW)</label><input id="anloadv" inputmode="decimal" style="width:100%" placeholder="kW" value="${esc(pick(/Load found: ([\d.]*)/))}"></div></div>
      ${r.cat === 'Shared mobile' ? `<label class="fl">Consumer's own mobile no. (if collected)</label><input id="anmobv" inputmode="numeric" maxlength="10" style="width:100%" placeholder="10-digit mobile" value="${esc(pick(/Mobile: ([^|]*)/))}">` : ''}
      ${r.cat === 'Govt code missing' ? `<label class="fl">Govt department / office (if govt connection)</label><input id="andeptv" maxlength="80" style="width:100%" placeholder="e.g. Jal Sansthan, Nagar Nigam" value="${esc(pick(/Department: ([^|]*)/))}">` : ''}
      <label class="fl">Remark</label><input id="srem" placeholder="साइट पर पाई गई कमी यहाँ लिखें" maxlength="300" style="width:100%" value="${esc(remOld)}">
      <div style="margin-top:8px"><span class="muted">Photos</span> <span class="req">★</span> <span class="muted">(up to ${PH_MAX()})</span></div><div class="reqnote">Please upload meter / reading / site photo</div>${CAMHELP}
      <div class="row" style="gap:8px"><label class="phl grow" style="margin:4px 0"><input type="file" id="sph" accept="image/*" capture="environment" onchange="BWT.addPhoto(this)"><span>📷 Camera</span></label><label class="phl grow" style="margin:4px 0"><input type="file" id="sphg" accept="image/*" multiple onchange="BWT.addPhoto(this)"><span>🖼️ Gallery</span></label></div><div id="sphs" class="thumbs"></div>
      <div class="muted" style="margin-top:8px">Video (one short video)</div><div class="row" style="gap:8px"><button class="phl grow" style="margin:4px 0" type="button" onclick="BWT.recVideo()">🎥 Camera</button><label class="phl grow" style="margin:4px 0">🖼️ Gallery<input type="file" id="svf" accept="video/*" style="display:none" onchange="BWT.pickVideo(this)"></label></div>
      <div id="svid" class="muted" style="margin-top:6px"></div>
      <button class="btn primary block" id="sgo" style="margin-top:10px" onclick="BWT.saveAnom()">✓ Save</button></div>`}`;
    MEDIA.photos = []; MEDIA.video = null;
    const sel = $('ansel');
    const ir = $('anirr'); if (ir) { ir.onchange = () => { $('anirrbox').hidden = ir.value !== 'YES'; }; $('anirrbox').querySelectorAll('.anirr').forEach((c) => (c.onchange = () => { $('anloadbox').hidden = ![...$('anirrbox').querySelectorAll('.anirr:checked')].some((y) => y.value === 'Load more than sanctioned'); })); }
    trNode($('sheetIn'));
    $('sheet').classList.add('open');
  }
  async function saveAnom() {
    const r = DET; const atr = $('ansel').value; if (!r || !atr) { toast('Choose the site finding first'); return; }
    const kwh = $('skwh').value.trim(), md = $('smd').value.trim(); let rem = $('srem').value.trim();
    if ((kwh !== '' && !(+kwh >= 0)) || (md !== '' && !(+md >= 0))) { toast('Reading and MD must be numbers'); return; }
    if (/reading taken/i.test(atr) && kwh === '') { toast('Type the current reading (kWh)'); $('skwh').focus(); return; }
    const pre = [];
    const irr = $('anirr').value === 'YES' ? [...document.querySelectorAll('#anirrbox .anirr:checked')].map((c) => c.value) : [];
    if ($('anirr').value === 'YES' && !irr.length) { toast('Tick the irregularity found'); return; }
    if (irr.length) pre.push('Irregularity: ' + irr.join(', '));
    if (irr.includes('Load more than sanctioned')) { const lv = $('anloadv').value.trim(); if (!(+lv > 0)) { toast('Type the connected load found (kW)'); $('anloadv').focus(); return; } pre.push('Load found: ' + lv + ' kW'); }
    const mo = $('anmobv'); if (mo && mo.value.trim()) { const mv = mo.value.replace(/\D/g, ''); if (!/^[6-9]\d{9}$/.test(mv)) { toast('Mobile no. must be 10 digits'); mo.focus(); return; } pre.push('Mobile: ' + mv); }
    const dp = $('andeptv'); if (dp && dp.value.trim()) pre.push('Department: ' + dp.value.trim());
    rem = pre.concat(rem ? [rem] : []).join(' | ');
    const had = anomRep(r);
    if (!MEDIA.photos.length && !MEDIA.video && !(had && (had.ph || had.vd))) { toast('Add at least one photo or video'); const ph = document.getElementById('sph'); if (ph) ph.closest('label').scrollIntoView({ block: 'center' }); return; }
    const b = $('sgo'); b.disabled = true;
    try {
      let video = null;
      if (MEDIA.video) { b.textContent = 'Preparing video…'; video = { mime: MEDIA.video.blob.type || 'video/mp4', data: await blobB64(MEDIA.video.blob) }; }
      b.textContent = MEDIA.photos.length || video ? 'Uploading photos / video…' : 'Saving…';
      const j = await atrSave(r.a, 'anom', atr, rem, '', { photos: MEDIA.photos, video, mno: $('smno').value.trim(), kwh, md });
      const lost = (MEDIA.photos.length && !(j.photos && j.photos[0])) || (video && !j.video);
      toast(lost ? 'ATR saved, but photo / video NOT stored — tell the office' : 'Site ATR saved', lost ? 9000 : 2500);
      MEDIA.photos = []; MEDIA.video = null; $('sheet').classList.remove('open'); const y = window.scrollY; render(); setTimeout(() => window.scrollTo(0, y), 300);
    } catch (e) { toast('Not saved: ' + e.message, 8000); b.disabled = false; b.textContent = '✓ Save'; }
  }

  // ------------------------------------------------------------ consumer data
  const DATA = {};
  async function getRows(kind) {
    if (DATA[kind]) return DATA[kind];
    const STF = !can('cl') && can('stf'); // meter readers / supervisors: non-smart files only
    const file = { carry: STF ? 'stf-carry' : 'list-carry', find: 'list-find', unbilled: STF ? 'stf-unbilled' : 'list-unbilled', issues: STF ? 'stf-issues' : 'list-issues', notfed: 'list-notfed', pdgone: 'list-pdgone', jrep: 'list-jrep', jrep2: 'stf-jrep', mastererr: 'list-mastererr', cleared: 'list-cleared', atrdone: 'list-atrdone', repeat: 'list-repeat', billchk: 'list-billchk', apv: 'list-apv', outcome: 'stf-outcome', kw59: 'stf-kw59' }[kind];
    const J = MRD.je || {}; let t; try { t = await load(file); } catch (e) { if (kind === 'carry' || kind === 'find') t = { cols: [], rows: [] }; else throw e; }
    return (DATA[kind] = rowsOf(t).map((r) => { r.je = J[r.s] || ''; if (kind === 'carry') r._carry = MRD.carryM || 'prev';
      if (USER) { r.s0 = r.s; r.f0 = r.f; r.s = cleanNet(r.s); r.f = cleanNet(r.f); } // "RANI MAHAL_20050" -> "RANI MAHAL"
      return r; }));
  }
  async function getBilled(sub) {
    const shards = (REP.reports.billedShards || []).filter((x) => !sub || sub.includes(x.s));
    let out = [], i = 0;
    for (const sh of shards) {
      if (!DATA['b:' + sh.f]) { if (shards.length > 1) toast(`Loading billed consumers… ${++i}/${shards.length}`, 20000); DATA['b:' + sh.f] = rowsOf(await load(sh.f)).map((r) => { const m = MRD.mrs[r.ag]; if (m) { r.mrn = m[0]; r.mrm = m[1]; } r.je = (MRD.je || {})[r.s] || ''; return r; }); }
      out = out.concat(DATA['b:' + sh.f]);
    }
    if (shards.length > 1) toast('Loaded', 600);
    return out;
  }
  const KNOWN = () => new Set(REP.reports.knownSubs || []);
  function matcher(sp) {
    const known = KNOWN(); const dts = sp.dt ? sp.dt.split(',') : null;
    return (r) => {
      if (S.div && r.d !== S.div) return false;
      if (sp.dim === 'load' && lrOf(r.l) !== sp.val) return false;
      if (sp.dim === 'category' && U(r.t) !== U(sp.val)) return false;
      if (sp.dim === 'substation') { if (sp.val === 'OTHERS/BLANK' || sp.val === 'Unknown Substation') { if (known.has(r.s)) return false; } else if (sp.val === 'Unknown') { if (r.s) return false; } else if (r.s !== sp.val) return false; }
      if (sp.ks && !known.has(r.s)) return false;
      if (sp.xcat && U(r.t).replace(/[^A-Z0-9]/g, '') === sp.xcat) return false;
      if (sp.mt && r.ty !== sp.mt) return false;
      if (sp.base && baseOf(r) !== sp.base) return false;
      if (sp.inf && !+r.inf) return false;
      if (sp.cat && U(r.t) !== U(sp.cat)) return false;
      if (sp.firm && r.fm !== sp.firm) return false;
      if (sp.lb && lrOf(r.l) !== sp.lb) return false;
      if (sp.seg && (r.ty === 'Smart' || ['MD03', 'QB03'].includes(U(r.cy)) ? 'OTH' : r.fm === 'MRI' ? 'MRI' : 'SBM') !== sp.seg) return false;
      if (sp.dto && String(r.df || '').toUpperCase().split(',').some((x) => ['RDF', 'CDF', 'IDF'].includes(x.trim()))) return false;
      if (sp.agent && (r.ag || '(blank)') !== sp.agent) return false;
      if (dts && !String(r.df || '').split(',').some((x) => dts.includes(x.trim().toUpperCase()))) return false;
      if (sp.clerk && r.cl !== sp.clerk) return false;
      if (sp.je && (r.je || 'No JE') !== sp.je) return false;
      if (sp.pend && r.rv === 'Resolved') return false;
      if (sp.bd && (r.bd || '-') !== sp.bd) return false;
      if (sp.err && r.rs !== sp.err) return false;
      if (sp.age && ageOf(r._age) !== sp.age) return false;
      if (sp.mob && mobOf(r) !== sp.mob) return false;
      if (sp.rcs && rcStat(r) !== sp.rcs) return false;
      if (sp.jeok && !(jeOf(r) && /^Reading taken/.test(jeOf(r).atr))) return false;
      if (sp.mrrep && !mrOf(r)) return false;
      if (sp.nw && !+r.nw) return false;
      if (sp.atr === 'none' && atrOf(r)) return false;
      if (sp.atr === 'given' && !atrOf(r)) return false;
      if (sp.atrv && (atrOf(r) || {}).atr !== sp.atrv) return false;
      if (sp.old && !(atrOf(r) && Date.now() - new Date(atrOf(r).ts).getTime() > sp.old * 86400000)) return false;
      if (sp.k && r.k !== sp.k) return false;
      if (sp.now && r.now !== sp.now) return false;
      if (sp.notu && r.now === 'UNBILLED') return false;
      if (sp.run && !(sp.run === '4+' ? r.run >= 4 : sp.run === '5+' ? r.run >= 5 : r.run === +sp.run)) return false;
      return true;
    };
  }
  async function drillRows(sp) {
    let rows;
    if (sp.st === 'billed') {
      let subs = null;
      if (sp.dim === 'substation') subs = [KNOWN().has(sp.val) ? sp.val : 'OTHERS/BLANK'];
      else if (sp.agent) subs = [...new Set(MRD.rows.filter((r) => (r[2] || '(blank)') === sp.agent).map((r) => (KNOWN().has(r[1]) ? r[1] : 'OTHERS/BLANK')))];
      rows = await getBilled(subs);
    }
    else if (sp.st === 'unbilled') rows = (await getRows('unbilled')).map((r) => ({ ...r, _age: r.mo }));
    else if (sp.st === 'smarterr') rows = (await getRows('unbilled')).filter((r) => r.ty === 'Smart');
    else if (sp.st === 'defective') rows = (await getRows('issues')).filter((r) => +r.isd);
    else if (sp.st === 'provbilled') rows = (await getRows('issues')).filter((r) => U(r.bb) === 'PROV').map((r) => ({ ...r, _age: r.lmo }));
    else if (sp.st === 'provunb') rows = (await getRows('issues')).filter((r) => U(r.bb) === 'PROV').map((r) => ({ ...r, _age: r.lmo, _kind: 'PROV BILLED', mo: r.lmo })).concat((await getRows('unbilled')).map((r) => ({ ...r, _age: r.mo, _kind: 'UNBILLED' })));
    else if (sp.st === 'notfed') rows = (await getRows('notfed')).map((r) => ({ ...r, _age: r.mo }));
    else if (['cleared', 'atrdone', 'repeat', 'pdgone'].includes(sp.st)) rows = await getRows(sp.st);
    else if (sp.st === 'rcw') rows = await rcRows();
    else rows = [];
    rows = rows.filter(matcher(sp));
    if (sp.top) rows = rows.filter((r) => !atrOf(r)).map((r) => ({ ...r, _p: prio(r) })).sort((a, b) => b._p - a._p).slice(0, sp.top);
    return rows;
  }

  // ------------------------------------------------------------ list formats (same columns as the Billing Operations App)
  const C = {
    a: ['Acct ID', (r) => r.a, 16], sc: ['Consumer No', (r) => r.sc, 14], n: ['Name', (r) => r.n, 24, 1], ad: ['Address', (r) => r.ad, 30, 1], m: ['Mobile No', (r) => r.m, 14], d: ['Division', (r) => r.d, 12],
    t: ['Category', (r) => r.t, 10], l: ['Load (KW)', (r) => r.l, 10], s: ['Substation', (r) => r.s0 || r.s, 20], ty: ['Meter Type', (r) => r.ty, 10], sn: ['Meter Serial No', (r) => r.sn, 16], mno: ['Meter No', (r) => r.sn, 16],
    mo: ['Months Unbilled', (r) => r.mo, 14], cs: ['Case Status', (r) => r.cs || 'PENDING', 14], bb: ['Bill Basis', (r) => r.bb, 10], u: ['Billed Units', (r) => r.u, 12], ap: ['Amount Payable', (r) => r.ap, 14],
    je: ['JE Name', (r) => r.je, 16], cl: ['Clerk', (r) => r.cl, 14], ag: ['MR ID', (r) => r.ag, 12], rr: ['Read Remark', (r) => r.rr, 10], mrn: ['MR Name', (r) => r.mrn, 18, 1], mrm: ['MR Mobile No', (r) => r.mrm, 14], atr: ['ATR', (r) => atrText(r), 30, 1], rem: ['ATR / Remarks', (r) => atrText(r), 30, 1], rem2: ['REMARKS / ATR', (r) => atrText(r), 30, 1],
    rcs: ['Status', (r) => rcStat(r), 18, 1], bat: ['Clerk ATR', (r) => (billOf(r) ? `${billOf(r).atr}${billOf(r).rem ? ' - ' + billOf(r).rem : ''}` : ''), 20, 1],
    sfind: ['JE Finding', (r) => (jeOf(r) || {}).atr || '', 16, 1], skwh: ['JE Reading kWh', (r) => (jeOf(r) || {}).kwh ?? '', 11], smd: ['JE MD kW', (r) => (jeOf(r) || {}).md ?? '', 8], srem: ['JE Remark', (r) => (jeOf(r) || {}).rem || '', 18, 1], sby: ['JE Report By', (r) => (jeOf(r) ? `${jeOf(r).by} ${ddmmyyyy(String(jeOf(r).ts).slice(0, 10))}` : ''), 16, 1],
    mfind: ['MR Finding', (r) => (mrOf(r) || {}).atr || '', 16, 1], mkwh: ['MR Reading kWh', (r) => (mrOf(r) || {}).kwh ?? '', 11], mmd: ['MR MD kW', (r) => (mrOf(r) || {}).md ?? '', 8], mrem: ['MR Remark', (r) => (mrOf(r) || {}).rem || '', 18, 1],
    ty2: ['Meter Type', (r) => (r.ty === 'Smart' ? 'Smart' : 'Non-smart'), 10], age: ['Age (days)', (r) => ageD(r) ?? '', 8], ag2: ['MR ID', (r) => r.ag || '', 12],
    f: ['Feeder', (r) => r.f0 || r.f, 20, 1], ureason: ['Reason (MR)', (r) => (umrOf(r) || {}).atr || '', 16], umno: ['Meter No (MR)', (r) => (umrOf(r) || {}).mno || '', 14], ukwh: ['Reading kWh (MR)', (r) => (umrOf(r) || {}).kwh ?? '', 11], umd: ['MD kW (MR)', (r) => (umrOf(r) || {}).md ?? '', 9], uexp: ['Export kWh (MR)', (r) => (umrOf(r) || {}).exp ?? '', 11], unet: ['Net kWh (MR)', (r) => (umrOf(r) || {}).net ?? '', 10], ubk: ['Unbilled / PROV', (r) => r._ub || '', 11], ubm: ['Months', (r) => ubMo(r) ?? '', 8], jreason: ['Reason (JE)', (r) => (ujrOf(r) || {}).atr || '', 16], jkwh: ['Import kWh (JE)', (r) => (ujrOf(r) || {}).kwh ?? '', 11], jrem: ['JE Remark', (r) => (ujrOf(r) || {}).rem || '', 26, 1], jby: ['JE report by', (r) => { const x = ujrOf(r); return x ? `${x.by || ''} ${ddmmyyyy(String(x.ts).slice(0, 10))}` : ''; }, 18], usmn: ['Smart Meter No (MR)', (r) => (umrOf(r) || {}).smn || '', 16], urem: ['MR Remark', (r) => (umrOf(r) || {}).rem || '', 30, 1], uby: ['Report by', (r) => { const x = umrOf(r); return x ? `${x.by || ''} ${ddmmyyyy(String(x.ts).slice(0, 10))}` : ''; }, 18],
    blank1: ['Meter No (site)', () => '', 14], blank2: ['Reading kWh', () => '', 12], blank3: ['MD kW', () => '', 10],
    o: ['Outstanding', (r) => r.o, 12], pr: ['Priority', (r) => r._p, 9], now: ['This Month', (r) => r.now, 12], run: ['Months Running', (r) => r.run, 10], hist: ['History', (r) => r.hist, 30, 1], res: ['Result', (r) => r.res, 14], atrv: ['ATR Given', (r) => `${r.atr || ''}${r.rem ? ' - ' + r.rem : ''}`, 26, 1], by: ['ATR By', (r) => r.by, 16], ats: ['ATR Date', (r) => (r.ats ? ddmmyyyy(r.ats) : ''), 12],
    lmo: ['Last MU Billed Months', (r) => r.lmo, 16], kind: ['Type', (r) => r._kind, 12], mon: ['Months', (r) => r.mo, 10], rs: ['Reason', (r) => r.rs, 26], df: ['Defect', (r) => r.df, 14], bd: ['Bill Date', (r) => (r.bd ? ddmmyyyy(r.bd) : ''), 12],
    idt: ['Installation Date', (r) => r.idt, 14], old: ['Meter in CC&B', (r) => r.old, 16], wt: ['WFM Type', (r) => r.wt, 10], bst: ['CC&B Status', (r) => r.bst, 12], dy: ['Days Since Install', (r) => r.dy, 10], rem: ['Old Smart Meter Removed', (r) => r.rem, 14], rsd: ['Reason Detail', (r) => r.rsd, 40], er: ['Error', (r) => r.er, 26], cy: ['Current Cycle', (r) => r.cy, 12], ex: ['Correct Cycle', (r) => r.ex, 12], bk: ['Book No', (r) => r.bk, 14], ph: ['Phase', (r) => r.ph, 8],
  };
  const cols = (keys) => keys.split(' ').map((k) => ({ h: C[k][0], f: C[k][1], w: C[k][2], wrap: !!C[k][3] }));
  const FORMATS = {
    ubw: [{ name: 'Work list', title: 'Unbilled / PROV Billed — Field Report', cols: cols('a n ad m s f t l ty2 sn ubk ubm ureason usmn umno ukwh uexp unet umd urem uby jreason jkwh jrem jby') }, { name: 'Field sheet (blank columns)', title: 'Unbilled Consumers — Field Sheet', cols: cols('a n ad m s f t l sn ubk ubm blank1 blank2 blank3') }],
    rcw: [{ name: 'Work list', title: 'RDF / CDF Bills', cols: cols('a n ad m t l s je cl ty2 sn df ag2 mrn mrm age rcs bat mfind mkwh mmd mrem sfind skwh smd srem sby') }, { name: 'Field sheet (blank site columns)', title: 'RDF / CDF Bills — Site Sheet', cols: cols('a n ad m t l s ty2 sn df mrn mrm bat blank1 blank2 blank3') }],
    cleared: [{ name: 'List', title: 'Unbilled Cases Cleared', cols: cols('a n ad m s je t l sn res bd bb ag mrn') }],
    pdgone: [{ name: 'List', title: 'Dropped — not in this month\'s reports (likely PD / closed)', cols: cols('a n ad m s je t l sn bb') }],
    atrdone: [{ name: 'List', title: 'Billed / Corrected After ATR', cols: cols('a n ad m s je t l atrv by ats bd bb') }],
    repeat: [{ name: 'List', title: 'Repeat Cases', cols: cols('a n ad m s je t l sn now run hist mrn rem') }],
    billed: [{ name: 'List', title: 'Billed Consumers', cols: cols('a sc n d t l s ty bb u ap') }, { name: 'With meter reader', title: 'Billed Consumers', cols: cols('a n t l s mno bb rr bd u ap ag mrn mrm') }],
    unbilled: [{ name: 'List', title: 'Unbilled Cases', cols: cols('a n ad m t l s ty sn mo cs') }, { name: 'Field work sheet', title: 'Unbilled Cases — Field Work Sheet', cols: cols('a n ad m s t l sn mo rem') }, { name: 'Site work sheet with JE & clerk', title: 'Unbilled Cases — Site Work Sheet', cols: cols('a n ad m s je cl t l sn mo rem') }, { name: 'Priority list', title: 'Unbilled Cases — Priority List', cols: cols('pr a n ad m s je t l sn mo o rem') }],
    defective: [{ name: 'Field work sheet', title: 'Defective Bills — Field Work Sheet', cols: cols('a n ad m t l s mno mrn mrm atr') }, { name: 'List with bill details', title: 'Defective Bills', cols: cols('a n ad m t l s mno bb df u ap bd') }, { name: 'Site work sheet with JE & clerk', title: 'Defective Bills — Site Work Sheet', cols: cols('a n ad m t l s je cl mno mrn mrm atr') }],
    provbilled: [{ name: 'List', title: 'PROV Billed Consumers', cols: cols('a n ad m t l s sn lmo ap rem2') }],
    provunb: [{ name: 'List', title: 'PROV Billed + Unbilled', cols: cols('a n ad m t l s sn kind mon rem2') }],
    notfed: [{ name: 'List', title: 'Smart Meter Installed — Not Fed', cols: cols('a n ad m s t l sn old idt dy wt bst rem rsd') }],
    smarterr: [{ name: 'List', title: 'Smart Meter Not Billed', cols: cols('a n ad m t l s sn mo rs rsd') }],
    mastererr: [{ name: 'List', title: 'Master Data Errors', cols: cols('a n ad m s t l sn ty ph cy ex er bk') }],
  };
  const GROUPS = {
    default: [['Substation', (r) => r.s]],
    unbilled: [['Substation', (r) => r.s], ['JE', (r) => r.je || 'No JE'], ['Clerk', (r) => r.cl || 'Unassigned']],
    repeat: [['Substation', (r) => r.s], ['JE', (r) => r.je || 'No JE'], ['Clerk', (r) => r.cl || 'Unassigned']],
    ubw: [['Substation', (r) => r.s], ['JE', (r) => r.je || 'No JE']],
    rcw: [['Substation', (r) => r.s], ['JE', (r) => r.je || 'No JE'], ['Clerk', (r) => r.cl || 'Unassigned'], ['Meter reader', (r) => `${r.ag || 'Unknown'}${r.mrn ? ' - ' + r.mrn : ''}`]],
    cleared: [['Substation', (r) => r.s], ['JE', (r) => r.je || 'No JE']],
    pdgone: [['Substation', (r) => r.s], ['JE', (r) => r.je || 'No JE']],
    defective: [['Substation', (r) => r.s], ['Meter reader', (r) => `${r.ag || 'Unknown'}${r.mrn ? ' - ' + r.mrn : ''}`], ['JE', (r) => r.je || 'No JE'], ['Clerk', (r) => r.cl || 'Unassigned']],
  };
  const fname = (s) => String(s || 'Unknown').replace(/[\\/*?:"<>|[\]]/g, '-').trim().slice(0, 80);
  async function xlsxBlob(fmt, rows) {
    await lib('xlsx');
    const aoa = [['S. No', ...fmt.cols.map((c) => c.h)], ...rows.map((r, i) => [i + 1, ...fmt.cols.map((c) => { const v = c.f(r); return v === null || v === undefined ? '' : v; })])];
    const ws = XLSX.utils.aoa_to_sheet(aoa); ws['!cols'] = [{ wch: 7 }, ...fmt.cols.map((c) => ({ wch: c.w }))];
    const wb = XLSX.utils.book_new(); XLSX.utils.book_append_sheet(wb, ws, 'Report');
    return new Blob([XLSX.write(wb, { type: 'array', bookType: 'xlsx' })], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' });
  }
  async function pdfBlob(fmt, rows, title) {
    await lib('jspdf'); await lib('autotable');
    const doc = new jspdf.jsPDF({ orientation: 'landscape', unit: 'pt', format: 'a4', compress: true });
    doc.setFont('helvetica', 'bold'); doc.setFontSize(14); doc.text(title, doc.internal.pageSize.getWidth() / 2, 42, { align: 'center' });
    const colStyles = { 0: { cellWidth: 30 } }; fmt.cols.forEach((c, i) => { if (c.wrap) colStyles[i + 1] = { overflow: 'linebreak' }; });
    doc.autoTable({ head: [['S. No', ...fmt.cols.map((c) => c.h)]], body: rows.map((r, i) => [i + 1, ...fmt.cols.map((c) => { const v = c.f(r); return v === null || v === undefined ? '' : String(v); })]),
      startY: 55, margin: { left: 30, right: 30, top: 30, bottom: 30 }, theme: 'grid', rowPageBreak: 'avoid',
      styles: { font: 'helvetica', fontSize: 7, cellPadding: 4, textColor: 0, lineColor: 0, lineWidth: 0.5, overflow: 'ellipsize', minCellHeight: 20 },
      headStyles: { fillColor: [255, 255, 255], textColor: 0, fontStyle: 'bold', fontSize: 8, overflow: 'linebreak' }, columnStyles: colStyles });
    return doc.output('blob');
  }
  async function exportList(kind, fmtIdx, type, rows, label, groupIdx) {
    const fmt = FORMATS[kind][fmtIdx]; if (!rows.length) return toast('Nothing to download');
    const base = fname(`${fmt.title}${label ? ' - ' + label : ''}_${REP.reportDate}`).replace(/\s+/g, '_');
    try {
      if (groupIdx === undefined) {
        if (type === 'pdf' && rows.length > 6000 && !confirm(`${N(rows.length)} rows is a very large PDF and may be slow on a phone. Continue? (Tip: filter first, or use Bulk download.)`)) return;
        toast(`Preparing ${type.toUpperCase()}…`, 30000);
        await new Promise((r) => setTimeout(r, 50));
        saveBlob(type === 'pdf' ? await pdfBlob(fmt, rows, fmt.title + (label ? ' — ' + label : '')) : await xlsxBlob(fmt, rows), `${base}.${type}`);
      } else {
        await lib('jszip');
        const [gname, gfn] = (GROUPS[kind] || GROUPS.default)[groupIdx];
        const map = new Map(); for (const r of rows) { const k = gfn(r) || 'Unknown'; if (!map.has(k)) map.set(k, []); map.get(k).push(r); }
        const zip = new JSZip(); const used = new Set(); let i = 0;
        for (const [g, list] of [...map.entries()].sort((a, b) => b[1].length - a[1].length)) {
          toast(`Preparing ${++i}/${map.size}: ${g}`, 30000); await new Promise((r) => setTimeout(r, 20));
          let nm = fname(g), fin = nm, k = 2; while (used.has(fin)) fin = `${nm}_${k++}`; used.add(fin);
          zip.file(`${fin}.${type}`, type === 'pdf' ? await pdfBlob(fmt, list, `${fmt.title} — ${g}`) : await xlsxBlob(fmt, list));
        }
        saveBlob(await zip.generateAsync({ type: 'blob', compression: 'DEFLATE' }), `${fname(kind)}_bulk_by_${gname.toLowerCase().replace(/\s+/g, '_')}_${type}.zip`);
      }
      toast(`Downloaded (${N(rows.length)} consumers)`);
    } catch (e) { console.error(e); toast('Download failed: ' + e.message, 5000); }
  }

  // ------------------------------------------------------------ list page (used by the Cases tabs and by every tapped number)
  const LV = {};
  const FILTERS = {
    ubw: [['_ubk', 'Unbilled / PROV'], ['s', 'Substation'], ['f', 'Feeder'], ['_mo', 'Months'], ['_lr', 'Load range'], ['ty', 'Meter type'], ['_umr', 'MR report'], ['je', 'JE']],
    rcw: [['s', 'Substation'], ['je', 'JE'], ['_ag', 'Meter reader'], ['ty', 'Meter type'], ['_df', 'Defect'], ['_site', 'Site report'], ['_bill', 'Clerk ATR'], ['_ager', 'Age'], ['_lr', 'Load range'], ['cl', 'Clerk'], ['_rcs', 'Queue']],
    cleared: [['je', 'JE'], ['cl', 'Clerk'], ['s', 'Substation'], ['res', 'Result'], ['ty', 'Meter type']],
    pdgone: [['je', 'JE'], ['s', 'Substation'], ['ty', 'Meter type']],
    atrdone: [['je', 'JE'], ['cl', 'Clerk'], ['s', 'Substation'], ['k', 'Type'], ['by', 'ATR by']],
    repeat: [['je', 'JE'], ['cl', 'Clerk'], ['s', 'Substation'], ['now', 'This month'], ['run', 'Months running'], ['ty', 'Meter type'], ['t', 'Category'], ['_atr', 'ATR']],
    unbilled: [['je', 'JE'], ['cl', 'Clerk'], ['_atr', 'ATR'], ['t', 'Category'], ['s', 'Substation'], ['ty', 'Meter type'], ['_lr', 'Load range'], ['_mo', 'Months unbilled'], ['fm', 'Firm'], ['rs', 'Smart meter reason']],
    defective: [['je', 'JE'], ['cl', 'Clerk'], ['_atr', 'ATR'], ['t', 'Category'], ['s', 'Substation'], ['ty', 'Meter type'], ['_lr', 'Load range'], ['_df', 'Defect type'], ['_ag', 'Meter reader'], ['fm', 'Firm']],
    billed: [['t', 'Category'], ['s', 'Substation'], ['je', 'JE'], ['ty', 'Meter type'], ['_lr', 'Load range'], ['_base', 'Bill basis'], ['_ag', 'Meter reader']],
    mastererr: [['s', 'Substation'], ['er', 'Error'], ['ex', 'Correct cycle'], ['ty', 'Meter type'], ['ph', 'Phase'], ['t', 'Category']],
    other: [['t', 'Category'], ['s', 'Substation'], ['_lr', 'Load range']],
  };
  const fval = (r, k) => (k === '_ubk' ? r._ub || '' : k === '_umr' ? (umrOf(r) ? umrOf(r).atr : 'Not filled') : k === '_mo' && r._ub ? (ubMo(r) === '' || ubMo(r) == null ? 'Unknown' : String(ubMo(r))) : k === '_ager' ? AGE_R(r) : k === '_rcs' ? rcStat(r) : k === '_site' ? siteStat(r) : k === '_bill' ? billStat(r) : k === '_atr' ? (atrOf(r) ? atrOf(r).atr : 'ATR not given') : k === '_lr' ? lrOf(r.l) : k === '_mo' ? (r.mo === '' ? 'Unknown' : String(r.mo)) : k === '_base' ? baseOf(r) : k === '_ag' ? `${r.ag || '(blank)'}${r.mrn ? ' - ' + r.mrn : ''}` : k === '_df' ? null : String(r[k] ?? ''));
  function listPage(el, id, kind, title, allRows, opts = {}) {
    const st = LV[id] = LV[id] || { f: {}, q: '', shown: 50, fmt: opts.fmt || 0, min: '', sort: opts.keep ? 'asis' : (opts.sorts ? opts.sorts[0][0] : 'sub') };
    const filters = (FILTERS[kind] || FILTERS.other).filter(([k]) => !(opts.hideF || []).includes(k));
    const pass = (r, skip) => filters.every(([k]) => { const v = st.f[k]; if (!v || !v.length || k === skip) return true; if (k === '_df') return String(r.df || '').split(',').some((x) => v.includes(x.trim())); return v.includes(fval(r, k)); }) && (!st.min || +r.mo >= +st.min);
    const q = st.q.trim().toUpperCase();
    const rows0 = allRows.filter((r) => pass(r) && (!q || `${r.a} ${r.n} ${r.m || ''} ${r.sn || ''}`.toUpperCase().includes(q)));
    // default order of every list and download: substation, then load (big first), then months pending (most first)
    const num = (v) => (v === '' || v === undefined || v === null || isNaN(+v) ? -1 : +v); const mth = (r) => num(r.mo !== undefined ? r.mo : r.run !== undefined ? r.run : r.lmo);
    const SORTS = { sub: (a, b) => String(a.s || '~').localeCompare(String(b.s || '~')) || num(b.l) - num(a.l) || mth(b) - mth(a), mo: (a, b) => mth(b) - mth(a) || num(b.l) - num(a.l), load: (a, b) => num(b.l) - num(a.l) || mth(b) - mth(a), out: (a, b) => num(b.o) - num(a.o), req: (a, b) => (siteStat(b) === 'Requested') - (siteStat(a) === 'Requested') || String(a.s || '~').localeCompare(String(b.s || '~')) || num(b.l) - num(a.l), name: (a, b) => String(a.n || '').localeCompare(String(b.n || '')) };
    let rows = SORTS[st.sort] ? rows0.slice().sort(SORTS[st.sort]) : rows0;
    if (opts.order) rows = opts.order(rows);
    const options = (k) => { const cnt = {}; for (const r of allRows) { if (!pass(r, k)) continue; const vs = k === '_df' ? String(r.df || '').split(',').map((x) => x.trim()).filter(Boolean) : [fval(r, k)]; for (const v of vs) cnt[v] = (cnt[v] || 0) + 1; } return Object.entries(cnt).sort((a, b) => (k === '_mo' ? (+a[0] || 999) - (+b[0] || 999) : b[1] - a[1])); };
    const fmts = FORMATS[kind]; const groups = GROUPS[kind] || GROUPS.default;
    const tags = (r) => [r._kind ? `<span class="tag ${r._kind === 'UNBILLED' ? 'red' : 'amber'}">${r._kind}</span>` : '', r.mo !== undefined && r.mo !== '' && kind !== 'billed' ? `<span class="tag red">${esc(r.mo)} m</span>` : '', r.bb && kind !== 'unbilled' ? `<span class="tag ${U(r.bb) === 'MU' ? 'green' : 'red'}">${esc(r.bb)}${r.rr && U(r.rr) !== 'OK' ? ' · ' + esc(r.rr) : ''}</span>` : '', r.df ? `<span class="tag amber">${esc(r.df)}</span>` : '',
      `<span class="tag">${esc(shortSub(r.s))}</span>`, `<span class="tag">${esc(r.t)} · ${esc(r.l)} KW</span>`, r.sn ? `<span class="tag ${r.ty === 'Smart' ? 'blue' : ''}">${esc(r.sn)}</span>` : '', r.mri ? `<span class="tag amber">MRI ATR: ${esc(r.mri)}</span>` : '', r.rs ? `<span class="tag amber"${r.rsd ? ` title="${esc(r.rsd)}"` : ''}>${esc(r.rs)}</span>` : '', r.wt && r.idt ? `<span class="tag blue">WFM ${esc(r.wt)} · ${esc(r.idt)}${r.dy !== '' && r.dy != null ? ' · ' + esc(r.dy) + ' d' : ''}</span>` : '', r.er ? `<span class="tag red">${esc(r.er)}</span>` : '', r.mrn ? `<span class="tag">MR ${esc(r.mrn)}</span>` : '', r._p ? `<span class="tag amber">Priority ${r._p}</span>` : '', isRC(r) && siteStat(r) === 'Requested' ? '<span class="tag red">SITE REPORT REQUESTED</span>' : '', isRC(r) && meterDef(r) ? '<span class="tag red">METER DEFECTIVE</span>' : '', isRC(r) && billOf(r) ? `<span class="tag ${billOf(r).atr === 'Bill revised' ? 'green' : 'amber'}">Clerk: ${esc(billOf(r).atr)}</span>` : '', isRC(r) && mismatch(r) ? '<span class="tag red">READINGS DON\'T MATCH</span>' : '', isRC(r) && siteOf(r) ? `<span class="tag green">${jeOf(r) ? 'JE' : 'MR'}: ${siteOf(r).kwh !== '' && siteOf(r).kwh != null ? esc(siteOf(r).kwh) + ' kWh' : esc(siteOf(r).atr)}${siteOf(r).ph || siteOf(r).vd ? ' 📷' : ''}</span>` : '', isRC(r) && r.rv === 'Resolved' ? '<span class="tag green">CORRECTED</span>' : '', r.run ? `<span class="tag red">${r.run} months · ${esc(r.hist)}</span>` : '', r.res ? `<span class="tag ${r.res === 'Billed' ? 'green' : 'amber'}">${esc(r.res)}${r.bd ? ' ' + dm(r.bd) : ''}</span>` : '', +r.nw ? '<span class="tag amber">NEW</span>' : '', atrOf(r) ? `<span class="tag green">${atrOf(r).ph ? '📷 ' : ''}ATR: ${esc(atrOf(r).atr)}</span>` : r.atr && r.ats ? `<span class="tag green">ATR: ${esc(r.atr)}</span>` : '', r.je ? `<span class="tag blue">JE ${esc(r.je)}</span>` : '', r.cl && kind !== 'billed' ? `<span class="tag">Clerk ${esc(r.cl)}</span>` : '', r.u !== undefined && kind === 'billed' ? `<span class="tag">${N(r.u, 0)} units · ₹${N(r.ap, 0)}</span>` : ''];
    el.innerHTML = `${opts.back ? `<button class="btn sm" id="lvback" style="margin-bottom:8px">← Back to report</button>` : ''}${title ? `<h2>${esc(title)}</h2>` : ''}
      ${opts.simple && opts.lean ? `<div class="row" style="margin:2px 0 6px;gap:6px"><input type="search" id="lvq" class="grow" placeholder="Search account, name, mobile, meter" value="${esc(st.q)}" style="min-width:150px">${st.q || Object.values(st.f).some((v) => v && v.length) ? '<button class="btn sm" id="lvclear">Clear</button>' : ''}${opts.dl ? '<button class="btn sm" id="lvdbtn">⬇</button>' : ''}</div>
      <div class="fchips">${filters.map(([k, label]) => { const v = st.f[k] || []; return `<button class="fchip fbtn ${v.length ? 'on' : ''}" data-k="${k}">${v.length ? esc(v.length === 1 ? (v[0] === '' ? '(blank)' : v[0]) : label + ' · ' + v.length) : esc(label)} ▾</button>`; }).join('')}${opts.extraChip || ''}</div>` : ''}
      ${opts.simple && !opts.lean ? `<div class="filters fg2">${filters.map(([k, label]) => { const v = st.f[k] || []; return `<button class="fbtn ${v.length ? 'on' : ''}" data-k="${k}"><span>${v.length ? esc(label + ': ' + v.map((x) => (x === '' ? '(blank)' : x)).join(', ')) : esc(ALL_LBL[k] || 'All ' + label.toLowerCase())}</span><i>▾</i></button>`; }).join('')}</div>
      <div class="row" style="margin:6px 0 8px;gap:6px"><input type="search" id="lvq" class="grow" placeholder="Search account, name, mobile, meter" value="${esc(st.q)}" style="min-width:150px"><button class="btn sm" id="lvclear">Clear</button><button class="btn sm" id="lvdbtn">⬇ Download</button></div>` : ''}
      ${opts.compact ? `<div class="row" style="margin-bottom:8px;gap:6px"><input type="search" id="lvq" class="grow" placeholder="Search account, name, mobile, meter" value="${esc(st.q)}" style="min-width:150px"><button class="btn sm ${Object.values(st.f).some((v) => v && v.length) ? 'primary' : ''}" id="lvfbtn">⚙ Filters${Object.values(st.f).filter((v) => v && v.length).length ? ' (' + Object.values(st.f).filter((v) => v && v.length).length + ')' : ''}</button><button class="btn sm" id="lvdbtn">⬇ Download</button><button class="btn sm" id="lvclear">Clear</button></div>` : ''}
      <div class="filters" ${(opts.compact && !st.showF) || opts.simple ? 'hidden' : ''}>${filters.map(([k, label]) => { const v = st.f[k] || []; return `<button class="fbtn ${v.length ? 'on' : ''}" data-k="${k}"><span>${label}: ${v.length ? esc(v.map((x) => (x === '' ? '(blank)' : x)).join(', ')) : 'all'}</span><i>▾</i></button>`; }).join('')}
        ${kind === 'unbilled' ? `<select id="lvmin"><option value="">Min months: any</option>${[2, 3, 6, 12].map((m) => `<option value="${m}" ${st.min == m ? 'selected' : ''}>${m}+ months unbilled</option>`).join('')}</select>` : ''}</div>
      ${opts.compact || opts.simple ? '' : `<div class="row" style="margin-bottom:8px"><input type="search" id="lvq" class="grow" placeholder="Search account, name, mobile, meter" value="${esc(st.q)}" style="min-width:170px"><button class="btn sm" id="lvclear">Clear</button></div>`}
      ${opts.compact ? `<div class="muted" style="margin:0 0 6px"><b>${N(rows.length)}</b> bills${rows.length !== allRows.length ? ` of ${N(allRows.length)}` : ''}</div>` : ''}
      <div class="card dl" ${(opts.compact || opts.simple) && !st.showD ? 'hidden' : ''}><div class="row"><b>${N(rows.length)}</b> consumers${rows.length !== allRows.length ? ` <span class="muted">of ${N(allRows.length)}</span>` : ''}
        <select id="lvsort" style="width:auto">${[['sub', 'Substation › Load › Months'], ['mo', 'Months pending (most first)'], ['load', 'Load (big first)'], ['out', 'Outstanding (big first)']].concat(opts.keep ? [['asis', 'Priority order']] : []).concat(opts.sorts || []).map(([k, l]) => `<option value="${k}" ${st.sort === k ? 'selected' : ''}>Sort: ${l}</option>`).join('')}</select>
        ${fmts.length > 1 ? `<select id="lvfmt" style="width:auto">${fmts.map((f, i) => `<option value="${i}" ${st.fmt == i ? 'selected' : ''}>Format: ${f.name}</option>`).join('')}</select>` : ''}</div>
        <div class="row" style="margin-top:8px"><button class="btn sm primary" data-x="xlsx">⬇ Excel</button><button class="btn sm primary" data-x="pdf">⬇ PDF</button>
        ${groups.map((g, i) => `<button class="btn sm" data-x="xlsx" data-g="${i}">⬇ Bulk Excel by ${g[0] === 'JE' ? 'JE' : g[0].toLowerCase()} (ZIP)</button><button class="btn sm" data-x="pdf" data-g="${i}">⬇ Bulk PDF by ${g[0] === 'JE' ? 'JE' : g[0].toLowerCase()} (ZIP)</button>`).join('')}</div></div>
      ${opts.render ? opts.render(rows, st) : `<div class="list">${rows.slice(0, st.shown).map((r, i) => `<div class="case" data-i="${i}"><div class="row"><span class="a grow">${esc(r.a)}</span>${r.m ? `<a class="tag" href="tel:${esc(r.m)}" onclick="event.stopPropagation()">📞 ${esc(r.m)}</a>` : ''}</div><div class="n">${esc(r.n)}</div>${r.ad ? `<div class="ad">${esc(r.ad)}</div>` : ''}<div class="m">${tags(r).join('')}</div></div>`).join('') || '<div class="empty">No consumers</div>'}</div>
      ${rows.length > st.shown ? `<div style="text-align:center;margin:12px"><button class="btn" id="lvmore">Show more (${N(rows.length - st.shown)} left)</button></div>` : ''}`}`;
    const again = () => listPage(el, id, kind, title, allRows, opts);
    const label = Object.values(st.f).filter((v) => v && v.length).map((v) => v.join('+')).join(' ') + (st.min ? ` ${st.min}+ months` : '');
    // each filter opens a tick-list, so several values can be chosen together (e.g. RDF and CDF)
    el.querySelectorAll('button.fbtn').forEach((b) => (b.onclick = () => {
      const k = b.dataset.k; const lab = filters.find((f) => f[0] === k)[1]; const cur = new Set(st.f[k] || []); const opt = options(k);
      $('sheetIn').innerHTML = `<div class="row"><h2 class="grow" style="margin:0">${esc(lab)}</h2><button class="btn sm" id="fx">✕</button></div><p class="muted" style="margin:6px 0 10px">Tick one or more, then Apply.</p>
        <div class="flist">${opt.map(([v, c], i) => `<label><input type="checkbox" data-i="${i}" ${cur.has(v) ? 'checked' : ''}><span class="grow">${esc(v === '' ? '(blank)' : v)}</span><span class="muted">${N(c)}</span></label>`).join('') || '<div class="empty">Nothing to choose</div>'}</div>
        <div class="row" style="margin-top:12px;position:sticky;bottom:0;background:#fff;padding-top:8px"><button class="btn" id="fall">Clear (all)</button><button class="btn primary grow" id="fok">Apply</button></div>`;
      DET = null; $('sheet').classList.add('open');
      const close = () => $('sheet').classList.remove('open');
      $('fx').onclick = close;
      $('fall').onclick = () => { delete st.f[k]; st.shown = 50; close(); again(); };
      $('fok').onclick = () => { const v = [...$('sheetIn').querySelectorAll('input:checked')].map((x) => opt[+x.dataset.i][0]); if (v.length) st.f[k] = v; else delete st.f[k]; st.shown = 50; close(); again(); };
    }));
    el.querySelector('#lvsort').onchange = (e) => { st.sort = e.target.value; st.shown = 50; again(); };
    const mn = el.querySelector('#lvmin'); if (mn) mn.onchange = () => { st.min = mn.value; again(); };
    const fs = el.querySelector('#lvfmt'); if (fs) fs.onchange = () => { st.fmt = +fs.value; };
    const lq = el.querySelector('#lvq'); lq.oninput = () => { clearTimeout(lq.t); lq.t = setTimeout(() => { st.q = lq.value; st.shown = 50; again(); const n = el.querySelector('#lvq'); n.focus(); n.setSelectionRange(n.value.length, n.value.length); }, 350); };
    { const c = el.querySelector('#lvclear'); if (c) c.onclick = () => { st.f = {}; st.q = ''; st.min = ''; again(); }; }
    el.querySelectorAll('button[data-x]').forEach((b) => (b.onclick = () => exportList(kind, st.fmt, b.dataset.x, rows, [opts.label, label].filter(Boolean).join(' '), b.dataset.g === undefined ? undefined : +b.dataset.g)));
    const more = el.querySelector('#lvmore'); if (more) more.onclick = () => { st.shown += 200; again(); };
    const bk = el.querySelector('#lvback'); if (bk) bk.onclick = () => history.back();
    el.querySelectorAll('.case[data-i]').forEach((c) => (c.onclick = () => detail(rows[+c.dataset.i])));
    const fb = el.querySelector('#lvfbtn'); if (fb) fb.onclick = () => { st.showF = !st.showF; again(); };
    const db = el.querySelector('#lvdbtn'); if (db) db.onclick = () => { st.showD = !st.showD; again(); };
    if (opts.bind) opts.bind(el, rows, again);
  }
  async function viewCases(kind) {
    const el = $('view'); await atrRefresh();
    if (kind === 'unbilled') return listPage(el, 'tab-unbilled', 'unbilled', 'Unbilled Cases', (await getRows('unbilled')).filter((r) => !S.div || r.d === S.div));
    if (kind === 'defective') return listPage(el, 'tab-defective', 'defective', 'Defective Bills', (await getRows('issues')).filter((r) => +r.isd && (!S.div || r.d === S.div)));
    return listPage(el, 'tab-mastererr', 'mastererr', 'Master Data Errors (wrong bill cycle / no meter serial)', (await getRows('mastererr')).filter((r) => !S.div || r.d === S.div));
  }
  function drillTitle(sp) {
    const names = { rcw: 'RDF / CDF bills', pdgone: 'Dropped (likely PD / closed)', cleared: 'Unbilled cases cleared', atrdone: 'Billed / corrected after ATR', repeat: 'Repeat cases', billed: 'Billed', unbilled: 'Unbilled', defective: 'Defective bills', provbilled: 'PROV billed', provunb: 'PROV billed + Unbilled', notfed: 'Smart meter not fed', smarterr: 'Smart meter not billed' };
    return [names[sp.st], sp.val, sp.mt, sp.base, sp.inf ? 'Inflated' : '', sp.cat, sp.firm, sp.lb, sp.seg === 'OTH' ? 'Smart & others' : sp.seg, sp.dto ? 'other defects' : '', sp.xcat ? 'excluding LMV-5' : '', sp.agent ? `MR ${sp.agent}${mrName(sp.agent) ? ' ' + mrName(sp.agent) : ''}` : '', sp.dt, sp.clerk ? 'Clerk ' + sp.clerk : '', sp.je ? 'JE ' + sp.je : '', sp.age, sp.err, sp.mob ? (MOB.find((m) => m[0] === sp.mob) || [])[1] : '', sp.rcs || '', sp.jeok ? 'JE found meter OK' : '', sp.mrrep ? 'MR report given' : '', sp.top ? 'top ' + sp.top + ' priority' : '', sp.nw ? 'new since last report' : '', sp.atr === 'none' ? 'ATR not given' : sp.atr === 'given' ? 'ATR given' : '', sp.old ? sp.old + '+ days old' : '', sp.atrv ? 'ATR ' + sp.atrv : '', sp.now, sp.run ? sp.run + ' months running' : '', sp.bd && sp.bd !== '-' ? 'billed on ' + ddmmyyyy(sp.bd) : '', S.div].filter(Boolean).join(' · ');
  }
  function openDrill(sp) { S.drill = sp; S.back = S.tab === 'list' ? S.back : S.tab; LV.drill = null; if (location.hash === '#list') { S.tab = 'list'; render(); } else location.hash = 'list'; }
  async function viewDrill() {
    const sp = S.drill; if (!sp) { location.hash = 'dash'; return; }
    await atrRefresh();
    const rows = await drillRows(sp);
    const kind = sp.st;
    listPage($('view'), 'drill', kind, drillTitle(sp), rows, { back: true, label: drillTitle(sp).replace(/ · /g, ' '), fmt: kind === 'billed' && (['IDF', 'RDF', 'CDF'].includes(sp.base) || sp.agent) ? 1 : sp.top ? 3 : 0, keep: !!sp.top });
  }
  let DET = null;
  // ATR entry for an unbilled case or a defective bill
  function atrBox(r) {
    const isCase = r.mo !== undefined || r.isd !== undefined || r.now || r._kind; if (!isCase || r.res || r.ats) return '';
    const kind = akOf(r); const x = atrOf(r); const opts = (kind === 'unbilled' ? MRD.atrU : MRD.atrD) || [];
    const cur = x ? `<div class="good" style="margin-bottom:8px">ATR: <b>${esc(x.atr)}</b>${x.rem ? ' — ' + esc(x.rem) : ''}<br><span class="muted">by ${esc(x.by || '—')} on ${ddmmyyyy(String(x.ts).slice(0, 10))}</span>${x.ph ? `<div style="margin-top:6px"><button class="btn sm" onclick="BWT.photo('${esc(x.ph)}', this)">📷 View ATR photo</button></div>` : ''}</div>` : '';
    if (!MRD.atr) return `<div class="card dl" style="margin-top:12px">${cur}<span class="muted">ATR entry from the phone is not switched on yet.</span></div>`;
    return `<div class="card dl" style="margin-top:12px"><b>${x ? 'Update ATR' : 'Give ATR'}</b> <span class="muted">(${kind === 'unbilled' ? 'unbilled case' : 'defective bill'})</span>${cur ? '<div style="margin-top:6px">' + cur + '</div>' : ''}
      <select id="atrsel" style="margin-top:8px;width:100%"><option value="">Choose ATR…</option>${opts.map((o) => `<option ${x && x.atr === o ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select>
      <input id="atrrem" placeholder="Remark (optional)" maxlength="200" style="margin-top:8px;width:100%" value="${x ? esc(x.rem || '') : ''}">
      ${r.ty === 'Smart' ? '' : `<label class="phl"><input type="file" id="atrph" accept="image/*" capture="environment" onchange="BWT.picked(this)"><span id="atrphl">📷 Take / attach ATR photo (optional)</span></label>`}
      <button class="btn primary block" id="atrgo" style="margin-top:8px" onclick="BWT.saveAtr()">Save ATR${ME.name ? ' as ' + esc(ME.name) : ''}</button></div>`;
  }
  const SIMPLE = () => !!USER && ['mr', 'sup'].includes(USER.role);
  const LITE = () => !!USER && ['je', 'tg2'].includes(USER.role); // JE / TG2: the same short card, office details folded under "More details"
  function simpleHead(r) {
    const st = FIND.stat && FIND.stat.get(r.a);
    let tag = '';
    if (isRC(r)) tag = `<span class="tag red">${r._carry ? MON3(r._carry) + ' · ' : ''}${rcDefs(r).join(' / ')} bill</span>`;
    else if (r._ub) tag = `<span class="tag amber">${r._carry ? MON3(r._carry) + ' · ' : ''}${r._ub === 'PROV' ? 'PROV billed' : 'Unbilled'}${ubMo(r) !== '' && ubMo(r) != null ? ' · ' + esc(ubMo(r)) + ' months' : ''}</span>`;
    else if (st) tag = `<span class="tag ${st.t === 'd' ? 'red' : 'amber'}">${esc(st.lbl)}</span>`;
    const mine = ['umr', 'dmr', 'ujr', 'dsite'].map((k) => atrOk(r, k)).filter((x) => x && USER && (x.uid ? x.uid === USER.key : nameKey(x.by) === nameKey(USER.name))).sort((p, q) => String(q.ts).localeCompare(String(p.ts)))[0];
    const kv = (k, v, cls = '') => (v === undefined || v === null || v === '' ? '' : `<div><div class="cc-k">${k}</div><div class="cc-v ${cls}">${v}</div></div>`);
    return `<div class="ccard"><div class="cc-hd"><div class="grow"><div class="cc-n notr">${esc(r.n || '—')}</div><div class="cc-a"><span class="notr">A/c ${esc(r.a)}</span>${r.t ? ` <span class="cc-cat notr">${esc(r.t)}</span>` : ''}</div></div>${r.l !== '' && r.l != null ? `<div class="cc-ld"><b class="notr">${esc(r.l)}</b><span>kW</span></div>` : ''}<button class="cc-x" onclick="BWT.close()" aria-label="Close">✕</button></div>
      <div class="cc-b"><div class="cc-g">${kv('Meter no.', `<span class="notr">${esc(r.sn || '—')}</span>`, 'cc-mt')}${kv('Mobile', r.m ? `<a class="notr" href="tel:${esc(r.m)}">${esc(r.m)}</a>` : '')}</div>
      ${r.ad ? `<div class="cc-k" style="margin-top:10px">Address</div><div class="cc-v notr">${esc(r.ad)}</div>` : ''}
      <div class="cc-g" style="margin-top:10px">${LITE() ? kv('Last bill', r.bb ? `<span class="notr">${r.bd ? esc(ddmmyyyy(String(r.bd).slice(0, 10))) + ' · ' : ''}${esc(r.bb)}${r.u !== undefined && r.u !== '' ? ' · ' + N(r.u) + ' u' : ''}</span>` : r.lb ? `<span class="notr">${esc(r.lb)}</span>` : '') : ''}${kv('Substation', `<span class="notr">${esc(cleanNet(r.s) || '')}</span>`)}${LITE() ? '' : kv('Feeder', r.f ? `<span class="notr">${esc(cleanNet(r.f))}</span>` : '')}</div>
      <div class="row" style="margin-top:10px;gap:6px">${tag}${ntTag(r)}${(() => { if (!isRC(r)) return ''; /* unbilled: shown in its own box below */ const c = billOf(r); const p = rcRep(r); return c && /Need recheck|Site report required/.test(c.atr) && newer(c, p) ? `<span class="tag red">Clerk asks recheck${c.rem ? ': ' + esc(c.rem) : ''}</span>` : ''; })()}${mine ? `<span class="tag green">Your report: ${esc(mine.atr)} · ${esc(ddmmyyyy(String(mine.ts).slice(0, 10)))}</span>` : ''}</div></div></div>`;
  }
  function detail(r) {
    DET = r; // set first: report boxes use it for the WhatsApp message
    const mapQ = encodeURIComponent(String(r.ad || '').replace(/\s+IND$/, ''));
    const row = (k, v) => (v === undefined || v === null || v === '' ? '' : `<div class="k">${k}</div><div>${v}</div>`);
    $('sheetIn').innerHTML = `<div class="row"><div class="grow"><div class="muted" style="font-family:monospace">${esc(r.a)}</div><h2 style="margin:2px 0">${esc(r.n)}</h2></div><button class="btn sm" onclick="BWT.close()">✕</button></div>
      ${r.ad ? `<div class="muted" style="margin-bottom:10px">${esc(r.ad)}</div>` : ''}
      <div class="row" style="margin-bottom:10px">${r.m ? `<a class="btn sm" href="tel:${esc(r.m)}">📞 ${esc(r.m)}</a>` : ''}${r.ad ? `<a class="btn sm" target="_blank" href="https://www.google.com/maps/search/?api=1&query=${mapQ}">🗺 Map</a>` : ''}${TABS.some((t) => t[0] === 'search') ? `<button class="btn sm" onclick="BWT.searchAcct('${esc(r.a)}')">Full details</button>` : ''}</div>
      <div class="kv">${row('Division', esc(r.d))}${row('Substation', esc(r.s))}${row('Feeder', esc(r.f))}${row('Category / load', `${esc(r.t)} · ${esc(r.l)} KW`)}${row('Meter', `${esc(r.sn || '—')}${r.ty ? ' (' + esc(r.ty) + ')' : ''}`)}
      ${row('Bill', r.bb ? `${esc(r.bb)}${r.bd ? ' · ' + esc(r.bd) : ''}${r.u !== undefined ? ' · ' + N(r.u, 2) + ' units' : ''}${r.ap !== undefined ? ' · ₹' + N(r.ap, 2) : ''}` : '')}${row('Read remark', esc(r.rr))}${row('Defect', esc(r.df))}${row('Months unbilled', r.mo)}${row('Last bill', esc(r.lb))}
      ${row('Last payment', r.lpd ? `${esc(r.lpd)} · ₹${N(r.lpa)}` : '')}${row('Outstanding', r.o !== undefined && r.o !== '' ? '₹' + N(r.o) : '')}${row('MRI agency ATR', esc(r.mri))}${row('Smart reason', esc(r.rs))}${row('Reason detail', esc(r.rsd))}${row('WFM smart meter', r.wt ? esc(`${r.sn} · ${r.wt} · installed ${r.idt || '—'}${r.dy !== '' && r.dy != null ? ` (${r.dy} days)` : ''}${r.rem ? ` · removed ${r.rem}` : ''}`) : '')}${row('CC&B status', esc(r.bst))}${row('Bill cycle', r.cy ? `${esc(r.cy)}${r.ex && +r.wc ? ` <span class="bad">should be ${esc(r.ex)}</span>` : ''}` : '')}${row('Error', esc(r.er))}
      ${row('Meter reader', r.mrn ? `${esc(r.mrn)} ${r.mrm ? '· ' + esc(r.mrm) : ''}` : esc(r.ag))}${row('Clerk', esc(r.cl))}${row('Installed', esc(r.idt))}${row('Meter in CC&B', esc(r.old))}${row('Firm', esc(r.fm))}${row('Book no.', esc(r.bk))}${row('History', esc(r.hist))}</div>${r._find ? findBoxes(r) : isRC(r) ? rcBoxes(r) : S.tab === 'cmake' && isUnb(r) ? `<div class="row" style="margin-top:12px;gap:6px"><span class="tag amber">${ubTag(r)}</span>${ntTag(r)}</div><div class="rep2">${ubView(umrOf(r), 'Meter reader report', false)}${ubView(ujrOf(r), 'JE / TG2 report', true)}</div>` + clerkUbBox(r) : (S.tab === 'ub' || S.tab === 'jhome' || S.tab === 'kw59' || S.tab === 'kw59s' || S.tab === 'mract') && isUnb(r) ? ubBoxes(r) : (isUnb(r) && (umrOf(r) || ujrOf(r)) ? `<div class="rep2" style="margin-top:12px">${ubView(umrOf(r), 'Meter reader report', false)}${ubView(ujrOf(r), 'JE / TG2 report', true)}</div>` : '') + atrBox(r)}`;
    DET = r;
    if (SIMPLE() || LITE()) {
      // meter readers / supervisors (and JE / TG2): short card, no office fields, no empty "not filled yet" boxes
      const box = $('sheetIn'); const tmp = document.createElement('div'); tmp.innerHTML = box.innerHTML;
      const kids = [...tmp.children]; const kvAt = kids.findIndex((el) => el.classList.contains('kv'));
      const keep = kids.slice(kvAt + 1); // drop the long header, address line, buttons and the detail grid
      box.innerHTML = simpleHead(r);
      if (LITE() && kvAt >= 0) { // office details: folded, open on tap
        const d = document.createElement('details'); d.className = 'ccmore'; d.style.cssText = 'margin:0 0 10px';
        d.innerHTML = '<summary style="color:#1F6FD1;font-size:13px;cursor:pointer;padding:4px 2px">More details ▸</summary>'; const kvEl = kids[kvAt]; kvEl.style.marginTop = '6px'; d.appendChild(kvEl); box.appendChild(d);
      }
      keep.forEach((el) => box.appendChild(el));
      box.querySelectorAll('.rcbox').forEach((b) => { if (/Not filled yet|No clerk ATR yet|Not in any list yet|^\s*This month/.test(b.textContent)) b.remove(); });
      box.querySelectorAll('.rep2').forEach((b) => { if (!b.children.length) b.remove(); });
      box.querySelectorAll('.row').forEach((b) => { if (b.querySelector('.tag') && !b.closest('.ccard') && !b.closest('.card') && !b.closest('.rcbox')) b.remove(); });
      if (LITE()) box.querySelectorAll('.rep2 > .rcbox').forEach((b) => { // each report on one line: tap to open the full report
        if (b.querySelector('input, select, textarea, button')) return;
        const t = (b.querySelector('b') || {}).textContent || 'Report'; const why = (b.querySelector('.kv .tag') || {}).textContent || '';
        const d = document.createElement('details'); d.className = 'rcbox'; d.style.cssText = 'padding:8px 10px';
        d.innerHTML = `<summary style="cursor:pointer;font-size:13px"><b>${esc(t)}</b>${why ? ': ' + esc(why) : ''} <span style="color:#1F6FD1;float:right">View ›</span></summary>`;
        b.classList.remove('rcbox'); b.style.cssText = 'margin-top:8px'; b.parentNode.insertBefore(d, b); d.appendChild(b);
      });
      trNode(box);
    }
    $('sheet').classList.add('open');
  }
  $('sheet').onclick = (e) => { if (e.target === $('sheet')) $('sheet').classList.remove('open'); };

  // ------------------------------------------------------------ search
  async function viewSearch() {
    $('view').innerHTML = `<h2>Search a consumer</h2><div class="row" style="margin-bottom:10px"><input type="search" id="sq" class="grow" inputmode="numeric" placeholder="10-digit account number or mobile number" value="${esc(S.sq || '')}"><button class="btn primary" id="sgo">Search</button></div><div id="sres"></div>`;
    const go = () => { S.sq = $('sq').value.replace(/\D/g, ''); doSearch(S.sq); };
    $('sgo').onclick = go; $('sq').onkeydown = (e) => { if (e.key === 'Enter') go(); };
    if (S.sq) doSearch(S.sq);
  }
  async function findAcct(a) {
    a = a.replace(/^0+/, '');
    const t = await load('search/a' + String(+a.slice(-2) % 100).padStart(2, '0'));
    const i = t.rows.findIndex((r) => r[0] === a);
    return i < 0 ? null : Object.fromEntries(t.cols.map((c, j) => [c, t.rows[i][j]]));
  }
  async function doSearch(q) {
    const out = $('sres'); if (!q) return;
    out.innerHTML = '<div class="spinner"></div>';
    let accts = [];
    if (q.length === 10) { const p = await load('search/m' + q.slice(-2)); accts = p[q] || []; }
    const direct = await findAcct(q); const recs = [];
    if (direct) recs.push(direct);
    for (const a of accts) if (!recs.some((r) => r.a === a)) { const r = await findAcct(a); if (r) recs.push(r); }
    out.innerHTML = recs.map((r) => `<div class="card"><div class="muted" style="font-family:monospace">${esc(r.a)} · ${esc(r.d)}</div><h2 style="margin:2px 0 4px">${esc(r.n)}</h2><div class="muted">${esc(r.ad)}</div>
      <div class="row" style="margin:10px 0">${r.m ? `<a class="btn sm" href="tel:${esc(r.m)}">📞 ${esc(r.m)}</a>` : ''}</div>
      <div class="kv">
        <div class="k">Status</div><div>${esc(r.st || '—')}${r.td ? ' · TD ' + esc(r.td) : ''}</div>
        <div class="k">Substation / feeder</div><div>${esc(r.s)} · ${esc(r.f || '—')}</div>
        <div class="k">Category / load</div><div>${esc(r.c)} · ${esc(r.l)} KW · book ${esc(r.bk || '—')}</div>
        <div class="k">Meter</div><div>${esc(r.sn || '—')} (${esc(r.ty || '—')}) · cycle ${esc(r.cy || '—')}</div>
        <div class="k">This month</div><div>${r.nb ? `<b>Billed ${esc(r.nb)}</b> on ${esc(r.nbd)} · ${N(r.nu, 2)} units · ₹${N(r.nap, 2)} payable · remark ${esc(r.nrr || '—')}` : r.ub !== '' ? `<b class="bad">Unbilled</b> (${esc(r.ub)} month(s) since last bill)` : 'Not in today\'s billed/unbilled reports'}</div>
        <div class="k">Master (${esc(REP.masterMonth || 'last month')})</div><div>last bill ${esc(r.lb || '—')} · ${esc(r.bb || '—')} · ${N(r.u)} units · CA ₹${N(r.ca, 2)}</div>
        <div class="k">Payment</div><div>₹${N(r.pa)} on ${esc(r.pd || '—')}</div>
        <div class="k">Outstanding</div><div><b>₹${N(r.o)}</b></div>
      </div></div>`).join('') || '<div class="empty">No consumer found. Check the account / mobile number.</div>';
  }

  // ------------------------------------------------------------ public
  window.BWT = {
    saveAnom,
    async supVerify() {
      const r = DET; if (!r) return; try { await atrSave(r.a, 'svf', 'Verified', '', '', {}); toast('Verified'); $('sheet').classList.remove('open'); const y = window.scrollY; render(); setTimeout(() => window.scrollTo(0, y), 300); } catch (e) { toast('Not saved: ' + e.message, 8000); }
    },
    async sharePic(k) {
      const x = WA[k]; if (!x) return; const r = DET || {};
      const W = 720, pad = 28; const lines = waText(x, r).split('\n').slice(0, -1); const ph = String(x.ph || '').split(',').filter(Boolean).length;
      if (ph) lines.push(ph + ' photo(s) attached in the app');
      const cv = document.createElement('canvas'); const H = 120 + lines.length * 46 + 40; cv.width = W; cv.height = H; const g = cv.getContext('2d');
      g.fillStyle = '#fff'; g.fillRect(0, 0, W, H); g.fillStyle = '#0B1F3A'; g.fillRect(0, 0, W, 86); g.fillStyle = '#F59E0B'; g.fillRect(0, 86, W, 6);
      g.fillStyle = '#fff'; g.font = 'bold 30px sans-serif'; g.fillText('EUDC Jhansi Billing App', pad, 52); g.font = '20px sans-serif'; g.fillText('Site report for correction', pad, 78);
      g.fillStyle = '#0B1F3A'; let y = 140; lines.forEach((l, i) => { g.font = (i === 0 ? 'bold ' : '') + '24px sans-serif'; let t = l; while (g.measureText(t).width > W - 2 * pad && t.length > 4) t = t.slice(0, -2); g.fillText(t, pad, y); y += 46; });
      const blob = await new Promise((res) => cv.toBlob(res, 'image/png')); const file = new File([blob], 'site-report-' + (x.a || '') + '.png', { type: 'image/png' });
      try { if (navigator.canShare && navigator.canShare({ files: [file] })) { await navigator.share({ files: [file], text: waText(x, r) }); return; } } catch (e) { if (e && e.name === 'AbortError') return; }
      const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = file.name; a.click(); toast('Picture downloaded — attach it in WhatsApp');
    },
    async saveUbill() {
      const r = DET; const atr = $('cbsel').value; const rem = $('cbrem').value.trim(); if (!r || !atr) { toast('Choose Bill made or Need recheck'); return; }
      if (atr === 'Need recheck' && !rem) { toast('Write what should be checked again'); $('cbrem').focus(); return; }
      const b = $('cbgo'); b.disabled = true; b.textContent = 'Saving…';
      try { await atrSave(r.a, 'ubill', atr, rem, '', {}); toast(atr === 'Bill made' ? 'Saved: Bill made' : 'Sent back for recheck'); $('sheet').classList.remove('open'); const y = window.scrollY; render(); setTimeout(() => window.scrollTo(0, y), 300); }
      catch (e) { toast('Not saved: ' + e.message, 8000); b.disabled = false; b.textContent = '✓ Save'; }
    },
    async saveBill() {
      const r = DET; const atr = $('bsel').value; if (!r || !atr) { toast('Choose the bill ATR first'); return; }
      const b = $('bgo'); b.disabled = true; b.textContent = 'Saving…';
      try { await atrSave(r.a, 'dbill', atr, $('brem').value.trim(), '', {}); toast('Bill ATR saved'); $('sheet').classList.remove('open'); const y = window.scrollY; render(); setTimeout(() => window.scrollTo(0, y), 300); }
      catch (e) { toast('Not saved: ' + e.message, 8000); b.disabled = false; b.textContent = '✓ Save'; }
    },
    async saveSite(kind = 'dsite') {
      const r = DET; const atr = $('ssel').value; if (!r || !atr) { toast('Choose the site finding first'); return; }
      if (r._new && !(($('nname') || {}).value || '').trim()) { toast('Type the consumer name'); $('nname').focus(); return; }
      const kwh = $('skwh').value.trim(), md = $('smd').value.trim(), exp = $('sexp') ? $('sexp').value.trim() : '', net = $('snet') ? $('snet').value.trim() : '', smn = $('ssmn') && NEWM_RE.test(atr) ? $('ssmn').value.trim() : '';
      if (NEWM_RE.test(atr) && !smn) { toast('Type the new meter no.'); $('ssmn').focus(); return; }
      if ((exp !== '' && !(+exp >= 0)) || (net !== '' && isNaN(+net))) { toast('Export / Net reading must be a number'); return; }
      if ((kind === 'umr' || kind === 'ujr' || kind === 'usr') && atr === 'METER OK' && $('skwh').value.trim() === '') { toast('Meter OK: type the current Import kWh reading'); $('skwh').focus(); return; }
      if ((kind === 'umr' || kind === 'ujr' || kind === 'usr') && atr === 'OTHER' && !$('srem').value.trim()) { toast('Write the reason in the remark'); $('srem').focus(); return; }
      if (atr.startsWith('Reading taken') && kwh === '') { toast('Type the current reading (kWh)'); $('skwh').focus(); return; }
      if ((kwh !== '' && !(+kwh >= 0)) || (md !== '' && !(+md >= 0))) { toast('Reading and MD must be numbers'); return; }
      const had = atrOk(r, kind); // updating a report that already has proof is allowed without a new photo
      if (PROOF_KINDS.includes(kind) && !MEDIA.photos.length && !MEDIA.video && !(had && (had.ph || had.vd))) { toast('Add at least one photo or video (meter / reading / site / error)'); const ph = document.getElementById('sph'); if (ph) ph.closest('label').scrollIntoView({ block: 'center' }); return; }
      const b = $('sgo'); b.disabled = true;
      try {
        let video = null;
        if (MEDIA.video) { b.textContent = 'Preparing video…'; video = { mime: MEDIA.video.blob.type || 'video/mp4', data: await blobB64(MEDIA.video.blob) }; }
        b.textContent = MEDIA.photos.length || video ? 'Uploading photos / video…' : 'Saving…';
        let remk = $('srem').value.trim(); if (SIR_ADDED && kind === 'dsite' && !/\[SIR\]/.test(remk)) remk = ('[SIR] ' + remk).trim();
        if (r._new) { const nm = ($('nname') || {}).value || '', ad = ($('naddr') || {}).value || ''; remk = `NEW SITE CASE: ${nm.trim()}${ad.trim() ? ' | ' + ad.trim() : ''}${remk ? ' | ' + remk : ''}`; }
        const j = await atrSave(r.a, kind, atr, remk, '', { photos: MEDIA.photos, video, mno: $('smno').value.trim(), kwh, md, exp, net, smn });
        const lost = (MEDIA.photos.length && !(j.photos && j.photos[0])) || (video && !j.video);
        toast(lost ? (kind === 'umr' || kind === 'ujr' ? 'Report' : 'Site report') + ' saved, but photo / video NOT stored — the office must run "authorize" in the Google script' + (j.mediaError ? ' (' + j.mediaError + ')' : '') : kind === 'umr' || kind === 'ujr' ? 'Report saved' : 'Site report saved', lost ? 9000 : 2500);
        MEDIA.photos = []; MEDIA.video = null; $('sheet').classList.remove('open'); const y = window.scrollY; render(); setTimeout(() => window.scrollTo(0, y), 300);
      } catch (e) { toast('Not saved: ' + e.message, 8000); b.disabled = false; b.textContent = '✓ Save'; }
    },
    pushLater() { try { const ls = JSON.parse(localStorage.getItem('bwt-push') || '{}'); ls.later = todayIST(); localStorage.setItem('bwt-push', JSON.stringify(ls)); } catch (e) {} const b = document.getElementById('pushbar'); if (b) b.remove(); },
    async pushOn(silent) {
      if (!pushOK()) return;
      try {
        const reg = await navigator.serviceWorker.register('sw.js'); await navigator.serviceWorker.ready;
        const perm = Notification.permission === 'granted' ? 'granted' : await Notification.requestPermission();
        if (perm !== 'granted') { if (!silent) pushBar(true); return; }
        const key = Uint8Array.from(atob(MRD.push.pub.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
        let sub = await reg.pushManager.getSubscription();
        if (sub) { const k = sub.options && sub.options.applicationServerKey; if (k && btoa(String.fromCharCode(...new Uint8Array(k))) !== btoa(String.fromCharCode(...key))) { await sub.unsubscribe(); sub = null; } }
        if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
        const r = await fetch(MRD.atr.url, { method: 'POST', headers: { 'Content-Type': 'text/plain;charset=utf-8' }, body: JSON.stringify({ action: 'psub', key: MRD.atr.key, role: ROLE, uid: USER ? USER.key : '', tok: TOK, sub: sub.endpoint }) });
        const j = await r.json(); if (!j.ok) throw new Error(j.error || 'not saved');
        await idbSet('push', { url: MRD.atr.url, key: MRD.atr.key, uid: pushMe() });
        localStorage.setItem('bwt-push', JSON.stringify({ uid: pushMe(), day: todayIST() }));
        const b = document.getElementById('pushbar'); if (b) b.remove();
        if (!silent) toast0('✅ सूचना चालू हो गई — रोज़ सुबह 8:30 बजे आएगी', 4000);
      } catch (e) { if (!silent) toast0('सूचना चालू नहीं हो पाई: ' + e.message + ' — इंटरनेट देखें, फिर दोबारा कोशिश करें', 5000); }
    },
    async pushSendNow(btn) {
      if (!confirmInline(btn)) return;
      btn.disabled = true; btn.textContent = 'Sending…';
      try { const r = await fetch(MRD.atr.url, { method: 'POST', headers: { 'Content-Type': 'text/plain;charset=utf-8' }, body: JSON.stringify({ action: 'psend', key: MRD.atr.key, role: 'admin', uid: '', tok: TOK }) }); const j = await r.json(); if (!j.ok) throw new Error(j.error || 'failed');
        const l = j.last || {}; btn.textContent = `Sent ${l.sent || 0} · failed ${l.fail || 0} · removed ${l.gone || 0}`; } catch (e) { btn.disabled = false; btn.textContent = '📣 Send now'; toast('Could not send: ' + e.message); }
    },
    camHelp(video) {
      const old = document.getElementById('camhelpov'); if (old) old.remove();
      const ov = document.createElement('div'); ov.className = 'recov notr'; ov.id = 'camhelpov';
      const step = (n, t) => `<div style="margin:8px 0"><b>${n}</b> ${t}</div>`;
      ov.innerHTML = `<div class="camhelpbox"><div class="row"><b class="grow" style="font-size:16px">${video ? '🎥 कैमरा की अनुमति नहीं मिली' : '📷 कैमरा / गैलरी नहीं खुल रहा?'}</b><button class="btn sm" id="chx">✕</button></div>
        ${video ? `<div style="margin:8px 0">नीचे बटन से फोन का कैमरा खोलकर वीडियो बनाएँ, या ऊपर 🔒 ताले पर टैप करें → अनुमतियाँ → कैमरा → <b>अनुमति दें</b></div><label class="btn primary block" style="margin:8px 0">📹 फोन का कैमरा खोलें<input type="file" accept="video/*" capture="environment" style="display:none" onchange="BWT.pickVideo(this);document.getElementById('camhelpov').remove()"></label><hr>` : ''}
        ${step('1️⃣', 'लिंक <b>Chrome</b> में खोलें (WhatsApp के अंदर नहीं)' + (INAPP ? ` — <a href="${chromeUrl()}"><b>अभी Chrome में खोलें</b></a>` : ''))}
        ${step('2️⃣', 'Chrome में ऊपर 🔒 ताले पर टैप करें → अनुमतियाँ (Permissions) → कैमरा → <b>अनुमति दें (Allow)</b>')}
        ${step('3️⃣', 'फोन की सेटिंग → ऐप्स → Chrome → अनुमतियाँ → <b>कैमरा ✅</b> और <b>फोटो / फाइल्स ✅</b>')}
        ${step('4️⃣', 'Play Store से <b>Chrome अपडेट</b> करें, फोन की मेमोरी खाली करें')}
        ${step('5️⃣', 'फिर भी न खुले: फोन के कैमरे से फोटो खींचें, फिर यहाँ <b>🖼️ गैलरी</b> से लगाएँ')}
        <button class="btn block" style="margin-top:8px" onclick="location.reload()">🔄 पेज दोबारा खोलें</button></div>`;
      document.body.appendChild(ov); ov.querySelector('#chx').onclick = () => ov.remove();
    },
    copyLink() { const u = location.origin + location.pathname; try { navigator.clipboard.writeText(u).then(() => toast0('लिंक कॉपी हो गया — Chrome में पेस्ट करें'), () => prompt('यह लिंक कॉपी करें', u)); } catch (e) { prompt('यह लिंक कॉपी करें', u); } },
    async addPhoto(inp) {
      const fs = [...(inp.files || [])]; inp.value = ''; if (!fs.length) return;
      for (const f of fs) {
        if (MEDIA.photos.length >= PH_MAX()) { toast('Up to ' + PH_MAX() + ' photos'); break; }
        try { MEDIA.photos.push(await shrinkPhoto(f)); } catch (e) { toast('That file is not a photo'); }
      }
      showThumbs();
    },
    async addSir(inp) {
      const f = inp.files && inp.files[0]; inp.value = ''; if (!f) return;
      if (!/pdf/i.test(f.type) && !/\.pdf$/i.test(f.name)) { if (MEDIA.photos.length >= PH_MAX()) { toast('Up to ' + PH_MAX() + ' photos'); return; } try { MEDIA.photos.push(await shrinkPhoto(f, 1800, 0.8)); showThumbs(); SIR_ADDED = true; } catch (e) { toast('That file is not a photo or PDF'); } return; }
      try {
        toast('Reading the PDF…', 4000);
        if (!window.pdfjsLib) await new Promise((res, rej) => { const sc = document.createElement('script'); sc.src = 'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js'; sc.onload = res; sc.onerror = () => rej(new Error('PDF reader could not load — check the internet')); document.head.appendChild(sc); });
        window.pdfjsLib.GlobalWorkerOptions.workerSrc = 'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js';
        const pdf = await window.pdfjsLib.getDocument({ data: new Uint8Array(await f.arrayBuffer()) }).promise;
        const pages = Math.min(pdf.numPages, 2);
        for (let n = 1; n <= pages; n++) {
          if (MEDIA.photos.length >= PH_MAX()) { toast('Up to ' + PH_MAX() + ' photos'); break; }
          const pg = await pdf.getPage(n); const v0 = pg.getViewport({ scale: 1 }); const k = 1800 / Math.max(v0.width, v0.height); const vp = pg.getViewport({ scale: k });
          const c = document.createElement('canvas'); c.width = Math.round(vp.width); c.height = Math.round(vp.height); const cx = c.getContext('2d'); cx.fillStyle = '#fff'; cx.fillRect(0, 0, c.width, c.height);
          await pg.render({ canvasContext: cx, viewport: vp }).promise; MEDIA.photos.push(c.toDataURL('image/jpeg', 0.8).split(',')[1]);
        }
        SIR_ADDED = true; showThumbs(); toast('Site inspection report added' + (pdf.numPages > 2 ? ' (first 2 pages)' : ''));
      } catch (e) { toast('PDF not added: ' + e.message, 7000); }
    },
    dropPhoto(i) { MEDIA.photos.splice(i, 1); showThumbs(); },
    pickVideo(inp) {
      const f = inp.files && inp.files[0]; inp.value = ''; if (!f) return;
      if (f.size > 8 * 1048576) { toast(`Video is ${(f.size / 1048576).toFixed(0)} MB — too big (max 8 MB). Record a shorter video, or use 🎥 Camera here (it makes a small file).`); return; }
      MEDIA.video = { blob: f }; showVideo();
    },
    dropVideo() { MEDIA.video = null; showVideo(); },
    // short video recorded inside the page at low quality, so it uploads on mobile data
    async recVideo() {
      const nativeCam = () => { const i = document.getElementById('svc'); if (i) i.click(); else toast('Use Gallery to attach a video'); };
      if (!navigator.mediaDevices || !window.MediaRecorder) { nativeCam(); return; }
      let stream;
      try { stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment', width: { ideal: 640 }, height: { ideal: 480 } }, audio: true }); }
      catch (e) { try { stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment', width: { ideal: 640 } } }); } catch (e2) { BWT.camHelp(true); return; } }
      const mime = ['video/mp4;codecs=avc1', 'video/webm;codecs=vp8,opus', 'video/webm', 'video/mp4'].find((m) => MediaRecorder.isTypeSupported && MediaRecorder.isTypeSupported(m)) || '';
      const ov = document.createElement('div'); ov.className = 'recov';
      ov.innerHTML = `<video autoplay muted playsinline></video><div class="row" style="justify-content:center;gap:10px;margin-top:10px"><button class="btn primary" id="rgo">● Start</button><button class="btn" id="rx">Cancel</button></div><div id="rt" class="muted" style="text-align:center;margin-top:6px">Max 20 seconds</div>`;
      document.body.appendChild(ov); ov.querySelector('video').srcObject = stream;
      const stop = () => { stream.getTracks().forEach((t) => t.stop()); ov.remove(); };
      ov.querySelector('#rx').onclick = () => { if (MEDIA.rec && MEDIA.rec.state === 'recording') { MEDIA.rec.onstop = null; MEDIA.rec.stop(); } stop(); };
      ov.querySelector('#rgo').onclick = () => {
        const btn = ov.querySelector('#rgo');
        if (MEDIA.rec && MEDIA.rec.state === 'recording') { MEDIA.rec.stop(); return; }
        const chunks = []; const t0 = Date.now();
        const rec = new MediaRecorder(stream, { ...(mime ? { mimeType: mime } : {}), videoBitsPerSecond: 700000, audioBitsPerSecond: 32000 }); MEDIA.rec = rec;
        rec.ondataavailable = (e) => { if (e.data && e.data.size) chunks.push(e.data); };
        rec.onstop = () => { clearInterval(tm); const blob = new Blob(chunks, { type: (rec.mimeType || mime || 'video/mp4').split(';')[0] }); MEDIA.video = { blob, secs: Math.round((Date.now() - t0) / 1000) }; stop(); showVideo(); };
        rec.start(1000); btn.textContent = '■ Stop';
        const tm = setInterval(() => { const sec = Math.round((Date.now() - t0) / 1000); ov.querySelector('#rt').textContent = `Recording ${sec} s / 20 s`; if (sec >= 20 && rec.state === 'recording') rec.stop(); }, 500);
      };
    },
    async media(type, id, btn) {
      btn.disabled = true; const old = btn.textContent; btn.textContent = 'Loading…';
      try {
        const r = await fetch(`${MRD.atr.url}?action=${type}&id=${encodeURIComponent(id)}&key=${encodeURIComponent(MRD.atr.key)}`); const j = await r.json(); if (!j.ok) throw new Error(j.error);
        const el = document.createElement(type === 'video' ? 'video' : 'img');
        el.src = `data:${j.mime || (type === 'video' ? 'video/mp4' : 'image/jpeg')};base64,${j.data}`; if (type === 'video') { el.controls = true; el.playsInline = true; }
        el.style.cssText = 'width:100%;border-radius:10px;margin-top:6px;display:block'; btn.closest('.rcbox').appendChild(el); btn.remove();
      } catch (e) { btn.disabled = false; btn.textContent = old; toast('Could not load it'); }
    },
    picked(inp) { const f = inp.files && inp.files[0]; $('atrphl').textContent = f ? '📷 Photo attached — tap to change' : '📷 Take / attach ATR photo (optional)'; inp.parentNode.classList.toggle('on', !!f); },
    async photo(id, btn) {
      btn.disabled = true; btn.textContent = 'Loading photo…';
      try {
        const r = await fetch(`${MRD.atr.url}?action=photo&id=${encodeURIComponent(id)}&key=${encodeURIComponent(MRD.atr.key)}`); const j = await r.json(); if (!j.ok) throw new Error(j.error);
        const im = document.createElement('img'); im.src = 'data:image/jpeg;base64,' + j.data; im.style.cssText = 'width:100%;border-radius:10px;margin-top:6px'; btn.replaceWith(im);
      } catch (e) { btn.disabled = false; btn.textContent = '📷 View ATR photo'; toast('Could not load the photo'); }
    },
    async saveAtr() {
      const r = DET; const atr = $('atrsel').value; if (!r || !atr) { toast('Choose an ATR first'); return; }
      const b = $('atrgo'); b.disabled = true; b.textContent = 'Saving…';
      try {
        const f = $('atrph') && $('atrph').files && $('atrph').files[0]; let photo = '';
        if (f) { b.textContent = 'Preparing photo…'; photo = await shrinkPhoto(f); b.textContent = 'Uploading…'; }
        const j = await atrSave(r.a, akOf(r), atr, $('atrrem').value.trim(), photo);
        toast(photo && !(j.photos && j.photos[0]) ? 'ATR saved, but the photo was NOT stored — the office has to update the Google script' : photo ? 'ATR and photo saved' : 'ATR saved');
        $('sheet').classList.remove('open'); const y = window.scrollY; render(); setTimeout(() => window.scrollTo(0, y), 300);
      } catch (e) { toast('Not saved: ' + e.message, 8000); b.disabled = false; b.textContent = 'Save ATR'; }
    },
    close() { $('sheet').classList.remove('open'); },
    searchAcct(a) { $('sheet').classList.remove('open'); S.sq = a; location.hash = 'search'; if (S.tab === 'search') render(); },
    lang() { LANG = LANG === 'hi' ? 'en' : 'hi'; try { localStorage.setItem('bwt-lang', LANG); } catch (e) { /* private mode */ } $('sheet').classList.remove('open'); if (KEYS) { tabs(); render(); } else loginView(); },
    netbox() { const b = $('netbox'); if (b) { b.hidden = !b.hidden; } },
    newm(v) { const b = $('smnbox'); if (!b) return; b.hidden = !NEWM_RE.test(v || ''); const l = $('smnlbl'); if (l) l.textContent = /SMART/i.test(v || '') ? 'Smart meter no. (new meter on site)' : 'New meter no. (installed on site)'; },
    ftype(a, t) { FIND.type[a] = t; if (DET) detail(DET); },
    chpin() {
      const d = document.createElement('div'); d.className = 'pinov';
      d.innerHTML = `<div class="card login"><h2>Change PIN</h2><p class="muted">${esc(USER.name)}</p>
        <label class="muted">Old PIN</label><input type="password" id="op" inputmode="numeric" autocomplete="current-password">
        <label class="muted">New PIN (4 to 8 digits)</label><input type="password" id="np1" inputmode="numeric" maxlength="8" autocomplete="new-password">
        <label class="muted">New PIN again</label><input type="password" id="np2" inputmode="numeric" maxlength="8" autocomplete="new-password">
        <div id="pmsg" class="muted" style="margin-top:8px"></div>
        <div class="row" style="margin-top:10px;gap:8px"><button class="btn grow" id="pcx">Cancel</button><button class="btn primary grow" id="pok">Change PIN</button></div></div>`;
      document.body.appendChild(d);
      const msg = (t, bad) => { const m = d.querySelector('#pmsg'); m.textContent = t; m.className = bad ? 'bad' : 'muted'; };
      d.querySelector('#pcx').onclick = () => d.remove();
      d.querySelector('#pok').onclick = async () => {
        const op = d.querySelector('#op').value.trim(), n1 = d.querySelector('#np1').value.trim(), n2 = d.querySelector('#np2').value.trim();
        if (!op) return msg('Type your old PIN', 1);
        if (!/^\d{4,8}$/.test(n1)) return msg('New PIN must be 4 to 8 digits', 1);
        if (n1 !== n2) return msg('The two new PINs are not the same', 1);
        msg('Changing…');
        try {
          const r = await fetch(META.loginUrl, { method: 'POST', headers: { 'Content-Type': 'text/plain;charset=utf-8' }, body: JSON.stringify({ action: 'changepin', uid: USER.key, pin: op, npin: n1 }) });
          const j = JSON.parse(await r.text());
          if (!j.ok) return msg(j.error || 'Could not change the PIN', 1);
          d.querySelector('.card').innerHTML = '<h2>PIN changed ✓</h2><p>Use the new PIN next time you log in.</p><button class="btn primary block" id="pdone">OK</button>';
          d.querySelector('#pdone').onclick = () => d.remove();
        } catch (e) { msg('Cannot reach the login service — check the internet and try again.', 1); }
      };
    },
    async lock() { await idbDel('login'); KEYS = null; ROLE = ''; USER = null; TOK = ''; Object.keys(MEM).forEach((k) => delete MEM[k]); location.hash = ''; loginView(); },
  };
  start();
})();
