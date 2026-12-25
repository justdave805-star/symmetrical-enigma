const C = window.CONFIG;
const sb = supabase.createClient(C.supabaseUrl, C.supabaseKey);
const app = document.getElementById('app');
const LIMIT = { free: 5, lite: 25, exclusive: Infinity };
let user, profile, flash, newKey, recovering = false;

// Every value from the database or a certificate goes through esc()
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
const $ = s => app.querySelector(s);
const date = v => v ? new Date(v).toLocaleDateString(undefined, { dateStyle: 'medium' }) : '–';
const say = (text, err) => { flash = { text, err }; };
const flashHtml = () => { const f = flash; flash = null; return f ? `<div class="msg ${f.err ? 'err' : ''}">${esc(f.text)}</div>` : ''; };
const must = ({ data, error }) => { if (error) throw error; return data; };
function onSubmit(sel, fn) {
  const form = $(sel);
  if (!form) return;
  form.onsubmit = async e => {
    e.preventDefault();
    const b = form.querySelector('button');
    b.disabled = true;
    try { await fn(new FormData(form)); }
    catch (err) { say(err.message, true); await render(); }
    finally { b.disabled = false; }
  };
}
function onClick(sel, fn) {
  app.querySelectorAll(sel).forEach(el => el.onclick = async () => {
    el.disabled = true;
    try { await fn(el); }
    catch (err) { say(err.message, true); await render(); }
    finally { el.disabled = false; }
  });
}
const field = (label, name, type, hint, extra = 'required') =>
  `<label for="${name}">${label}</label><input id="${name}" name="${name}" type="${type}" placeholder="${hint}" ${extra}>`;

function authPage(view) {
  const forms = {
    signin: ['Sign in to your account', field('Email','email','email','example@company.com') + field('Password','password','password','Enter password'), 'Sign in',
      '<p><a href="#forgot">Forgot your password?</a></p><p>Not registered? <a href="#signup">Create an account</a></p>'],
    signup: ['Create an account', field('First name','first_name','text','Enter first name') + field('Last name','last_name','text','Enter last name') +
      field('Company','company','text','Enter company','') + field('Email','email','email','example@company.com') +
      field('Password','password','password','Enter at least 8 characters','required minlength="8"'), 'Sign up',
      '<p>Already a member? <a href="#signin">Sign in</a></p>'],
    forgot: ['Reset your password', field('Email','email','email','example@company.com'), 'Send reset link', '<p><a href="#signin">Back to sign in</a></p>'],
    reset: ['Choose a new password', field('New password','password','password','Enter at least 8 characters','required minlength="8"'), 'Save password', '']
  };
  const [title, body, button, foot] = forms[view] || forms.signin;
  app.innerHTML = `<div class="auth"><h1><span class="lock">🔒</span> ${esc(C.appName)}</h1>${flashHtml()}<form class="card"><h2>${title}</h2>${body}<button class="primary">${button}</button>${foot}</form></div>`;
  onSubmit('form', async f => {
    const email = f.get('email'), password = f.get('password');
    const redirect = location.origin + location.pathname;
    if (view === 'signup') {
      const { email: _e, password: _p, ...meta } = Object.fromEntries(f);
      const d = must(await sb.auth.signUp({ email, password, options: { data: meta, emailRedirectTo: redirect } }));
      if (!d.session) { say('A confirmation link has been sent to your email. Open it to activate your account.'); location.hash = 'signin'; }
    } else if (view === 'forgot') {
      must(await sb.auth.resetPasswordForEmail(email, { redirectTo: redirect }));
      say('If that account exists, a reset link is on its way.'); await render();
    } else if (view === 'reset') {
      must(await sb.auth.updateUser({ password }));
      recovering = false; say('Password updated.'); location.hash = 'domains'; await render();
    } else {
      must(await sb.auth.signInWithPassword({ email, password }));
      say('Signed in successfully.'); location.hash = 'domains';
    }
  });
}

async function runChecks(ids) {
  const { data } = await sb.auth.getSession();
  for (let i = 0; i < ids.length; i += 8) {
    const r = await fetch('/api/check', { method: 'POST',
      headers: { Authorization: 'Bearer ' + data.session.access_token, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: ids.slice(i, i + 8) }) });
    if (!r.ok) throw new Error('The check service is unavailable. Try again shortly.');
  }
}

const pages = {
  async domains() {
    const rows = must(await sb.from('domains').select('*').order('created_at'));
    const table = rows.length ? `
      <div class="row"><input id="q" placeholder="Domain search"><button class="plain" id="csv">Export all</button>
      <button class="plain" id="all">Check all certificates</button><a class="btn primary" href="#add">+ Add domain</a></div>
      <div class="scroll"><table><thead><tr><th>Status</th><th>Domain</th><th>Issuer</th><th>SSL expires</th><th>Domain expires</th><th>Last checked</th><th>Hostname</th><th>Action</th></tr></thead><tbody>
      ${rows.map(d => `<tr data-host="${esc(d.host)}"><td><span class="badge ${esc(d.status)}" title="${esc(d.error)}">${esc(d.status)}</span></td>
        <td>${esc(d.host)}</td><td>${esc(d.issuer || '–')}</td><td>${date(d.ssl_expires)}</td><td>${date(d.domain_expires)}</td>
        <td>${d.last_checked ? esc(new Date(d.last_checked).toLocaleString()) : '–'}</td><td>${d.hostname_ok == null ? '–' : d.hostname_ok ? 'Match' : 'Mismatch'}</td>
        <td><button class="plain check1" data-id="${d.id}" aria-label="Check ${esc(d.host)}">↻</button> <button class="plain del" data-id="${d.id}" data-host="${esc(d.host)}" aria-label="Delete ${esc(d.host)}">🗑</button></td></tr>`).join('')}
      </tbody></table></div>` :
      `<div class="empty"><p><b>You aren't tracking any domains yet</b></p><p>Add your first domain to track its status and expiry dates.</p><a class="btn" href="#add">+ Add Domain</a></div>`;
    return [`<h1>Tracked Domains</h1><p class="sub">Certificates that are being monitored</p><div class="card">${table}</div>`, () => {
      if (!rows.length) return;
      $('#q').oninput = e => app.querySelectorAll('tbody tr').forEach(tr => tr.hidden = !tr.dataset.host.includes(e.target.value.toLowerCase()));
      onClick('#all', async () => { await runChecks(rows.map(r => r.id)); say('All certificates checked.'); await render(); });
      onClick('.check1', async el => { await runChecks([el.dataset.id]); say('Check complete. A domain can be rechecked once a minute.'); await render(); });
      onClick('.del', async el => {
        if (!confirm(`Stop tracking ${el.dataset.host}?`)) return;
        must(await sb.from('domains').delete().eq('id', el.dataset.id)); await render();
      });
      $('#csv').onclick = () => {
        const cols = ['host','status','issuer','ssl_expires','domain_expires','last_checked'];
        const cell = v => '"' + String(v ?? '').replace(/^[=+\-@]/, "'$&").replace(/"/g, '""') + '"';
        const a = document.createElement('a');
        a.href = URL.createObjectURL(new Blob([[cols.join(','), ...rows.map(r => cols.map(c => cell(r[c])).join(','))].join('\n')], { type: 'text/csv' }));
        a.download = 'domains.csv'; a.click();
      };
    }];
  },

  async add() {
    const { count, error } = await sb.from('domains').select('id', { count: 'exact', head: true });
    if (error) throw error;
    const left = LIMIT[profile.plan] - count;
    return [`<h1>Add domains</h1><p class="sub">Monitor SSL certificate and domain expiry.</p>
      <form class="card"><b>Domains</b> <span class="badge">${left === Infinity ? 'Unlimited' : Math.max(left, 0) + ' left'}</span>
      <label for="list">Enter one domain per line</label><textarea id="list" name="list" rows="5" placeholder="example.com" required></textarea>
      <p><button>Add Domains</button> <a href="#plan">Need more?</a></p></form>`, () => onSubmit('form', async f => {
      const hosts = [...new Set(f.get('list').split('\n').map(s => s.trim().toLowerCase().replace(/^https?:\/\//, '').split(/[\/:?#]/)[0].replace(/\.$/, '')).filter(Boolean))];
      const bad = hosts.filter(h => !/^([a-z0-9-]+\.)+[a-z0-9-]*[a-z][a-z0-9-]*$/.test(h));
      if (bad.length) throw new Error('Not a valid domain: ' + bad.join(', '));
      const added = [], problems = [];
      for (const host of hosts) {
        const { data, error } = await sb.from('domains').insert({ host }).select('id').single();
        if (data) added.push(data.id);
        else problems.push(error.code === '23505' ? `${host} is already tracked` : error.message);
      }
      try { await runChecks(added); } catch (e) { problems.push(e.message); }
      say([added.length ? `Now tracking ${added.length} domain(s).` : '', ...new Set(problems)].join(' ').trim(), !!problems.length);
      location.hash = 'domains';
    })];
  },

  async notifications() {
    const days = [1, 3, 7, 14, 21, 30, 60];
    const box = (name, on, text, value = 'on') => `<label class="check"><input type="checkbox" name="${name}" value="${value}" ${on ? 'checked' : ''}>${text}</label>`;
    return [`<h1>Notifications</h1><p class="sub">Choose which alerts you receive</p><form class="card">
      ${box('email_alerts', profile.email_alerts, 'Email notifications enabled')}
      <p class="sub">Alerts go to <b>${esc(profile.email)}</b></p><b>Alert me before expiry</b>
      ${days.map(d => box('t', profile.thresholds.includes(d), `${d} day${d > 1 ? 's' : ''} before expiration`, d)).join('')}
      ${box('change_alerts', profile.change_alerts, 'Alert me when a certificate changes')}
      <p><button>Save</button></p></form>`, () => onSubmit('form', async f => {
      must(await sb.from('profiles').update({ email_alerts: f.has('email_alerts'), change_alerts: f.has('change_alerts'), thresholds: f.getAll('t').map(Number) }).eq('id', user.id));
      say('Notification settings saved.'); await render();
    })];
  },

  async api() {
    const keys = must(await sb.from('api_keys').select('id,name,prefix,created_at,last_used').order('created_at'));
    const shown = newKey; newKey = null;
    const base = location.origin + '/api/v1';
    return [`<h1>API</h1><p class="sub">Connect your own platforms</p>
      ${shown ? `<div class="card"><b>Your new API key</b><p>Copy it now. It will not be shown again.</p><pre>${esc(shown)}</pre></div>` : ''}
      <form class="card">${field('Key name','name','text','e.g. My billing platform','required maxlength="60"')}<p><button>Create key</button></p></form>
      <div class="card"><b>How to call it</b><pre># Add (if new) and check a domain
curl -X POST ${esc(base)}/domains \\
  -H "Authorization: Bearer YOUR_KEY" \\
  -d '{"domain":"example.com"}'

# List tracked domains
curl ${esc(base)}/domains -H "Authorization: Bearer YOUR_KEY"

# Stop tracking
curl -X DELETE "${esc(base)}/domains?domain=example.com" \\
  -H "Authorization: Bearer YOUR_KEY"</pre></div>
      ${keys.length ? `<div class="card scroll"><b>Existing keys</b><table><tr><th>Name</th><th>Key</th><th>Created</th><th>Last used</th><th></th></tr>
      ${keys.map(k => `<tr><td>${esc(k.name)}</td><td>${esc(k.prefix)}…</td><td>${date(k.created_at)}</td><td>${date(k.last_used)}</td><td><button class="plain del" data-id="${k.id}">Delete</button></td></tr>`).join('')}</table></div>` : ''}`, () => {
      onSubmit('form', async f => {
        const key = 'cw_' + [...crypto.getRandomValues(new Uint8Array(32))].map(b => b.toString(16).padStart(2, '0')).join('');
        const hash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(key)))].map(b => b.toString(16).padStart(2, '0')).join('');
        must(await sb.from('api_keys').insert({ name: f.get('name'), key_hash: hash, prefix: key.slice(0, 9) }));
        newKey = key; await render();
      });
      onClick('.del', async el => {
        if (!confirm('Delete this API key? Platforms using it will stop working.')) return;
        must(await sb.from('api_keys').delete().eq('id', el.dataset.id)); await render();
      });
    }];
  },

  async plan() {
    const { count } = await sb.from('domains').select('id', { count: 'exact', head: true });
    const lim = LIMIT[profile.plan];
    const plans = [['free','Free',0,'Basic SSL and domain checks, 5 domains'], ['lite','Lite',10,'25 domains'], ['exclusive','Exclusive',17,'Unlimited domains']];
    return [`<h1>Plan and Billing</h1><p class="sub">Your plan and usage</p>
      <div class="card">You are on the <b>${esc(profile.plan)}</b> plan.${profile.plan !== 'free' && profile.plan_expires_at ? ` Paid until ${date(profile.plan_expires_at)}.` : ''}<p>${count} of ${lim === Infinity ? 'unlimited' : lim} domains</p>
      <div class="bar"><i style="width:${lim === Infinity ? 0 : Math.min(100, count / lim * 100)}%"></i></div></div>
      <p class="sub">Pay on Selar using <b>${esc(profile.email)}</b> so your plan activates. Each payment covers 31 days.</p>
      <div class="plans">${plans.map(([id, name, price, text]) => `<div class="card"><h3>${name}</h3><div class="price">$${price}</div><p class="sub">per month</p><p>${text}<br>Email alerts and API access</p>
      ${id === profile.plan ? '<button class="plain" disabled>Current plan</button> ' : ''}${id === 'free' ? '' :
        /^https:\/\//.test(C.payLinks[id]) ? `<a class="btn primary" href="${esc(C.payLinks[id])}">${id === profile.plan ? 'Renew' : 'Upgrade'}</a>` : '<button disabled>Payments coming soon</button>'}</div>`).join('')}</div>`, () => {}];
  }
};

async function render() {
  const view = location.hash.slice(1);
  const { data: { session } } = await sb.auth.getSession();
  if (recovering) return authPage('reset');
  if (!session) return authPage(view);
  user = session.user;
  try {
    profile = must(await sb.from('profiles').select('*').eq('id', user.id).single());
    if (profile.plan_expires_at && new Date(profile.plan_expires_at) < new Date()) profile = { ...profile, plan: 'free' };
    const page = Object.hasOwn(pages, view) ? view : 'domains';
    const [body, bind] = await pages[page]();
    const link = (id, text) => `<a href="#${id}" class="${page === id ? 'on' : ''}">${text}</a>`;
    app.innerHTML = `<header><button class="menu" aria-label="Menu">☰</button><b><span class="lock">🔒</span> ${esc(C.appName)}</b><span>${esc(profile.first_name || profile.email)}</span><button id="out">Sign out</button></header>
      <div class="shell"><nav><div class="org"><b>${esc(profile.company || 'My workspace')}</b>${esc(profile.plan)} plan</div>
      ${link('domains','Domains')}${link('notifications','Notifications')}${link('api','API')}${link('plan','Plan and Billing')}</nav>
      <main>${flashHtml()}${body}</main></div>`;
    $('.menu').onclick = () => $('nav').classList.toggle('open');
    $('#out').onclick = async () => { await sb.auth.signOut(); location.hash = 'signin'; };
    bind();
  } catch (e) {
    app.innerHTML = `<div class="auth"><div class="msg err">${esc(e.message)}</div></div>`;
  }
}
window.onhashchange = render;
// setTimeout avoids calling Supabase from inside its own auth callback
sb.auth.onAuthStateChange(event => {
  if (event === 'PASSWORD_RECOVERY') recovering = true;
  if (['SIGNED_IN','SIGNED_OUT','PASSWORD_RECOVERY'].includes(event)) setTimeout(() => { if (event !== 'SIGNED_IN' || !app.querySelector('nav')) render(); }, 0);
});
render();
