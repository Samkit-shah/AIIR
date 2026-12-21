// AIIR UI behaviour. Every page works without this file; it adds local times, copying, live updates and filters.
(function () {
  'use strict';
  const all = (selector, root) => Array.from((root || document).querySelectorAll(selector));
  const pad = (n) => String(n).padStart(2, '0');

  // Times: rendered in UTC by the server, shown in the reader's time zone here.
  const formats = {
    minute: { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' },
    second: { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' },
    clock: { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' },
  };
  function localTime(iso, style) {
    const date = new Date(iso);
    return isNaN(date) ? '' : new Intl.DateTimeFormat('en', formats[style] || formats.minute).format(date);
  }
  all('time[datetime]').forEach((el) => { el.textContent = localTime(el.dateTime, el.dataset.style) || el.textContent; });

  // Copy and reveal.
  all('[data-copy]').forEach((button) => {
    const label = button.textContent;
    const say = (text) => { button.textContent = text; setTimeout(() => { button.textContent = label; }, 1800); };
    button.addEventListener('click', () => {
      const write = navigator.clipboard ? navigator.clipboard.writeText(button.dataset.copy) : Promise.reject(new Error('no clipboard'));
      write.then(() => say('Copied'), () => say('Copy needs HTTPS'));
    });
  });
  all('[data-reveal]').forEach((button) => {
    const field = button.parentElement.querySelector('[data-secret]');
    const masked = field.textContent;
    button.addEventListener('click', () => {
      const hidden = field.textContent === masked;
      field.textContent = hidden ? field.dataset.secret : masked;
      button.textContent = hidden ? 'Hide' : 'Show';
    });
  });

  all('form[data-confirm]').forEach((form) => form.addEventListener('submit', (event) => {
    if (!window.confirm(form.dataset.confirm)) event.preventDefault();
  }));
  all('form[data-autosubmit]').forEach((form) => all('select, input[type=checkbox]', form).forEach((field) => {
    field.addEventListener('change', () => form.requestSubmit());
  }));

  // Reload while background analysis runs, unless someone is typing.
  const refresh = document.querySelector('[data-refresh]');
  if (refresh) {
    setInterval(() => {
      const typing = all('input[type=text], input[type=password], textarea').some((f) => f.value !== f.defaultValue);
      if (!typing && !document.hidden) location.reload();
    }, Number(refresh.dataset.refresh) * 1000);
  }

  // Session page: choose which event types to show.
  const boxes = all('#filters input');
  if (boxes.length) {
    const target = location.hash.slice(1);
    const apply = () => {
      const on = new Set(boxes.filter((b) => b.checked).map((b) => b.value));
      all('.ev').forEach((el) => {
        el.hidden = !(on.has(el.dataset.kind) || el.classList.contains('marked') || el.id === target);
      });
    };
    boxes.forEach((b) => b.addEventListener('change', apply));
    apply();
  }

  // Incident page: follow a running investigation.
  const term = document.getElementById('term');
  if (!term) return;
  const body = document.getElementById('term-body');
  body.scrollTop = body.scrollHeight;
  if (term.dataset.live !== 'true') return;
  const cursor = document.getElementById('term-cursor');
  const elapsed = document.getElementById('term-elapsed');
  const first = body.querySelector('time');
  const started = first ? new Date(first.dateTime) : new Date();
  let lastId = Number(term.dataset.last);
  setInterval(() => {
    const s = Math.max(0, Math.round((Date.now() - started) / 1000));
    elapsed.textContent = Math.floor(s / 60) + 'm ' + pad(s % 60) + 's';
  }, 1000);
  function cell(name, text) {
    const el = document.createElement('span');
    el.className = name;
    el.textContent = text;
    return el;
  }
  function poll() {
    fetch(term.dataset.url + '?after=' + lastId, { headers: { Accept: 'application/json' } })
      .then((r) => { if (!r.ok || r.redirected) throw new Error('log unavailable'); return r.json(); })
      .then((data) => {
        const follow = body.scrollHeight - body.scrollTop - body.clientHeight < 40;
        data.entries.forEach((entry) => {
          const row = document.createElement('div');
          row.className = 'tl k-' + entry.kind;
          row.append(cell('ts', localTime(entry.ts, 'clock')), cell('glyph', ''), cell('tx', entry.text));
          body.insertBefore(row, cursor);
          lastId = entry.id;
        });
        if (follow) body.scrollTop = body.scrollHeight;
        if (data.status !== 'queued' && data.status !== 'running') setTimeout(() => location.reload(), 1200);
        else setTimeout(poll, 1200);
      })
      .catch(() => setTimeout(poll, 4000));
  }
  setTimeout(poll, 800);
})();
