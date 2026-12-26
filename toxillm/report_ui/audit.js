(() => {
  'use strict';
  const all = selector => Array.from(document.querySelectorAll(selector));
  const id = name => document.getElementById(name);
  const theme = id('theme-toggle');
  const root = document.documentElement;
  const preference = matchMedia('(prefers-color-scheme: dark)');
  const dark = () => root.dataset.theme ? root.dataset.theme === 'dark' : preference.matches;
  function themeLabel() {
    root.classList.toggle('system-dark', preference.matches && !root.dataset.theme);
    theme.textContent = dark() ? '浅色模式' : '深色模式';
  }
  theme.onclick = () => { root.dataset.theme = dark() ? 'light' : 'dark'; themeLabel(); };
  preference.addEventListener('change', themeLabel);
  themeLabel();
  const stamp = document.querySelector('time');
  const recorded = new Date(stamp.dateTime);
  if (!Number.isNaN(recorded.valueOf())) {
    stamp.textContent = recorded.toLocaleString('zh-CN',{hour12:false, timeZoneName:'short'});
  }

  const cases = all('.choice');
  const panels = all('.detail');
  const rows = all('#events-table tbody tr');
  const filters = all('.flt');
  let current = 0, origin = null, reset;
  all('.back-choice').forEach(a => {
    a.onclick = ev => {
      ev.preventDefault();
      cases[current].focus({preventScroll:true});
      id('matrix').scrollIntoView({block:'start'});
    };
  });
  function choose(index, move = false) {
    if (origin && index !== current) { origin = null; filter('', null); }
    current = index;
    cases.forEach((b, i) => b.setAttribute('aria-pressed', String(i === index)));
    panels.forEach((panel, i) => { panel.hidden = i !== index; });
    if (move && matchMedia('(max-width: 880px)').matches) {
      id('title-' + index).focus({preventScroll: true});
      panels[index].scrollIntoView({block:'start'});
    }
  }
  cases.forEach((b, i) => {
    b.onclick = () => choose(i, true);
    b.onkeydown = ev => {
      const j = {ArrowDown:i+1, ArrowUp:i-1, Home:0, End:cases.length-1}[ev.key];
      if (j == null) return;
      ev.preventDefault();
      choose(Math.min(cases.length-1, Math.max(0,j)));
      cases[current].focus();
    };
  });
  function filter(fault, link) {
    let count = 0;
    for (const row of rows) {
      const selected = (!fault || row.dataset.fault === fault) &&
        (!link || (row.dataset.case === link.dataset.case &&
         (!link.hasAttribute('data-owner') || row.dataset.owner === link.dataset.owner)));
      row.hidden = !selected;
      if (selected) count++;
    }
    filters.forEach(b => b.setAttribute('aria-pressed', String(!link && b.dataset.fault === fault)));
    id('scope').hidden = !link;
    id('scope').textContent = link ? panels[current].querySelector('h3').textContent + ' / ' +
      (link.closest('.decision')?.querySelector('h4').textContent || '本项所有目标') : '';
    id('event-count').textContent = `显示 ${count} / ${rows.length} 条`;
    document.querySelector('.empty').hidden = count > 0;
  }
  filters.forEach(b => {
    b.onclick = () => { filter(b.dataset.fault, null); origin = null; };
  });
  all('[data-log]').forEach(a => {
    a.onclick = e => {
      e.preventDefault();
      origin = a;
      filter(a.dataset.log, a);
      id('log-title').focus({preventScroll:true});
      id('event-log').scrollIntoView({block:'start'});
    };
  });
  if (id('back')) id('back').onclick = e => {
    e.preventDefault();
    (origin && !origin.closest('[hidden]') ? origin : cases[current]).focus({preventScroll:true});
    id('matrix').scrollIntoView({block:'start'});
  };
  function notice(value) {
    clearTimeout(reset);
    id('status').textContent = value;
    reset = setTimeout(() => { id('status').textContent = ''; }, 3200);
  }
  function fallback(text, button) {
    const field = document.createElement('textarea');
    field.value = text;
    field.readOnly = true;
    field.style.cssText = 'position:fixed;top:0;opacity:0';
    document.body.append(field);
    field.select();
    try { return document.execCommand('copy'); }
    catch { return false; }
    finally { field.remove(); button.focus({preventScroll:true}); }
  }
  all('.btn--copy').forEach(button => {
    button.onclick = async () => {
      const row = button.closest('tr');
      const [old, next] = row.querySelectorAll('.diff-code');
      const text = [row.dataset.event, row.querySelector('.source code:last-of-type').textContent,
        '原始 ' + old.textContent, '接收 ' + next.textContent].join('\n');
      try {
        await navigator.clipboard.writeText(text);
        notice('对照内容已复制');
      } catch {
        notice(fallback(text, button) ? '对照内容已复制' : '复制失败，请选择日志原文复制');
      }
    };
  });
  // Spreadsheet consumers must treat externally supplied fields as text, even after whitespace.
  function cell(value) {
    const v = String(value);
    const text = /^[\s\u0000-\u001f]*[=@+\-]/.test(v) ? "'" + v : v;
    return '"' + text.replaceAll('"','""') + '"';
  }
  id('export').disabled = !panels.length;
  id('export').onclick = () => {
    const csv = [['用例编号','场景','通道','客户端','处置','依据','事件编号','请求编号']];
    panels.forEach((p, i) => {
      p.querySelectorAll('.decision').forEach(box => {
        const source = rows.filter(row => Number(row.dataset.case) === i && row.dataset.owner === box.dataset.target);
        csv.push([p.dataset.cid, p.querySelector('h3').textContent, p.dataset.channel, box.dataset.target,
          box.querySelector('strong').textContent, box.querySelector('p').textContent,
          source.map(r => r.dataset.event).join(' | '),
          source.map(r => r.querySelector('.source code:last-of-type').textContent).join(' | ')]);
      });
    });
    const data = csv.map(row => row.map(cell).join(',')).join('\r\n') + '\r\n';
    const url = URL.createObjectURL(new Blob([data], {type:'text/csv;charset=utf-8'}));
    const a = document.createElement('a');
    a.download = 'ToxiLLM-用例对照.csv';
    a.href = url;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  };
})();
