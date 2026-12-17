/* Viewer-wide UI extras for the Discord Archive Viewer:
   - custom tooltips for every element with a title (no native browser tooltips)
   - one custom right-click menu with the right actions for what you clicked
   - keyboard shortcuts (S or / search, C Checkpoint, H Home) and keyboard-reachable rail
   Runs after the main viewer script and uses its globals. Exposes window.UIX. */
(function () {
  'use strict';
  const UIX = window.UIX = window.UIX || {};
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const has = n => typeof window[n] !== 'undefined';
  const el_ = () => typeof LANG !== 'undefined' && LANG === 'el';
  const L = (gr, en) => (el_() ? gr : en);
  const E = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const toast = m => { if (has('showToast')) showToast(m); };

  // ── clipboard ─────────────────────────────────────────────────────
  function copy(text, what, msg) {
    const done = () => toast(msg || (L('Αντιγράφηκε', 'Copied') + (what ? ': ' + what : '')));
    const fallback = () => {
      const ta = document.createElement('textarea');
      ta.value = text; ta.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0';
      document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); done(); } catch (e) { toast(L('Η αντιγραφή απέτυχε', 'Copy failed')); }
      ta.remove();
    };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, fallback);
    else fallback();
  }
  UIX.copy = copy;

  // ── count-up for big figures (Home totals and the Checkpoint slides) ─
  // <x data-count="1234" [data-dec="1"]>: counts from 0 with an ease-out curve.
  const RM = UIX.RM = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  const loc = () => L('el-GR', 'en-GB');
  function fmtCount(v, to, dec) {
    if (dec) return v.toLocaleString(loc(), { minimumFractionDigits: dec, maximumFractionDigits: dec });
    if (to >= 1e6) return v.toLocaleString(loc(), { notation: 'compact', maximumFractionDigits: 1 });
    return Math.round(v).toLocaleString(loc());
  }
  function settle(el) {
    const to = Number(el.dataset.count) || 0;
    el.textContent = fmtCount(to, to, Number(el.dataset.dec) || 0);
  }
  function countUp(root, delay) {
    $$('[data-count]', root).forEach(el => {
      const to = Number(el.dataset.count) || 0, dec = Number(el.dataset.dec) || 0;
      if (RM || !to) { settle(el); return; }
      const T = Math.min(1500, 600 + Math.log10(to + 1) * 220);
      const t0 = performance.now() + (delay == null ? 200 : delay);
      el.textContent = fmtCount(0, to, dec);
      const step = now => {
        if (!el.isConnected) return;
        const p = Math.min(1, Math.max(0, (now - t0) / T));
        el.textContent = fmtCount(p === 1 ? to : to * (1 - Math.pow(1 - p, 4)), to, dec);
        if (p < 1) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    });
  }
  UIX.countUp = countUp;
  const band = document.getElementById('stats-row-el');
  if (band) countUp(band, 420);                       // starts as the loading screen fades
  document.addEventListener('dv:lang', () => { if (band) $$('[data-count]', band).forEach(settle); });

  // ── tooltips ──────────────────────────────────────────────────────
  const tip = document.createElement('div');
  tip.id = 'uix-tip'; tip.className = 'uix-tip'; tip.setAttribute('role', 'tooltip'); tip.hidden = true;
  document.body.appendChild(tip);
  // Once a tooltip has been shown, moving straight to the next element shows its
  // tooltip at once ("warm"), so scrubbing across the heatmap or the rail is fluid.
  let tipFor = null, tipTimer = 0, warmUntil = 0;
  function claim(el) {
    // Move the native title into data-uix-tip so the browser never shows its own tooltip.
    const t = el.getAttribute('title');
    if (t !== null) {
      if (t.trim()) {
        el.dataset.uixTip = t;
        if (!el.hasAttribute('aria-label') && !el.textContent.trim()) el.setAttribute('aria-label', t);
      }
      el.removeAttribute('title');
    }
    return el.dataset.uixTip || '';
  }
  function hideTip(keepWarm) {
    clearTimeout(tipTimer); tipFor = null;
    if (keepWarm === true && tip.classList.contains('on')) warmUntil = performance.now() + 450;
    tip.classList.remove('on', 'below', 'right', 'warm'); tip.hidden = true;
  }
  function showTip(el, text, warm) {
    if (!el.isConnected) return;
    tip.textContent = text; tip.hidden = false; tip.classList.remove('on', 'below', 'right', 'warm');
    const r = el.getBoundingClientRect(), t = tip.getBoundingClientRect();
    if (el.closest('#rail')) {                       // rail icons: tooltip to the right
      tip.style.left = (r.right + 12) + 'px';
      tip.style.top = Math.max(8, r.top + r.height / 2 - t.height / 2) + 'px';
      tip.classList.add('right');
    } else {
      let x = r.left + r.width / 2 - t.width / 2;
      x = Math.max(8, Math.min(window.innerWidth - t.width - 8, x));
      let y = r.top - t.height - 9, below = false;
      if (y < 8) { y = r.bottom + 9; below = true; }
      tip.style.left = x + 'px'; tip.style.top = y + 'px';
      tip.style.setProperty('--ax', Math.max(10, Math.min(t.width - 10, r.left + r.width / 2 - x)) + 'px');
      tip.classList.toggle('below', below);
    }
    if (warm) tip.classList.add('warm', 'on');
    else requestAnimationFrame(() => tip.classList.add('on'));
  }
  document.addEventListener('mouseover', e => {
    const el = e.target.closest && e.target.closest('[title], [data-uix-tip], #rail .rail-icon[data-tip]');
    if (el === tipFor) return;
    hideTip(true);
    if (!el) return;
    const text = el.matches('#rail .rail-icon[data-tip]') && !el.hasAttribute('title') && !el.dataset.uixTip
      ? el.dataset.tip : claim(el);
    if (!text) return;
    tipFor = el;
    if (performance.now() < warmUntil) showTip(el, text, true);
    else tipTimer = setTimeout(() => showTip(el, text), 260);
  }, true);
  document.addEventListener('mouseout', e => {
    if (tipFor && (!e.relatedTarget || !tipFor.contains(e.relatedTarget))) hideTip(true);
  }, true);
  ['mousedown', 'wheel', 'keydown', 'scroll'].forEach(ev => document.addEventListener(ev, hideTip, true));
  // Keyboard focus shows the tooltip too
  document.addEventListener('focusin', e => {
    const el = e.target.closest && e.target.closest('[title], [data-uix-tip]');
    if (!el || !el.matches(':focus-visible')) return;
    const text = claim(el);
    if (text) { tipFor = el; showTip(el, text); }
  });
  document.addEventListener('focusout', hideTip);

  // ── context menu ──────────────────────────────────────────────────
  let ACTS = [];
  const menu = () => document.getElementById('ctx-menu');
  function closeMenu() { const m = menu(); if (m) m.classList.remove('open'); ACTS = []; }
  function openMenu(e, title, items) {
    e.preventDefault(); e.stopPropagation();
    const m = menu();
    if (!m) return false;
    hideTip();
    if (has('CP') && CP.closePop) CP.closePop(true);
    ACTS = items.filter(Boolean);
    while (ACTS[0] === '-') ACTS.shift();
    while (ACTS[ACTS.length - 1] === '-') ACTS.pop();
    m.innerHTML = (title ? `<div class="ctx-title">${E(title)}</div>` : '') + ACTS.map((it, i) => it === '-'
      ? '<div class="ctx-sep"></div>'
      : `<div class="ctx-item${it.danger ? ' danger' : ''}" data-i="${i}" role="menuitem" tabindex="-1">` +
        `<span class="ctx-ico">${it.ico}</span><span class="ctx-lbl">${E(it.label)}</span>` +
        (it.hint ? `<span class="ctx-hint">${E(it.hint)}</span>` : '') + `</div>`).join('');
    m.setAttribute('role', 'menu');
    m.style.left = '0px'; m.style.top = '0px';
    m.classList.remove('open'); void m.offsetWidth; m.classList.add('open');
    const r = m.getBoundingClientRect();
    let x = e.clientX, y = e.clientY, ox = 'left', oy = 'top';
    if (x + r.width > window.innerWidth - 6) { x = Math.max(6, x - r.width); ox = 'right'; }
    if (y + r.height > window.innerHeight - 6) { y = Math.max(6, y - r.height); oy = 'bottom'; }
    m.style.left = x + 'px'; m.style.top = y + 'px';
    m.style.transformOrigin = `${ox} ${oy}`;
    const first = $('.ctx-item', m); if (first) first.focus({ preventScroll: true });
    return true;
  }
  document.addEventListener('click', e => {
    const m = menu();
    if (!m) return;
    const it = e.target.closest('#ctx-menu .ctx-item');
    if (!it) return;
    e.stopPropagation();
    const a = ACTS[Number(it.dataset.i)];
    closeMenu();
    if (a && a.run) { try { a.run(); } catch (err) { console.error(err); } }
  }, true);
  document.addEventListener('keydown', e => {
    const m = menu();
    if (!m || !m.classList.contains('open')) return;
    const items = $$('.ctx-item', m), i = items.indexOf(document.activeElement);
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault(); e.stopPropagation();
      const n = items.length, j = i < 0 ? 0 : (i + (e.key === 'ArrowDown' ? 1 : n - 1)) % n;
      if (items[j]) items[j].focus();
    } else if (e.key === 'Enter' && i >= 0) {
      e.preventDefault(); e.stopPropagation(); items[i].click();
    } else if (e.key === 'Escape') {
      e.preventDefault(); e.stopPropagation(); closeMenu();
    }
  }, true);
  ['wheel', 'resize', 'blur'].forEach(ev => window.addEventListener(ev, closeMenu));

  const it = (ico, label, run, hint, danger) => ({ ico, label, run, hint, danger });
  const discordChannelLink = ch => `https://discord.com/channels/${ch.type === 'DM' || !ch.gid ? '@me' : ch.gid}/${ch.id}`;
  // Only ever open web links (never javascript:/data: URLs that could come from message text)
  const openTab = url => { if (/^https?:\/\//i.test(String(url || ''))) window.open(url, '_blank', 'noopener,noreferrer'); };
  function fmtWhen(ts) {
    if (!ts) return '';
    const [d, t] = ts.split('T');
    const [y, mo, da] = d.split('-').map(Number);
    return new Date(y, mo - 1, da).toLocaleDateString(L('el-GR', 'en-GB'), { day: 'numeric', month: 'long', year: 'numeric' }) + (t ? ' ' + t.slice(0, 5) : '');
  }
  function generalItems() {
    const st = has('CP') && CP.state ? CP.state() : {};
    return [
      it('🏠', L('Αρχική', 'Home'), () => { if (has('showHome')) showHome(document.getElementById('rail-home')); }, 'H'),
      st.hasYears ? it('🏁', 'Checkpoint', () => CP.open(), 'C') : null,
      (typeof curCh !== 'undefined') && curCh && has('openMsgSearch') ? it('🔍', L('Αναζήτηση στο κανάλι', 'Search this channel'), () => openMsgSearch(), 'S') : null,
      '-',
      it('🌐', el_() ? 'Switch to English' : 'Αλλαγή σε Ελληνικά', () => setLang(el_() ? 'en' : 'el')),
      it('⚙️', L('Ρυθμίσεις', 'Settings'), () => openSettings()),
    ];
  }
  function channelItems(ch) {
    return [
      it('💬', L('Άνοιγμα', 'Open'), () => openCh(ch)),
      it('📋', L('Αντιγραφή ονόματος', 'Copy name'), () => copy(ch.name, ch.name)),
      it('🔑', L('Αντιγραφή ID', 'Copy ID'), () => copy(ch.id, ch.id)),
      it('🔗', L('Αντιγραφή link Discord', 'Copy Discord link'), () => copy(discordChannelLink(ch))),
      it('↗️', L('Άνοιγμα στο Discord', 'Open in Discord'), () => openTab(discordChannelLink(ch))),
    ];
  }

  UIX.onContextMenu = function (e) {
    const t = e.target;
    if (!t || !t.closest) return false;
    if (t.closest('input, textarea, select, [contenteditable="true"]')) return 'native';
    if (t.closest('#ctx-menu')) { e.preventDefault(); return true; }
    const sel = String(window.getSelection ? window.getSelection() : '').trim();
    const selItem = sel ? it('📋', L('Αντιγραφή επιλογής', 'Copy selection'), () => copy(sel), 'Ctrl+C') : null;

    // Checkpoint story
    if (t.closest('#cp') && has('CP') && CP.state) {
      const st = CP.state();
      return openMenu(e, 'Checkpoint ' + (st.year || ''), [
        it(st.paused ? '▶️' : '⏸️', st.paused ? L('Συνέχεια', 'Play') : L('Παύση', 'Pause'), () => CP.togglePause(), 'Space'),
        it('➡️', L('Επόμενο', 'Next'), () => CP.next(), '→'),
        it('⬅️', L('Προηγούμενο', 'Previous'), () => CP.prev(), '←'),
        st.key === 'summary' ? it('⬇️', L('Αποθήκευση κάρτας', 'Save card'), () => CP.save()) : null,
        CP.share ? it('📤', L('Κοινοποίηση όλου του recap', 'Share the whole recap'), () => CP.share(), 'S') : null,
        '-',
        it('✕', L('Κλείσιμο', 'Close'), () => CP.close(), 'Esc'),
      ]);
    }

    // Inside a chat message
    const msg = t.closest('#msgs .msg');
    if (msg && (typeof curCh !== 'undefined') && curCh) {
      const m = (getMsgs(curCh.id) || []).find(x => x.id === msg.dataset.mid) || {};
      const link = t.closest('a[href]');
      const img = t.closest('.att-img img, .att-gif-wrap img');
      const tenor = t.closest('.att-tenor');
      const gone = t.closest('.mx-gone');
      const head = [];
      if (img) {
        const src = img.getAttribute('src');
        head.push(it('🔍', L('Προβολή εικόνας', 'View image'), () => openLB(src)),
          it('↗️', L('Άνοιγμα σε νέα καρτέλα', 'Open in new tab'), () => openTab(src)),
          it('🔗', L('Αντιγραφή link εικόνας', 'Copy image link'), () => copy(src)), '-');
      } else if (tenor) {
        const url = 'https://tenor.com/view/' + tenor.dataset.tenorId;
        head.push(it('🎞️', L('Άνοιγμα στο Tenor', 'Open on Tenor'), () => openTab(url)),
          it('🔗', L('Αντιγραφή link GIF', 'Copy GIF link'), () => copy(url)), '-');
      } else if (gone) {
        const url = gone.dataset.goneUrl;
        head.push(it('↗️', L('Δοκίμασε σε νέα καρτέλα', 'Try in a new tab'), () => openTab(url)),
          it('🔗', L('Αντιγραφή link', 'Copy link'), () => copy(url)), '-');
      } else if (link) {
        const href = link.getAttribute('href');
        head.push(it('↗️', L('Άνοιγμα link', 'Open link'), () => openTab(href)),
          it('🔗', L('Αντιγραφή link', 'Copy link'), () => copy(href)), '-');
      }
      const dlink = discordChannelLink(curCh) + '/' + (m.id || '');
      return openMenu(e, fmtWhen(m.ts), head.concat([
        selItem,
        m.c ? it('📋', L('Αντιγραφή κειμένου', 'Copy text'), () => copy(m.c)) : null,
        m.id ? it('🔑', L('Αντιγραφή ID μηνύματος', 'Copy message ID'), () => copy(m.id, m.id)) : null,
        m.id ? it('🔗', L('Αντιγραφή link μηνύματος', 'Copy message link'), () => copy(dlink)) : null,
        m.id ? it('↗️', L('Άνοιγμα στο Discord', 'Open in Discord'), () => openTab(dlink)) : null,
        m.ts ? it('🕒', L('Αντιγραφή ημερομηνίας', 'Copy date & time'), () => copy(fmtWhen(m.ts))) : null,
      ]));
    }

    // Channel list / Top DMs / server cards / rail
    const chItem = t.closest('.ch-item, .dm-row');
    if (chItem && (typeof CH_BY_ID !== 'undefined')) {
      const ch = CH_BY_ID[chItem.dataset.id];
      if (ch) return openMenu(e, ch.name, channelItems(ch));
    }
    const railIco = t.closest('.rail-icon[data-sid]');
    if (railIco) {
      const sid = railIco.dataset.sid, name = railIco.dataset.name || '';
      return openMenu(e, name, [
        it('#️⃣', L('Εμφάνιση καναλιών', 'Show channels'), () => railIco.click()),
        it('ℹ️', L('Λεπτομέρειες server', 'Server details'), () => openSrvDetail(sid, name)),
        '-',
        it('📋', L('Αντιγραφή ονόματος', 'Copy name'), () => copy(name, name)),
        it('🔑', L('Αντιγραφή ID', 'Copy ID'), () => copy(sid, sid)),
        it('↗️', L('Άνοιγμα στο Discord', 'Open in Discord'), () => openTab('https://discord.com/channels/' + sid)),
      ]);
    }
    const srvCard = t.closest('.srv-card');
    if (srvCard) {
      const name = (srvCard.querySelector('.srv-card-name') || {}).textContent || '';
      const sid = srvCard.dataset.sid || (has('_srvNameToSid') ? (_srvNameToSid()[name] || '') : '');
      return openMenu(e, name, [
        sid ? it('ℹ️', L('Λεπτομέρειες server', 'Server details'), () => openSrvDetail(sid, name)) : null,
        it('📋', L('Αντιγραφή ονόματος', 'Copy name'), () => copy(name, name)),
        sid ? it('🔑', L('Αντιγραφή ID', 'Copy ID'), () => copy(sid, sid)) : null,
      ]);
    }

    // Home: word cloud, emoji, heatmap, cards
    const word = t.closest('#wordcloud-el span');
    if (word) {
      const w = word.textContent.trim();
      return openMenu(e, w, [it('📋', L('Αντιγραφή λέξης', 'Copy word'), () => copy(w, w)), '-'].concat(generalItems()));
    }
    const emo = t.closest('.emoji-item');
    if (emo) {
      const g = emo.querySelector('.emoji-glyph');
      const img = g && g.querySelector('img');
      const val = img ? img.alt : (g ? g.textContent.trim() : '');
      return openMenu(e, val, [it('📋', L('Αντιγραφή emoji', 'Copy emoji'), () => copy(val, val)), '-'].concat(generalItems()));
    }
    const cell = t.closest('#cp-hm .c[data-day]');
    if (cell) {
      const d = cell.dataset.day;
      return openMenu(e, fmtWhen(d), [
        Number(cell.dataset.n) > 0 ? it('📅', L('Τι έγραψα εκείνη τη μέρα', 'What I wrote that day'), () => cell.click()) : null,
        it('📋', L('Αντιγραφή ημερομηνίας', 'Copy date'), () => copy(d, d)),
        '-',
      ].concat(generalItems()));
    }
    const actEl = t.closest('.cp-home [data-act="msg"], .cp-otd-card[data-act]');
    if (actEl) {
      return openMenu(e, '', [
        it('💬', L('Άνοιγμα στη συνομιλία', 'Open in chat'), () => actEl.click()),
        '-',
      ].concat(generalItems()));
    }
    return openMenu(e, '', [selItem, selItem ? '-' : null].concat(generalItems()));
  };

  // ── keyboard shortcuts ────────────────────────────────────────────
  document.addEventListener('keydown', e => {
    if (e.ctrlKey || e.metaKey || e.altKey || e.defaultPrevented) return;
    const tg = e.target, tag = (tg && tg.tagName) || '';
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (tg && tg.isContentEditable)) return;
    const overlay = document.getElementById('cp');
    if (overlay && !overlay.hidden) return;                 // the Checkpoint has its own keys
    if (document.querySelector('#settings-modal.open, #lb.open')) return;
    const k = e.key.toLowerCase();
    if ((k === 's' || k === '/') && (typeof curCh !== 'undefined') && curCh && has('openMsgSearch')) { e.preventDefault(); openMsgSearch(); }
    else if (k === 'c' && has('CP') && CP.state && CP.state().hasYears) { e.preventDefault(); CP.open(); }
    else if (k === 'h' && has('showHome')) { e.preventDefault(); showHome(document.getElementById('rail-home')); }
  });

  // ── count tooltips (word cloud / emoji row) follow the language ───
  function refreshCountTips() {
    if (typeof STATS === 'undefined') return;
    const times = L('φορές', 'times'), loc = L('el-GR', 'en-GB');
    const wmap = new Map(STATS.words || []);
    $$('#wordcloud-el span').forEach(sp => {
      const w = sp.textContent.trim(), n = wmap.get(w);
      if (n == null) return;
      sp.removeAttribute('title');
      sp.dataset.uixTip = `${w}: ${Number(n).toLocaleString(loc)} ${times}`;
    });
    $$('#emoji-row-el .emoji-item').forEach((item, i) => {
      const e = (STATS.emoji || [])[i];
      if (!e) return;
      const ce = /^<(a?):(\w+):(\d+)>$/.exec(e[0]);
      item.removeAttribute('title');
      item.dataset.uixTip = `${ce ? ':' + ce[2] + ':' : e[0]} — ${Number(e[1]).toLocaleString(loc)} ${times}`;
    });
  }
  refreshCountTips();
  document.addEventListener('dv:lang', refreshCountTips);

  // ── rail icons reachable by keyboard ──────────────────────────────
  function railA11y() {
    $$('#rail .rail-icon').forEach(ic => {
      if (ic.hasAttribute('tabindex')) return;
      ic.tabIndex = 0; ic.setAttribute('role', 'button');
      if (!ic.getAttribute('aria-label')) ic.setAttribute('aria-label', ic.dataset.tip || ic.dataset.name || ic.textContent.trim());
      ic.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); ic.click(); } });
    });
  }
  railA11y();
  const rail = document.getElementById('rail');
  if (rail && 'MutationObserver' in window) new MutationObserver(railA11y).observe(rail, { childList: true, subtree: true });
})();
