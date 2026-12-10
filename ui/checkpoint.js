/* Checkpoint — yearly recap stories, popouts and extra Home sections for the
   Discord Archive Viewer. Runs after the main viewer script and uses its
   globals (CHANNELS, LANG, openCh, esc, showToast …). Exposes window.CP. */
(function () {
  'use strict';
  const CP = window.CP = window.CP || {};
  const has = name => typeof window[name] !== 'undefined';
  const DATA = (typeof CHECKPOINT !== 'undefined' && CHECKPOINT) || { years: [], data: {} };
  const YEARS = (DATA.years || []).filter(y => DATA.data && DATA.data[y]);
  const HM = (typeof HEATMAP !== 'undefined' && HEATMAP) || {};
  const OTD = (typeof ON_THIS_DAY !== 'undefined' && ON_THIS_DAY) || {};
  const MILES = (typeof MILESTONES !== 'undefined' && MILESTONES) || [];
  const PPL = (typeof PEOPLE !== 'undefined' && PEOPLE) || {};
  const GMS = (typeof GAMES !== 'undefined' && GAMES) || [];
  const SES = (typeof SESSIONS !== 'undefined' && SESSIONS) || [];
  const PKR = (typeof POKER !== 'undefined' && POKER) || {};
  const RM = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const CH = {};
  (typeof CHANNELS !== 'undefined' ? CHANNELS : []).forEach(c => { CH[c.id] = c; });
  const E = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const pad = n => String(n).padStart(2, '0');

  // ── i18n ───────────────────────────────────────────────────────────
  const STR = {
    el: {
      k_checkpoint: 'CHECKPOINT', hint_tap: 'Πάτα → ή κάνε κλικ για συνέχεια',
      s_intro_t: 'Το {y} σου', s_intro_h: 'Αυτή ήταν η χρονιά σου, {name}',
      s_intro_sub: '{n} μηνύματα σε {d} μέρες. Πάμε να τα δούμε.',
      s_msgs_t: 'Μηνύματα', s_msgs_k: 'Το {y} έστειλες', messages: 'μηνύματα',
      vs_prev: 'σε σχέση με την ίδια περίοδο του {y}', words: 'λέξεις', active_days: 'ενεργές μέρες',
      per_day: 'ανά ενεργή μέρα', attachments: 'συνημμένα',
      s_rhythm_t: 'Ρυθμός', s_rhythm_k: 'Ο ρυθμός σου', s_rhythm_h: 'Ήσουν εδώ {n} μέρες',
      busiest_day: 'η πιο γεμάτη μέρα · {d}', n_days: '{n} μέρες', streak_k: 'μεγαλύτερο σερί · {a} – {b}',
      s_rhythm_foot: 'Κάθε τετραγωνάκι είναι μια μέρα της χρονιάς.',
      s_clock_t: 'Οι ώρες σου', s_clock_k: 'Πότε γράφεις', peak_hour: 'πιο ενεργή ώρα',
      p_owl: 'Νυχτοπούλι', pd_owl: 'Το {p}% των μηνυμάτων σου γράφτηκε μεταξύ 00:00 και 06:00.',
      p_bird: 'Πρωινός τύπος', pd_bird: 'Το {p}% των μηνυμάτων σου γράφτηκε από τις 5 έως τις 10 το πρωί.',
      p_weekend: 'Πολεμιστής του Σαββατοκύριακου', pd_weekend: 'Το {p}% των μηνυμάτων σου έπεσε Σάββατο και Κυριακή.',
      p_rapid: 'Πολυβόλο', pd_rapid: '{n} μηνύματα κάθε μέρα που ήσουν online.',
      p_novel: 'Μυθιστοριογράφος', pd_novel: 'Το μέσο μήνυμά σου έχει {n} χαρακτήρες.',
      p_voice: 'Άνθρωπος της φωνής', pd_voice: '{n} λεπτά σε voice: περισσότερα από τα μηνύματά σου.',
      p_comic: 'Κωμικός', pd_comic: 'Γέλασες στο {p}% των μηνυμάτων σου.',
      p_steady: 'Σταθερή αξία', pd_steady: 'Ήσουν εδώ {n} μέρες, σταθερά και χωρίς υπερβολές.',
      tr_emoji: 'Λάτρης των emoji', tr_links: 'Μοιράζει links', tr_curious: 'Περίεργος', tr_loud: 'ΜΕ ΚΕΦΑΛΑΙΑ',
      tr_streak: 'Ακατάπαυστος',
      s_voice_t: 'Voice', s_voice_k: 'Στο voice πέρασες', hours_in_voice: 'ώρες σε voice',
      voice_days: 'δηλαδή {n} ολόκληρες μέρες', voice_min: '{n} λεπτά συνολικά', sessions: 'συνδέσεις',
      longest_call: 'μεγαλύτερη κλήση', dm_calls: 'σε κλήσεις DM', server_voice: 'σε κανάλια server',
      golive: 'σε Go Live', talked: 'Μίλησες', listened: 'Άκουγες',
      dur_hm: '{h} ώ {m} λ', dur_h: '{h} ώρες', dur_m: '{m} λεπτά',
      s_side_t: 'Sidekick', s_side_k: 'Ο Sidekick σου', s_side_h: 'Αυτό το άτομο ήταν πάντα εκεί',
      tap_reveal: 'Πάτα για αποκάλυψη', reveal: 'Αποκάλυψη', h_calls: 'ώρες σε κλήση',
      since: 'μιλάτε από {d}', side_note: 'Με βάση τα μηνύματα που έστειλες εσύ και τον χρόνο σε κλήσεις DM.',
      s_squad_t: 'Squad', s_squad_k: 'Το Squad σου', s_squad_h: 'Η ομάδα που κράτησε τη χρονιά ζωντανή',
      n_msgs: '{n} μηνύματα', n_msgs_short: '{n} μην.', your_crew: 'Η παρέα σου',
      crew_meta: '{n} μηνύματα · {m} άτομα',
      squad_note: 'Οι blocked δεν μετράνε. Το package δεν λέει ποιοι ήταν μαζί σου σε voice server.',
      s_srv_t: 'Servers', s_srv_k: 'Τα στέκια σου', s_srv_h: 'Το {name} ήταν το σπίτι σου',
      hangout: 'Το στέκι σου στο voice', voice_channel: 'Voice κανάλι', hangout_meta: '{h} ώρες · {n} συνδέσεις',
      s_emo_t: 'Emoji', s_emo_k: 'Η γλώσσα σου', s_emo_h: 'Τα αγαπημένα σου emoji', s_words_h: 'Οι λέξεις σου',
      top_words: 'Οι λέξεις σου',
      s_games_t: 'Παιχνίδια', s_games_k: 'Game time', s_games_h: 'Η χρονιά του {name}', total_lbl: 'συνολικά',
      games_note: 'Παιχνίδια που έπαιξες το {y}. Οι ώρες είναι οι συνολικές όλων των χρόνων, γιατί το package δεν τις χωρίζει ανά χρονιά.',
      game_unknown: 'Παιχνίδι #{id}',
      s_fun_t: 'Fun facts', s_fun_k: 'Μικρά μυστικά', s_fun_h: 'Και μερικά ακόμα νούμερα',
      f_laughs: 'μηνύματα με γέλιο', f_questions: 'ερωτήσεις', f_caps: 'μηνύματα με ΚΕΦΑΛΑΙΑ',
      f_links: 'links · κυρίως {d}', f_links0: 'links', f_att: 'συνημμένα', f_react: 'reactions',
      f_opens: 'φορές άνοιξες το Discord', f_edits: 'διορθωμένα μηνύματα', f_slash: 'slash εντολές',
      f_mention: 'Ανέφερες πιο συχνά: {name} ({n}×)', f_longest: 'Το μεγαλύτερο μήνυμά σου · {n} χαρακτήρες',
      f_first: 'Το πρώτο σου μήνυμα για το {y} · {d}',
      s_sum_t: 'Σύνοψη', s_sum_k: 'Το {y} σε μία κάρτα', share_alt: 'Κάρτα Checkpoint {y}',
      save_png: 'Αποθήκευση PNG', copy_img: 'Αντιγραφή', replay: 'Ξανά', hide_names: 'Απόκρυψη ονομάτων',
      saved: 'Η εικόνα αποθηκεύτηκε', copied: 'Αντιγράφηκε στο πρόχειρο',
      copy_fail: 'Η αντιγραφή απέτυχε, δοκίμασε την αποθήκευση', in_voice: 'ώρες σε voice',
      streak: 'μεγαλύτερο σερί', top_emoji: 'top emoji', best_day: 'η καλύτερη μέρα',
      sidekick: 'SIDEKICK', squad: 'SQUAD', top_server: 'TOP SERVER', until: 'μέχρι {d}',
      pause: 'Παύση', play: 'Συνέχεια', close: 'Κλείσιμο', prev: 'Προηγούμενο', next: 'Επόμενο',
      open_chat: 'Άνοιγμα συνομιλίας', msgs_in: 'μηνύματα το {y}', call_time: 'σε κλήσεις', calls: 'κλήσεις',
      first_dm: 'πρώτο DM', per_month: 'Ανά μήνα · {y}', srv_detail: 'Λεπτομέρειες server',
      open_top_ch: 'Άνοιγμα #{c}', voice_h: 'ώρες voice', top_channels_day: 'Πού έγραψες εκείνη τη μέρα',
      ch_missing: 'Το κανάλι δεν βρέθηκε', msg_missing: 'Το μήνυμα δεν βρέθηκε', clear_filter: 'Καθαρισμός φίλτρου',
      banner_title: 'Το Checkpoint {y} σου είναι έτοιμο',
      banner_sub: 'Sidekick, Squad, ώρες σε voice, emoji και πολλά ακόμα', banner_cta: 'Δες το →',
      hm_title: '📅 Δραστηριότητα ανά μέρα', hm_less: 'Λιγότερα', hm_more: 'Περισσότερα',
      hm_stats: '<b>{n}</b> μηνύματα · <b>{d}</b> ενεργές μέρες · σερί <b>{s}</b>',
      hm_tip: '{n} μηνύματα · {d}', hm_tip0: 'Κανένα μήνυμα · {d}', tz_note: 'ώρες {tz}',
      otd_title: '🕰️ Σαν σήμερα', otd_near: 'κοντινή μέρα · {d}',
      otd_none: 'Δεν έγραψες τίποτα γύρω από αυτή την ημερομηνία τα προηγούμενα χρόνια.',
      years_ago: 'πριν {n} χρόνια', year_ago: 'πριν 1 χρόνο',
      ms_title: '🏆 Ορόσημα', ms_account: 'Δημιουργία λογαριασμού', ms_first: 'Το πρώτο σου μήνυμα',
      ms_nth: 'Το {n}ό μήνυμά σου', ms_nitro: 'Πρώτο {tier}', ms_bigday: 'Η πιο γεμάτη σου μέρα: {n} μηνύματα',
      games_title: '🎮 Top Games', games_sub: 'συνολικός χρόνος παιχνιδιού', last_played: 'τελευταία φορά {d}',
      dev_title: '💻 Συσκευές & συνδέσεις', dev_sub: 'οι IP φαίνονται μόνο μερικώς',
      dev_detail: 'από {c} · τελευταία χρήση {l}', no_mfa: 'χωρίς 2FA',
      poker_title: '🃏 Poker Night', pk_games: 'παρτίδες', pk_won: 'νίκες', pk_pot: 'μεγαλύτερο pot',
      pk_chips: 'περισσότερες μάρκες', pk_allin: 'all-in', pk_folds: 'folds', pk_time: 'λεπτά παιχνιδιού',
    },
    en: {
      k_checkpoint: 'CHECKPOINT', hint_tap: 'Press → or tap to continue',
      s_intro_t: 'Your {y}', s_intro_h: 'This was your year, {name}',
      s_intro_sub: '{n} messages over {d} days. Let’s take a look.',
      s_msgs_t: 'Messages', s_msgs_k: 'In {y} you sent', messages: 'messages',
      vs_prev: 'vs the same period in {y}', words: 'words', active_days: 'active days',
      per_day: 'per active day', attachments: 'attachments',
      s_rhythm_t: 'Rhythm', s_rhythm_k: 'Your rhythm', s_rhythm_h: 'You showed up on {n} days',
      busiest_day: 'busiest day · {d}', n_days: '{n} days', streak_k: 'longest streak · {a} – {b}',
      s_rhythm_foot: 'Each square is one day of the year.',
      s_clock_t: 'Your hours', s_clock_k: 'When you’re online', peak_hour: 'peak hour',
      p_owl: 'Night Owl', pd_owl: '{p}% of your messages were sent between midnight and 6 am.',
      p_bird: 'Early Bird', pd_bird: '{p}% of your messages were sent between 5 and 10 am.',
      p_weekend: 'Weekend Warrior', pd_weekend: '{p}% of your messages landed on Saturdays and Sundays.',
      p_rapid: 'Rapid-fire Texter', pd_rapid: '{n} messages on every day you were online.',
      p_novel: 'Novelist', pd_novel: 'Your average message is {n} characters long.',
      p_voice: 'Voice Lover', pd_voice: '{n} minutes in voice — more than your messages.',
      p_comic: 'Comedian', pd_comic: 'You laughed in {p}% of your messages.',
      p_steady: 'Steady Regular', pd_steady: 'You were around on {n} days — steady and reliable.',
      tr_emoji: 'Emoji lover', tr_links: 'Link sharer', tr_curious: 'Curious', tr_loud: 'ALL CAPS',
      tr_streak: 'Unstoppable',
      s_voice_t: 'Voice', s_voice_k: 'You spent', hours_in_voice: 'hours in voice',
      voice_days: 'that’s {n} full days', voice_min: '{n} minutes in total', sessions: 'voice sessions',
      longest_call: 'longest call', dm_calls: 'in DM calls', server_voice: 'in server channels',
      golive: 'streaming (Go Live)', talked: 'Talked', listened: 'Listened',
      dur_hm: '{h}h {m}m', dur_h: '{h}h', dur_m: '{m} min',
      s_side_t: 'Sidekick', s_side_k: 'Your Sidekick', s_side_h: 'This person was always there',
      tap_reveal: 'Tap to reveal', reveal: 'Reveal', h_calls: 'hours on calls',
      since: 'talking since {d}', side_note: 'Based on the messages you sent and your time in DM calls.',
      s_squad_t: 'Squad', s_squad_k: 'Your Squad', s_squad_h: 'The crew that kept your year going',
      n_msgs: '{n} messages', n_msgs_short: '{n} msgs', your_crew: 'Your group chat',
      crew_meta: '{n} messages · {m} people',
      squad_note: 'Blocked users don’t count. The package doesn’t say who was with you in server voice.',
      s_srv_t: 'Servers', s_srv_k: 'Your places', s_srv_h: '{name} was your home base',
      hangout: 'Your voice hangout', voice_channel: 'Voice channel', hangout_meta: '{h} hours · {n} sessions',
      s_emo_t: 'Emoji', s_emo_k: 'Your language', s_emo_h: 'Your favourite emoji', s_words_h: 'Your words',
      top_words: 'Your top words',
      s_games_t: 'Games', s_games_k: 'Game time', s_games_h: 'The year of {name}', total_lbl: 'all-time',
      games_note: 'Games you played in {y}. Hours are all-time totals — the package doesn’t split them by year.',
      game_unknown: 'Game #{id}',
      s_fun_t: 'Fun facts', s_fun_k: 'Fun facts', s_fun_h: 'A few more numbers',
      f_laughs: 'messages with a laugh', f_questions: 'questions asked', f_caps: 'messages in ALL CAPS',
      f_links: 'links · mostly {d}', f_links0: 'links', f_att: 'attachments', f_react: 'reactions',
      f_opens: 'times you opened Discord', f_edits: 'edited messages', f_slash: 'slash commands',
      f_mention: 'You mentioned {name} the most ({n}×)', f_longest: 'Your longest message · {n} characters',
      f_first: 'Your first message of {y} · {d}',
      s_sum_t: 'Summary', s_sum_k: 'Your {y} in one card', share_alt: 'Checkpoint {y} card',
      save_png: 'Save PNG', copy_img: 'Copy', replay: 'Replay', hide_names: 'Hide names',
      saved: 'Image saved', copied: 'Copied to clipboard', copy_fail: 'Copy failed — try Save instead',
      in_voice: 'hours in voice', streak: 'longest streak', top_emoji: 'top emoji', best_day: 'best day',
      sidekick: 'SIDEKICK', squad: 'SQUAD', top_server: 'TOP SERVER', until: 'until {d}',
      pause: 'Pause', play: 'Play', close: 'Close', prev: 'Previous', next: 'Next',
      open_chat: 'Open chat', msgs_in: 'messages in {y}', call_time: 'on calls', calls: 'calls',
      first_dm: 'first DM', per_month: 'Per month · {y}', srv_detail: 'Server details',
      open_top_ch: 'Open #{c}', voice_h: 'voice hours', top_channels_day: 'Where you wrote that day',
      ch_missing: 'Channel not found', msg_missing: 'Message not found', clear_filter: 'Clear filter',
      banner_title: 'Your Checkpoint {y} is ready',
      banner_sub: 'Sidekick, Squad, hours in voice, emoji and more', banner_cta: 'Open →',
      hm_title: '📅 Activity calendar', hm_less: 'Less', hm_more: 'More',
      hm_stats: '<b>{n}</b> messages · <b>{d}</b> active days · streak <b>{s}</b>',
      hm_tip: '{n} messages · {d}', hm_tip0: 'No messages · {d}', tz_note: 'times in {tz}',
      otd_title: '🕰️ On this day', otd_near: 'nearest day · {d}',
      otd_none: 'Nothing from around this date in past years.',
      years_ago: '{n} years ago', year_ago: '1 year ago',
      ms_title: '🏆 Milestones', ms_account: 'Account created', ms_first: 'Your first message',
      ms_nth: 'Your {n}th message', ms_nitro: 'First {tier}', ms_bigday: 'Your biggest day: {n} messages',
      games_title: '🎮 Top Games', games_sub: 'all-time playtime', last_played: 'last played {d}',
      dev_title: '💻 Devices & sessions', dev_sub: 'IP addresses are partly hidden',
      dev_detail: 'since {c} · last used {l}', no_mfa: 'no 2FA',
      poker_title: '🃏 Poker Night', pk_games: 'games played', pk_won: 'wins', pk_pot: 'biggest pot',
      pk_chips: 'most chips', pk_allin: 'all-ins', pk_folds: 'folds', pk_time: 'minutes played',
    },
  };
  const lang = () => (typeof LANG !== 'undefined' && LANG === 'el' ? 'el' : 'en');
  function raw(k) { const d = STR[lang()]; return d[k] !== undefined ? d[k] : (STR.en[k] !== undefined ? STR.en[k] : k); }
  // HTML-safe: interpolated values are escaped (templates themselves are trusted).
  function t(k, v) { const s = raw(k); return v ? s.replace(/\{(\w+)\}/g, (m, x) => (v[x] !== undefined ? E(v[x]) : m)) : s; }
  // Plain text (for textContent, aria-labels set via DOM, canvas, toasts).
  function tx(k, v) { const s = raw(k); return v ? s.replace(/\{(\w+)\}/g, (m, x) => (v[x] !== undefined ? String(v[x]) : m)) : s; }
  CP.t = tx; CP.strings = STR;

  const loc = () => (lang() === 'el' ? 'el-GR' : 'en-GB');
  const nf = n => Math.round(Number(n) || 0).toLocaleString(loc());
  const nf1 = n => (Math.round((Number(n) || 0) * 10) / 10).toLocaleString(loc());
  const hrs = ms => { const h = (ms || 0) / 3600000; return h >= 100 ? nf(h) : nf1(h); };
  function dur(ms) {
    const m = Math.round((ms || 0) / 60000), h = Math.floor(m / 60), mm = m % 60;
    if (h && mm) return tx('dur_hm', { h, m: mm });
    return h ? tx('dur_h', { h }) : tx('dur_m', { m: mm });
  }
  function dayDate(d) { const p = String(d).slice(0, 10).split('-').map(Number); return new Date(p[0], p[1] - 1, p[2]); }
  function fmtDay(d, o) {
    if (!d) return '';
    return dayDate(d).toLocaleDateString(loc(), o || { day: 'numeric', month: 'long', year: 'numeric' });
  }
  const fmtShort = d => fmtDay(d, { day: 'numeric', month: 'short' });
  const keyOf = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const MON = () => Array.from({ length: 12 }, (_, i) =>
    new Date(2024, i, 1).toLocaleDateString(loc(), { month: 'short' }).replace('.', ''));
  const WD = () => Array.from({ length: 7 }, (_, i) =>   // Monday first
    new Date(2024, 0, 1 + i).toLocaleDateString(loc(), { weekday: 'short' }).replace('.', ''));
  const initials = s => (Array.from(String(s || '?').trim())[0] || '?').toUpperCase();
  const abbr = s => String(s || '?').split(/\s+/).filter(Boolean).slice(0, 3).map(w => Array.from(w)[0]).join('').toUpperCase() || '?';
  const hue = s => (has('_authorHue') ? _authorHue(s || '?') : 250);

  // ── small renderers ───────────────────────────────────────────────
  const nameOf = p => (p && PPL[p.id] && PPL[p.id].name) || (p && p.name) || '?';
  const chName = id => (CH[id] ? CH[id].name : '?');
  const chIcon = id => { const c = CH[id]; return !c ? '#' : c.group ? '👥' : c.type === 'DM' ? '👤' : '#'; };
  function chLabel(id) {
    const c = CH[id]; if (!c) return '';
    return chIcon(id) + ' ' + c.name + (c.type !== 'DM' && c.server ? ' · ' + c.server : '');
  }
  CP._fb = function (img) {
    const d = document.createElement('div');
    d.className = img.className; d.setAttribute('style', img.getAttribute('style') || '');
    d.textContent = img.dataset.fb || '?';
    return d;
  };
  function avatarHtml(id, name, size, cls) {
    const url = id && PPL[id] && PPL[id].avatar;
    const h = hue(name);
    const st = `width:${size}px;height:${size}px;font-size:${Math.round(size * 0.42)}px;` +
      `background:linear-gradient(135deg,hsl(${h},65%,52%),hsl(${(h + 45) % 360},70%,38%))`;
    if (!url) return `<div class="cp-pav ${cls || ''}" style="${st}">${E(initials(name))}</div>`;
    return `<img class="cp-pav ${cls || ''}" style="${st}" src="${E(url)}" alt="" loading="lazy" ` +
      `referrerpolicy="no-referrer" data-fb="${E(initials(name))}" onerror="this.replaceWith(CP._fb(this))">`;
  }
  function srvIcon(gid, name, size) {
    const url = gid && (typeof SERVER_ICONS !== 'undefined') && SERVER_ICONS[gid];
    const bg = has('hslGrad') && has('srvColor') ? hslGrad(srvColor(name || '?'), 1) : '#5865f2';
    const st = `width:${size}px;height:${size}px;background:${bg}`;
    if (url) return `<img class="si" style="${st}" src="${E(url)}" alt="" loading="lazy" data-fb="${E(abbr(name))}" onerror="this.replaceWith(CP._fb(this))">`;
    return `<div class="si" style="${st}">${E(abbr(name))}</div>`;
  }
  function emo(e) {
    const m = /^<(a?):(\w+):(\d+)>$/.exec(e || '');
    if (m) return `<img class="cp-emoji-img" src="https://cdn.discordapp.com/emojis/${m[3]}.${m[1] ? 'gif' : 'webp'}?size=64&quality=lossless" alt=":${E(m[2])}:" title=":${E(m[2])}:" loading="lazy" onerror="const s=document.createElement('span');s.className='cp-emoji-alt';s.textContent=this.alt;this.replaceWith(s)">`;
    return E(e);
  }
  const gameName = g => g.name || tx('game_unknown', { id: String(g.app_id).slice(-4) });
  function gameIcon(g, size) {
    const st = `width:${size}px;height:${size}px`;
    return g.icon ? `<img class="cp-game-ico" style="${st}" src="${E(g.icon)}" alt="">`
      : `<div class="cp-ico-fb" style="${st}">🎮</div>`;
  }
  function spark(vals) {
    vals = vals && vals.length ? vals : new Array(12).fill(0);
    const w = 260, h = 50, mx = Math.max(1, ...vals);
    const pts = vals.map((v, i) => [i * (w / (vals.length - 1)), h - (v / mx) * (h - 6) - 3]);
    const line = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
    const gid = 'cpsg' + Math.random().toString(36).slice(2, 7);
    return `<div class="cp-spark"><svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">` +
      `<defs><linearGradient id="${gid}" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#8b95ff" stop-opacity=".55"/>` +
      `<stop offset="1" stop-color="#8b95ff" stop-opacity="0"/></linearGradient></defs>` +
      `<path d="${line} L ${w} ${h} L 0 ${h} Z" fill="url(#${gid})"/>` +
      `<path d="${line}" fill="none" stroke="#a5b0ff" stroke-width="2" vector-effect="non-scaling-stroke" stroke-linejoin="round"/></svg>` +
      `<div class="cp-spark-l">${MON().map(m => `<span>${E(Array.from(m)[0])}</span>`).join('')}</div></div>`;
  }
  function heroAvatarCss() {
    const el = $('#hero-av-el');
    const bg = el ? getComputedStyle(el).backgroundImage : '';
    return bg && bg.startsWith('url(') ? bg : '';
  }

  // ── count-ups & confetti ──────────────────────────────────────────
  function countUps(root) {
    $$('[data-count]', root).forEach(el => {
      const to = Number(el.dataset.count) || 0, dec = Number(el.dataset.dec) || 0;
      const f = v => dec ? v.toLocaleString(loc(), { minimumFractionDigits: dec, maximumFractionDigits: dec }) : nf(v);
      if (RM) { el.textContent = f(to); return; }
      const T = Math.min(1900, 700 + Math.log10(to + 1) * 320), start = performance.now() + 260;
      el.textContent = f(0);
      (function step(now) {
        if (!el.isConnected) return;
        const p = Math.max(0, Math.min(1, (now - start) / T));
        el.textContent = f(to * (p === 1 ? 1 : 1 - Math.pow(2, -10 * p)));
        if (p < 1) requestAnimationFrame(step);
      })(performance.now());
    });
  }
  const FX = { parts: [], raf: 0 };
  function confetti(n) {
    if (RM) return;
    const cv = $('#cp-fx'), fr = $('#cp-frame');
    if (!cv || !fr) return;
    const r = cv.getBoundingClientRect(), f = fr.getBoundingClientRect();
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    if (cv.width !== Math.round(r.width * dpr)) { cv.width = Math.round(r.width * dpr); cv.height = Math.round(r.height * dpr); }
    const ctx = cv.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const cols = ['#5865f2', '#eb459e', '#fee75c', '#57f287', '#ffffff', '#00d4ff', '#b245e8'];
    const cx = f.left - r.left + f.width / 2, cy = f.top - r.top + f.height * 0.36;
    for (let i = 0; i < (n || 140); i++) {
      const a = Math.random() * Math.PI * 2, sp = 3 + Math.random() * 10;
      FX.parts.push({ x: cx, y: cy, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp - 6, g: 0.2 + Math.random() * 0.14,
        w: 6 + Math.random() * 7, h: 4 + Math.random() * 6, r: Math.random() * 6, vr: (Math.random() - 0.5) * 0.4,
        c: cols[i % cols.length], life: 0, max: 100 + Math.random() * 70 });
    }
    if (FX.raf) return;
    FX.raf = requestAnimationFrame(function loop() {
      ctx.clearRect(0, 0, r.width, r.height);
      FX.parts = FX.parts.filter(p => p.life < p.max);
      FX.parts.forEach(p => {
        p.life++; p.vx *= 0.985; p.vy = p.vy * 0.985 + p.g; p.x += p.vx; p.y += p.vy; p.r += p.vr;
        ctx.save();
        ctx.globalAlpha = Math.min(1, Math.max(0, 1 - (p.life - p.max * 0.7) / (p.max * 0.3)));
        ctx.translate(p.x, p.y); ctx.rotate(p.r); ctx.fillStyle = p.c;
        ctx.fillRect(-p.w / 2, -p.h / 2, p.w, p.h * Math.abs(Math.cos(p.life * 0.12 + p.r)) + 1);
        ctx.restore();
      });
      if (FX.parts.length) FX.raf = requestAnimationFrame(loop);
      else { FX.raf = 0; ctx.clearRect(0, 0, r.width, r.height); }
    });
  }

  // ── persona ───────────────────────────────────────────────────────
  function persona(y) {
    const tot = y.msgs || 0, txt = y.text_msgs || 0, H = y.hours || [], W = y.weekdays || [];
    const sum = (a, i, j) => a.slice(i, j).reduce((s, v) => s + v, 0);
    const night = tot ? sum(H, 0, 6) / tot : 0, early = tot ? sum(H, 5, 10) / tot : 0;
    const wknd = tot ? ((W[5] || 0) + (W[6] || 0)) / tot : 0;
    const perDay = y.active_days ? tot / y.active_days : 0, avgLen = txt ? y.chars / txt : 0;
    const vmin = y.voice ? y.voice.ms / 60000 : 0, laugh = txt ? y.laughs / txt : 0;
    const pct = x => Math.round(x * 100);
    const rules = [
      { k: 'owl', e: '🦉', ok: night >= 0.35, v: { p: pct(night) } },
      { k: 'bird', e: '🌅', ok: early >= 0.25, v: { p: pct(early) } },
      { k: 'weekend', e: '🎉', ok: wknd >= 0.45, v: { p: pct(wknd) } },
      { k: 'rapid', e: '⚡', ok: perDay >= 100, v: { n: nf(perDay) } },
      { k: 'novel', e: '📚', ok: avgLen >= 80, v: { n: nf(avgLen) } },
      { k: 'voice', e: '🎙️', ok: vmin > tot && vmin > 60, v: { n: nf(vmin) } },
      { k: 'comic', e: '😂', ok: laugh >= 0.10, v: { p: pct(laugh) } },
    ];
    const hits = rules.filter(r => r.ok);
    const main = hits[0] || { k: 'steady', e: '🔁', v: { n: nf(y.active_days) } };
    const traits = hits.slice(1).map(r => r.e + ' ' + tx('p_' + r.k));
    const emoTot = (y.emoji || []).reduce((s, x) => s + x[1], 0);
    if (txt && emoTot / txt > 0.3) traits.push('😀 ' + tx('tr_emoji'));
    if (txt && y.links / txt > 0.08) traits.push('🔗 ' + tx('tr_links'));
    if (txt && y.questions / txt > 0.15) traits.push('❓ ' + tx('tr_curious'));
    if (txt && y.caps / txt > 0.05) traits.push('📢 ' + tx('tr_loud'));
    if (y.streak && y.streak.len >= 30) traits.push('🔥 ' + tx('tr_streak'));
    return { e: main.e, key: main.k, title: tx('p_' + main.k), desc: tx('pd_' + main.k, main.v), traits: traits.slice(0, 3) };
  }
  CP.persona = persona;

  // ── heatmap ───────────────────────────────────────────────────────
  function levels(vals) {
    const v = vals.filter(x => x > 0).sort((a, b) => a - b);
    if (!v.length) return () => 0;
    const q = p => v[Math.min(v.length - 1, Math.floor(p * (v.length - 1)))];
    const q1 = q(0.25), q2 = q(0.5), q3 = q(0.8);
    return x => (x <= 0 ? 0 : x <= q1 ? 1 : x <= q2 ? 2 : x <= q3 ? 3 : 4);
  }
  function heatmapHtml(year, mini) {
    const y = Number(year), jan1 = new Date(y, 0, 1), off = (jan1.getDay() + 6) % 7;
    const days = [];
    for (let d = new Date(jan1); d.getFullYear() === y; d.setDate(d.getDate() + 1)) days.push(new Date(d));
    const counts = days.map(d => (HM[keyOf(d)] || [0])[0]);
    const lv = levels(counts), today = keyOf(new Date());
    const weeks = Math.ceil((off + days.length) / 7), c0 = mini ? 1 : 2, r0 = mini ? 1 : 2;
    let html = '';
    if (!mini) {
      const mon = MON(), wd = WD();
      for (let m = 0; m < 12; m++) {
        const idx = off + Math.round((new Date(y, m, 1) - jan1) / 864e5);
        html += `<span class="m" style="grid-column:${Math.floor(idx / 7) + c0}">${E(mon[m])}</span>`;
      }
      [0, 2, 4].forEach(r => { html += `<span class="w" style="grid-row:${r + r0}">${E(wd[r])}</span>`; });
    }
    days.forEach((d, i) => {
      const idx = off + i, w = Math.floor(idx / 7), r = idx % 7, k = keyOf(d);
      html += `<i class="c l${lv(counts[i])}${k === today ? ' today' : ''}" style="grid-column:${w + c0};grid-row:${r + r0};--i:${w}" data-day="${k}" data-n="${counts[i]}"></i>`;
    });
    const cols = mini ? `repeat(${weeks},1fr)` : `28px repeat(${weeks},13px)`;
    return `<div class="cp-hm${mini ? ' mini' : ''}${RM ? '' : ' anim'}" style="grid-template-columns:${cols}">${html}</div>`;
  }
  function yearStreak(year) {
    let best = 0, cur = 0, prev = null;
    Object.keys(HM).filter(d => d.startsWith(year) && HM[d][0] > 0).sort().forEach(d => {
      const t0 = dayDate(d).getTime();
      cur = prev !== null && Math.round((t0 - prev) / 864e5) === 1 ? cur + 1 : 1;
      best = Math.max(best, cur); prev = t0;
    });
    return best;
  }

  // ── popouts & tooltip ─────────────────────────────────────────────
  const POP = { anchor: null };
  const popOpen = () => { const p = $('#cp-pop'); return !!(p && !p.hidden); };
  function showPop(anchor, html) {
    const p = $('#cp-pop');
    if (!p || !anchor) return;
    p.innerHTML = html; p.hidden = false;
    p.style.left = '0px'; p.style.top = '0px';
    const a = anchor.getBoundingClientRect(), r = p.getBoundingClientRect();
    const vw = window.innerWidth, vh = window.innerHeight, m = 12;
    const fr = S.open && anchor.closest('#cp-frame') ? $('#cp-frame').getBoundingClientRect() : null;
    let left = a.right + 12, top = a.top + a.height / 2 - r.height / 2, ox = 'left';
    if (fr && fr.right + 16 + r.width <= vw - m) left = fr.right + 16;            // beside the card
    else if (fr && fr.left - 16 - r.width >= m) { left = fr.left - 16 - r.width; ox = 'right'; }
    else if (left + r.width > vw - m) { left = a.left - r.width - 12; ox = 'right'; }
    if (left < m) {                                   // no room beside: go below/above
      left = Math.min(Math.max(m, a.left + a.width / 2 - r.width / 2), vw - r.width - m); ox = 'center';
      top = a.bottom + 10;
      if (top + r.height > vh - m) top = a.top - r.height - 10;
    }
    top = Math.min(Math.max(m, top), Math.max(m, vh - r.height - m));
    p.style.left = left + 'px'; p.style.top = top + 'px'; p.style.setProperty('--ox', ox);
    p.style.animation = 'none'; void p.offsetWidth; p.style.animation = '';
    POP.anchor = anchor;
    if (S.open) S.popPause = true;
    const x = $('.cp-pop-x', p); if (x) x.focus({ preventScroll: true });
  }
  function closePop(noFocus) {
    const p = $('#cp-pop');
    if (!p || p.hidden) return;
    p.hidden = true; p.innerHTML = ''; S.popPause = false;
    const a = POP.anchor; POP.anchor = null;
    if (!noFocus && a && a.isConnected && a.focus) { try { a.focus({ preventScroll: true }); } catch (e) { /* ignore */ } }
  }
  CP.closePop = closePop;
  const popHead = (icon, title, sub) =>
    `<div class="cp-pop-head">${icon}<div style="min-width:0"><div class="t">${title}</div>${sub ? `<div class="s">${sub}</div>` : ''}</div>` +
    `<button class="cp-pop-x" type="button" data-act="close-pop" aria-label="${t('close')}">✕</button></div>`;
  function popPerson(p, y) {
    const pm = PPL[p.id] || {}, nm = nameOf(p);
    return popHead(avatarHtml(p.id, nm, 54), E(nm), pm.username ? '@' + E(pm.username) : '') +
      `<div class="cp-pop-body"><div class="cp-pop-stats">` +
      `<div><b>${nf(p.msgs)}</b><span>${t('msgs_in', { y: y.year })}</span></div>` +
      `<div><b>${p.call_ms ? hrs(p.call_ms) + 'h' : '—'}</b><span>${t('call_time')}</span></div>` +
      `<div><b>${nf(p.calls || 0)}</b><span>${t('calls')}</span></div>` +
      `<div><b>${p.since ? E(fmtDay(p.since, { month: 'short', year: 'numeric' })) : '—'}</b><span>${t('first_dm')}</span></div></div>` +
      `<div class="cp-pop-lbl">${t('per_month', { y: y.year })}</div>${spark((y.spark || {})[p.ch])}` +
      `<button class="cp-pop-btn" type="button" data-act="open" data-ch="${E(p.ch)}">💬 ${t('open_chat')}</button></div>`;
  }
  function popGroup(g, y) {
    return popHead('<div style="font-size:34px">👥</div>', E(g.name), t('crew_meta', { n: nf(g.msgs), m: g.members })) +
      `<div class="cp-pop-body"><div class="cp-pop-stats">` +
      `<div><b>${nf(g.msgs)}</b><span>${t('msgs_in', { y: y.year })}</span></div>` +
      `<div><b>${g.call_ms ? hrs(g.call_ms) + 'h' : '—'}</b><span>${t('call_time')}</span></div></div>` +
      `<div class="cp-pop-lbl">${t('per_month', { y: y.year })}</div>${spark((y.spark || {})[g.ch])}` +
      `<button class="cp-pop-btn" type="button" data-act="open" data-ch="${E(g.ch)}">💬 ${t('open_chat')}</button></div>`;
  }
  function popServer(s, y) {
    const key = 'g:' + (s.gid || s.name);
    const top = (y.top_channels || []).find(c => (s.gid && c.gid === s.gid) || (!s.gid && c.server === s.name));
    const canDetail = s.gid && (typeof SERVERS !== 'undefined') && SERVERS[s.gid] && has('openSrvDetail');
    return popHead(srvIcon(s.gid, s.name, 46).replace('class="si"', 'class="si" style="border-radius:14px"'), E(s.name), '') +
      `<div class="cp-pop-body"><div class="cp-pop-stats">` +
      `<div><b>${nf(s.msgs)}</b><span>${t('msgs_in', { y: y.year })}</span></div>` +
      `<div><b>${s.voice_ms ? hrs(s.voice_ms) : '—'}</b><span>${t('voice_h')}</span></div></div>` +
      `<div class="cp-pop-lbl">${t('per_month', { y: y.year })}</div>${spark((y.spark || {})[key])}` +
      (top ? `<button class="cp-pop-btn" type="button" data-act="open" data-ch="${E(top.ch)}"># ${t('open_top_ch', { c: top.name })}</button>` : '') +
      (canDetail ? `<button class="cp-pop-btn ghost" type="button" data-act="srvdetail" data-gid="${E(s.gid)}" data-name="${E(s.name)}">ℹ️ ${t('srv_detail')}</button>` : '') +
      `</div>`;
  }
  function popDay(day) {
    const rec = HM[day] || [0, []];
    const rows = (rec[1] || []).map(([c, n]) =>
      `<button class="cp-pop-row" type="button" data-act="open" data-ch="${E(c)}" data-day="${E(day)}">` +
      `<span>${chIcon(c)}</span><span class="n">${E(chName(c))}${CH[c] && CH[c].type !== 'DM' && CH[c].server ? ' · ' + E(CH[c].server) : ''}</span><span class="c">${nf(n)}</span></button>`).join('');
    return popHead('<div style="font-size:30px">📅</div>',
      E(fmtDay(day, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })), t('n_msgs', { n: nf(rec[0]) })) +
      `<div class="cp-pop-body">${rows ? `<div class="cp-pop-lbl">${t('top_channels_day')}</div><div class="cp-pop-list">${rows}</div>` : ''}</div>`;
  }
  const TIP = { el: null };
  function tip(text, x, y) {
    const el = TIP.el || (TIP.el = $('#cp-tip'));
    if (!el) return;
    if (text == null) { el.hidden = true; return; }
    el.textContent = text; el.hidden = false;
    const r = el.getBoundingClientRect();
    el.style.left = Math.min(window.innerWidth - r.width - 8, Math.max(8, x - r.width / 2)) + 'px';
    el.style.top = Math.max(8, y - r.height - 12) + 'px';
  }

  // ── jump to a channel / day / message ─────────────────────────────
  function openChannelAt(chId, o) {
    o = o || {};
    const ch = CH[chId];
    if (!ch || !has('openCh')) { if (has('showToast')) showToast(tx('ch_missing')); return; }
    closePop(true);
    if (S.open) close(false);
    openCh(ch);
    if (o.day && has('applyDateRange')) {
      _drp.selStart = o.day; _drp.selEnd = o.day;
      applyDateRange();
    }
    if (o.mid) jumpTo(o.mid);
  }
  function jumpTo(mid) {
    const all = filterMessagesByDate(getMsgs(curCh.id));
    const idx = all.findIndex(m => m.id === mid);
    if (idx < 0) { if (has('showToast')) showToast(tx('msg_missing')); return; }
    const page = Math.floor((all.length - 1 - idx) / PER_PAGE) + 1;
    if (page !== curPage) {
      curPage = page;
      const a = $('#msgs');
      a.innerHTML = ''; delete a.dataset.prevDate; delete a.dataset.prevTsMs;
      renderMsgs();
    }
    requestAnimationFrame(() => requestAnimationFrame(() => {
      const sel = window.CSS && CSS.escape ? CSS.escape(mid) : mid;
      const row = document.querySelector('#msgs .msg[data-mid="' + sel + '"]');
      if (!row) return;
      row.scrollIntoView({ block: 'center', behavior: RM ? 'auto' : 'smooth' });
      row.classList.remove('cp-flash'); void row.offsetWidth; row.classList.add('cp-flash');
      setTimeout(() => row.classList.remove('cp-flash'), 2800);
    }));
  }
  CP.openChannelAt = openChannelAt;
  CP.onDateRange = function () {
    const g = $('#hdr-center-group');
    if (!g || typeof dateRange === 'undefined') return;
    let chip = $('#cp-datechip');
    const active = !!(dateRange.start || dateRange.end);
    const cnt = $('#hdr-cnt-el');
    if (!active) {
      if (chip) chip.remove();
      if (cnt && curCh) cnt.textContent = nf(curCh.count) + ' ' + (lang() === 'el' ? 'μηνύματα' : 'messages');
      return;
    }
    if (!chip) { chip = document.createElement('span'); chip.id = 'cp-datechip'; chip.className = 'cp-datechip'; g.appendChild(chip); }
    const a = (dateRange.start || '').slice(0, 10), b = (dateRange.end || '').slice(0, 10);
    const label = a && a === b ? fmtDay(a) : (a ? fmtShort(a) : '…') + ' – ' + (b ? fmtShort(b) : '…');
    chip.innerHTML = '📅 ' + E(label) + ` <button type="button" aria-label="${t('clear_filter')}" title="${t('clear_filter')}">✕</button>`;
    chip.querySelector('button').onclick = () => clearDateRange();
    if (cnt && curCh) cnt.textContent = nf(filterMessagesByDate(getMsgs(curCh.id)).length) + ' / ' + nf(curCh.count);
  };
  CP.onOpenCh = function () { CP.onDateRange(); };

  // ── story engine ──────────────────────────────────────────────────
  const S = { open: false, year: null, slides: [], i: 0, el: null, elapsed: 0, last: 0, raf: 0,
    paused: false, hold: false, popPause: false, hidden: false, lastFocus: null,
    shareHide: false, shareUrl: '', shareBlob: null };
  const isPaused = () => S.paused || S.hold || S.popPause || S.hidden;
  function defaultYear() {
    const now = String(new Date().getFullYear());
    const ok = y => { const d = DATA.data[y]; return d && (d.msgs >= 50 || (d.voice && d.voice.ms > 0)); };
    if (YEARS.includes(now) && ok(now)) return now;
    for (let i = YEARS.length - 1; i >= 0; i--) if (ok(YEARS[i])) return YEARS[i];
    return YEARS[YEARS.length - 1];
  }
  function loop(now) {
    if (!S.open) return;
    const dt = S.last ? Math.min(100, now - S.last) : 0;
    S.last = now;
    const sl = S.slides[S.i];
    if (sl && !isPaused() && isFinite(sl.dur)) {
      S.elapsed += dt;
      if (S.elapsed >= sl.dur) next(true);
    }
    paintProgress();
    S.raf = requestAnimationFrame(loop);
  }
  function paintProgress() {
    $$('#cp-progress .cp-seg > i').forEach((bar, j) => {
      const sl = S.slides[j];
      const w = j < S.i ? 100 : j > S.i ? 0 : (isFinite(sl.dur) ? Math.min(100, (S.elapsed / sl.dur) * 100) : 100);
      bar.style.width = w + '%';
    });
  }
  function go(i, dir) {
    if (i < 0 || i >= S.slides.length) return;
    closePop(true);
    const stage = $('#cp-stage'), old = S.el, back = dir < 0, sl = S.slides[i];
    const el = document.createElement('section');
    el.className = 'cp-slide' + (dir === 0 ? '' : ' enter') + (back ? ' back' : '');
    el.dataset.theme = sl.theme;
    el.setAttribute('aria-roledescription', 'slide');
    el.setAttribute('aria-label', `${i + 1} / ${S.slides.length}: ${sl.title()}`);
    el.innerHTML = '<div class="cp-blob b1"></div><div class="cp-blob b2"></div>' + sl.html();
    stage.appendChild(el);
    if (old) {
      old.classList.remove('enter', 'back');
      old.classList.add('leave');
      if (back) old.classList.add('back');
      setTimeout(() => old.remove(), RM || dir === 0 ? 0 : 470);
    }
    S.el = el; S.i = i; S.elapsed = 0; S.last = 0;
    $('#cp-live').textContent = `${sl.title()} — ${i + 1} / ${S.slides.length}`;
    $('#cp-prev').disabled = i === 0;
    $('#cp-next').disabled = i === S.slides.length - 1;
    try { if (sl.after) sl.after(el); } catch (e) { console.error('[Checkpoint]', e); }
    countUps(el);
    paintProgress();
  }
  function next(auto) { if (S.i < S.slides.length - 1) go(S.i + 1, 1); else if (!auto) S.elapsed = 0; }
  function prev() { if (S.i > 0) go(S.i - 1, -1); else S.elapsed = 0; }
  function setPaused(v) {
    S.paused = v;
    const b = $('#cp-pause');
    if (b) { b.textContent = v ? '▶' : '⏸'; b.setAttribute('aria-label', tx(v ? 'play' : 'pause')); b.title = tx(v ? 'play' : 'pause'); }
  }
  function fillYearSelect() {
    const sel = $('#cp-year');
    sel.innerHTML = YEARS.slice().reverse().map(y => `<option value="${E(y)}">${E(y)}</option>`).join('');
    sel.value = S.year || defaultYear();
    sel.setAttribute('aria-label', 'Year');
  }
  function setYear(year) {
    S.year = year;
    const y = DATA.data[year];
    S.slides = buildSlides(y);
    $('#cp-year').value = year;
    const pt = $('#cp-partial');
    if (y.partial) { pt.hidden = false; pt.textContent = tx('until', { d: fmtShort(y.range[1]) }); } else pt.hidden = true;
    $('#cp-progress').innerHTML = S.slides.map((s, j) =>
      `<div class="cp-seg" data-j="${j}" title="${E(s.title())}"><i></i></div>`).join('');
    if (S.shareUrl) { URL.revokeObjectURL(S.shareUrl); S.shareUrl = ''; S.shareBlob = null; }
    go(0, 1);
  }
  function labelControls() {
    const set = (id, k, txt) => { const b = $(id); if (!b) return; b.setAttribute('aria-label', tx(k)); b.title = tx(k); if (txt) b.textContent = txt; };
    set('#cp-close', 'close', '✕'); set('#cp-prev', 'prev', '‹'); set('#cp-next', 'next', '›');
    setPaused(S.paused);
  }
  function open(year) {
    if (!YEARS.length) return;
    const ov = $('#cp');
    S.lastFocus = document.activeElement;
    ov.hidden = false; ov.classList.remove('closing');
    requestAnimationFrame(() => ov.classList.add('open'));
    const app = $('#app'); if (app) app.inert = true;
    S.open = true; S.hold = false; S.popPause = false; S.hidden = document.hidden;
    try { localStorage.setItem('cp-seen', '1'); } catch (e) { /* ignore */ }
    const nb = $('#rail-cp-wrap .cp-new'); if (nb) nb.remove();
    labelControls(); setPaused(false);
    S.year = year || defaultYear();
    fillYearSelect(); setYear(S.year);
    cancelAnimationFrame(S.raf); S.last = 0; S.raf = requestAnimationFrame(loop);
    document.addEventListener('keydown', onKey, true);
    // Focus the card itself (not a button) so Space pauses instead of pressing ✕
    setTimeout(() => { const f = $('#cp-frame'); if (f) f.focus({ preventScroll: true }); }, 80);
  }
  function close(restoreFocus) {
    if (!S.open) return;
    S.open = false; closePop(true); cancelAnimationFrame(S.raf);
    document.removeEventListener('keydown', onKey, true);
    const ov = $('#cp');
    ov.classList.remove('open'); ov.classList.add('closing');
    const app = $('#app'); if (app) app.inert = false;
    setTimeout(() => { if (S.open) return; ov.hidden = true; ov.classList.remove('closing'); $('#cp-stage').innerHTML = ''; S.el = null; }, RM ? 0 : 300);
    if (restoreFocus !== false && S.lastFocus && S.lastFocus.focus) { try { S.lastFocus.focus({ preventScroll: true }); } catch (e) { /* ignore */ } }
  }
  CP.open = open; CP.close = close;
  CP.next = () => next(); CP.prev = () => prev();
  CP.togglePause = () => setPaused(!S.paused);
  CP.save = () => saveShare();
  CP.state = () => ({ open: S.open, paused: S.paused, year: S.year,
    key: S.slides[S.i] ? S.slides[S.i].key : null, hasYears: YEARS.length > 0 });
  function onKey(e) {
    if (!S.open) return;
    const tag = (e.target && e.target.tagName) || '';
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); if (popOpen()) closePop(); else close(); return; }
    if (tag === 'SELECT' || tag === 'INPUT') return;
    if (e.key === 'Enter' && tag !== 'BUTTON') {
      const a = e.target.closest && e.target.closest('[data-act]');
      if (a) { e.preventDefault(); act(a); }
      return;
    }
    if (e.key === 'ArrowRight' || e.key === 'PageDown') { e.preventDefault(); next(); }
    else if (e.key === 'ArrowLeft' || e.key === 'PageUp') { e.preventDefault(); prev(); }
    else if (e.key === 'Home') { e.preventDefault(); go(0, -1); }
    else if (e.key === 'End') { e.preventDefault(); go(S.slides.length - 1, 1); }
    else if (e.key === ' ' && tag !== 'BUTTON') { e.preventDefault(); setPaused(!S.paused); }
  }

  // ── slides ────────────────────────────────────────────────────────
  function barsHtml(vals) {
    const mx = Math.max(1, ...vals), mon = MON();
    return `<div class="cp-bars">${vals.map((v, i) =>
      `<i class="${v === mx && v ? 'peak' : ''}" style="--h:${Math.max(3, (v / mx) * 100)}%;--i:${i}" title="${E(mon[i])}: ${nf(v)}"></i>`).join('')}</div>` +
      `<div class="cp-bars-l">${mon.map(m => `<span>${E(m)}</span>`).join('')}</div>`;
  }
  function clockSvg(hours) {
    const mx = Math.max(1, ...hours), peak = hours.indexOf(Math.max(...hours));
    let s = '<svg viewBox="-130 -130 260 260" aria-hidden="true">';
    hours.forEach((v, h) => {
      const a = (h / 24) * Math.PI * 2 - Math.PI / 2, r0 = 48, len = 6 + (v / mx) * 62;
      const x1 = Math.cos(a) * r0, y1 = Math.sin(a) * r0, x2 = Math.cos(a) * (r0 + len), y2 = Math.sin(a) * (r0 + len);
      s += `<line class="ray${h === peak && v ? ' peak' : ''}" x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" style="--len:${len.toFixed(1)};--i:${h}"/>`;
    });
    [0, 6, 12, 18].forEach(h => {
      const a = (h / 24) * Math.PI * 2 - Math.PI / 2;
      s += `<text class="tick" x="${(Math.cos(a) * 124).toFixed(1)}" y="${(Math.sin(a) * 124 + 4).toFixed(1)}" text-anchor="middle">${pad(h)}</text>`;
    });
    return s + '</svg>';
  }
  const card = (e, v, k, extra) => `<div class="cp-card${extra ? ' ' + extra : ''}">${e ? `<div class="e">${e}</div>` : ''}<div class="v">${v}</div><div class="k">${k}</div></div>`;

  function buildSlides(y) {
    const L = [];
    const name = USER.global_name || USER.username || '';
    const P = persona(y);
    // 1 ─ intro
    L.push({ key: 'intro', theme: 'intro', dur: 5500, title: () => tx('s_intro_t', { y: y.year }),
      html: () => {
        const bg = heroAvatarCss();
        return `<div class="cp-av cp-pop-in"${bg ? ` style="background-image:${E(bg)}"` : ''}>${bg ? '' : E(initials(name))}</div>` +
          `<div class="cp-kicker cp-a" style="--d:250">${t('k_checkpoint')}</div>` +
          `<div class="cp-year-big cp-a" style="--d:380">${E(y.year)}</div>` +
          `<div class="cp-h1 cp-a" style="--d:560">${t('s_intro_h', { name })}</div>` +
          `<div class="cp-sub cp-a" style="--d:740">${t('s_intro_sub', { n: nf(y.msgs), d: nf(y.active_days) })}</div>` +
          `<div class="cp-hint">${t('hint_tap')}</div>`;
      },
      after: () => setTimeout(() => S.open && confetti(170), 450) });
    // 2 ─ messages
    const delta = y.prev && y.prev.msgs ? Math.round(((y.msgs - y.prev.msgs) / y.prev.msgs) * 100) : null;
    L.push({ key: 'msgs', theme: 'msgs', dur: 8000, title: () => tx('s_msgs_t'),
      html: () => `<div class="cp-kicker cp-a">${t('s_msgs_k', { y: y.year })}</div>` +
        `<div class="cp-big cp-a" style="--d:120" data-count="${y.msgs}">0</div>` +
        `<div class="cp-h2 cp-a" style="--d:220">${t('messages')}</div>` +
        (delta !== null ? `<div class="cp-pill ${delta >= 0 ? 'up' : 'down'} cp-a" style="--d:420">${delta >= 0 ? '▲' : '▼'} ${Math.abs(delta)}% ${t('vs_prev', { y: y.prev.year })}</div>` : '') +
        `<div class="cp-grid cp-a" style="--d:620">` +
        card('📝', `<span data-count="${y.words}">0</span>`, t('words')) +
        card('📆', nf(y.active_days), t('active_days')) +
        card('⚡', nf(y.active_days ? y.msgs / y.active_days : 0), t('per_day')) +
        card('📎', nf(y.attachments), t('attachments')) + `</div>` +
        `<div class="cp-a" style="--d:820">${barsHtml(y.monthly || [])}</div>` });
    // 3 ─ rhythm
    if (y.active_days) L.push({ key: 'rhythm', theme: 'rhythm', dur: 8500, title: () => tx('s_rhythm_t'),
      html: () => `<div class="cp-kicker cp-a">${t('s_rhythm_k')}</div>` +
        `<div class="cp-h1 cp-a" style="--d:120">${t('s_rhythm_h', { n: nf(y.active_days) })}</div>` +
        `<div class="cp-grid cp-a" style="--d:300">` +
        (y.busiest ? `<div class="cp-card click" data-act="day" data-day="${E(y.busiest[0])}" tabindex="0" role="button"><div class="e">📈</div><div class="v">${t('n_msgs', { n: nf(y.busiest[1]) })}</div><div class="k">${t('busiest_day', { d: fmtDay(y.busiest[0], { weekday: 'long', day: 'numeric', month: 'long' }) })}</div></div>` : '') +
        (y.streak && y.streak.len ? card('🔥', t('n_days', { n: nf(y.streak.len) }), t('streak_k', { a: fmtShort(y.streak.start), b: fmtShort(y.streak.end) })) : '') +
        `</div><div class="cp-a" style="--d:480">${heatmapHtml(y.year, true)}</div>` +
        `<div class="cp-small cp-a" style="--d:650">${t('s_rhythm_foot')}</div>` });
    // 4 ─ clock + persona
    if (y.msgs) L.push({ key: 'clock', theme: 'clock', dur: 9500, title: () => tx('s_clock_t'),
      html: () => {
        const H = y.hours || new Array(24).fill(0), W = y.weekdays || new Array(7).fill(0);
        const peak = H.indexOf(Math.max(...H)), wmx = Math.max(1, ...W), wd = WD();
        return `<div class="cp-kicker cp-a">${t('s_clock_k')}</div>` +
          `<div class="cp-clock cp-a" style="--d:80">${clockSvg(H)}<div class="cp-clock-c"><div><b>${pad(peak)}:00</b><span>${t('peak_hour')}</span></div></div></div>` +
          `<div class="cp-wd cp-a" style="--d:250">${W.map((v, i) => `<div><i class="${v === wmx ? 'peak' : ''}" style="--h:${Math.max(6, (v / wmx) * 100)}%;--i:${i}"></i><span>${E(wd[i])}</span></div>`).join('')}</div>` +
          `<div class="cp-persona" style="--d:1600"><div class="pe">${P.e}</div><div class="pt">${E(P.title)}</div><div class="pd">${E(P.desc)}</div>` +
          (P.traits.length ? `<div class="cp-traits">${P.traits.map(x => `<span class="cp-trait">${E(x)}</span>`).join('')}</div>` : '') + `</div>`;
      } });
    // 5 ─ voice
    const v = y.voice;
    if (v && v.ms > 0) L.push({ key: 'voice', theme: 'voice', dur: 9000, title: () => tx('s_voice_t'),
      html: () => {
        const talk = (v.speaking_ms || 0) + (v.listening_ms || 0);
        const sp = talk ? Math.round((v.speaking_ms / talk) * 100) : 0;
        const dmp = v.ms ? Math.round((v.dm_ms / v.ms) * 100) : 0;
        const lg = v.longest || {};
        return `<div class="cp-kicker cp-a">${t('s_voice_k')}</div>` +
          `<div class="cp-big cp-a" style="--d:120" data-count="${(v.ms / 3600000).toFixed(1)}" data-dec="${v.ms < 36000000 ? 1 : 0}">0</div>` +
          `<div class="cp-h2 cp-a" style="--d:220">${t('hours_in_voice')}</div>` +
          `<div class="cp-sub cp-a" style="--d:320">${v.ms >= 86400000 ? t('voice_days', { n: nf1(v.ms / 86400000) }) : t('voice_min', { n: nf(v.ms / 60000) })}</div>` +
          `<div class="cp-grid cp-a" style="--d:520">` +
          card('🎧', nf(v.sessions), t('sessions')) +
          (lg.ms ? card('⏱️', E(dur(lg.ms)), t('longest_call') + (lg.where ? ' · ' + E(lg.where) : '') + (lg.ts ? ' · ' + E(fmtShort(lg.ts)) : '')) : '') +
          (v.stream_ms ? card('📺', hrs(v.stream_ms) + 'h', t('golive')) : '') +
          (v.dm_ms && v.server_ms ? '' : card('📞', hrs(v.dm_ms || v.server_ms) + 'h', v.dm_ms ? t('dm_calls') : t('server_voice'))) +
          `</div>` +
          (v.dm_ms && v.server_ms ? `<div class="cp-a" style="--d:760"><div class="cp-split"><i style="width:${dmp}%;background:#fff"></i><i style="width:${100 - dmp}%;background:rgba(255,255,255,.42)"></i></div>` +
            `<div class="cp-split-l"><span>📞 ${hrs(v.dm_ms)}h ${t('dm_calls')}</span><span>🔊 ${hrs(v.server_ms)}h ${t('server_voice')}</span></div></div>` : '') +
          (talk ? `<div class="cp-a" style="--d:900"><div class="cp-split"><i style="width:${sp}%;background:#a7f3d0"></i><i style="width:${100 - sp}%;background:rgba(167,243,208,.35)"></i></div>` +
            `<div class="cp-split-l"><span>🗣️ ${t('talked')} ${sp}%</span><span>👂 ${t('listened')} ${100 - sp}%</span></div></div>` : '');
      } });
    // 6 ─ sidekick
    const ppl = y.people || [];
    if (ppl[0]) {
      const p = ppl[0];
      L.push({ key: 'sidekick', theme: 'sidekick', dur: 9000, title: () => tx('s_side_t'),
        html: () => `<div class="cp-kicker cp-a">${t('s_side_k')}</div>` +
          `<div class="cp-h1 cp-a" style="--d:100">${t('s_side_h')}</div>` +
          `<div class="cp-flip cp-a" style="--d:240" data-act="flip" tabindex="0" role="button" aria-label="${t('reveal')}"><div class="cp-flip-in">` +
          `<div class="cp-face front"><div class="qm">?</div><div class="cp-small">${t('tap_reveal')}</div></div>` +
          `<div class="cp-face back click" data-act="person" data-i="0">${avatarHtml(p.id, nameOf(p), 104)}<div class="nm">${E(nameOf(p))}</div>` +
          `<div class="st"><div><b>${nf(p.msgs)}</b>${t('messages')}</div>${p.call_ms ? `<div><b>${hrs(p.call_ms)}</b>${t('h_calls')}</div>` : ''}</div>` +
          (p.since ? `<div class="cp-small">${t('since', { d: fmtDay(p.since, { month: 'long', year: 'numeric' }) })}</div>` : '') +
          `</div></div></div><div class="cp-small cp-a" style="--d:520">${t('side_note')}</div>`,
        after: el => setTimeout(() => {
          const f = $('.cp-flip', el);
          if (f && el.isConnected && !f.classList.contains('flipped')) { f.classList.add('flipped'); confetti(90); }
        }, RM ? 0 : 1600) });
    }
    // 7 ─ squad
    const squad = ppl.slice(1, 4), crew = (y.groups || [])[0];
    if (squad.length || crew) L.push({ key: 'squad', theme: 'squad', dur: 9000, title: () => tx('s_squad_t'),
      html: () => `<div class="cp-kicker cp-a">${t('s_squad_k')}</div>` +
        `<div class="cp-h1 cp-a" style="--d:100">${t('s_squad_h')}</div>` +
        (squad.length ? `<div class="cp-squad">${squad.map((p, i) =>
          `<div class="cp-mate click cp-pop-in" style="--d:${330 + i * 200}" data-act="person" data-i="${i + 1}" tabindex="0" role="button">` +
          `<span class="rk">#${i + 2}</span>${avatarHtml(p.id, nameOf(p), 60)}<div class="nm">${E(nameOf(p))}</div>` +
          `<div class="mt">${t('n_msgs_short', { n: nf(p.msgs) })}${p.call_ms ? ' · ' + hrs(p.call_ms) + 'h' : ''}</div></div>`).join('')}</div>` : '') +
        (crew ? `<div class="cp-card cp-crew click cp-a" style="--d:${420 + squad.length * 200}" data-act="group" data-i="0" tabindex="0" role="button">` +
          `<div class="ce">👥</div><div style="min-width:0"><div class="k">${t('your_crew')}</div><div class="v" style="font-size:18px">${E(crew.name)}</div>` +
          `<div class="k">${t('crew_meta', { n: nf(crew.msgs), m: crew.members })}</div></div></div>` : '') +
        `<div class="cp-small cp-a" style="--d:1200">${t('squad_note')}</div>` });
    // 8 ─ servers
    const srvs = y.top_servers || [];
    if (srvs.length) {
      const score = s => s.msgs + s.voice_ms / 60000, mx = Math.max(1, ...srvs.map(score));
      L.push({ key: 'servers', theme: 'servers', dur: 9000, title: () => tx('s_srv_t'),
        html: () => `<div class="cp-kicker cp-a">${t('s_srv_k')}</div>` +
          `<div class="cp-h1 cp-a" style="--d:100">${t('s_srv_h', { name: srvs[0].name })}</div>` +
          `<div class="cp-srvs">${srvs.map((s, i) =>
            `<div class="cp-srv click cp-a" style="--d:${240 + i * 110}" data-act="server" data-i="${i}" tabindex="0" role="button">${srvIcon(s.gid, s.name, 40)}` +
            `<div class="sn"><span>${E(s.name)}</span><span>${t('n_msgs_short', { n: nf(s.msgs) })}${s.voice_ms ? ' · 🎙️ ' + hrs(s.voice_ms) + 'h' : ''}</span></div>` +
            `<div class="cp-hbar"><i style="--w:${Math.max(4, (score(s) / mx) * 100)}%;--i:${i}"></i></div></div>`).join('')}</div>` +
          (y.hangout ? `<div class="cp-card cp-a" style="--d:${320 + srvs.length * 110}" ><div class="k">🛋️ ${t('hangout')}</div>` +
            `<div class="v" style="font-size:17px">🔊 ${E(y.hangout.name || tx('voice_channel'))}${y.hangout.server ? ' · ' + E(y.hangout.server) : ''}</div>` +
            `<div class="k">${t('hangout_meta', { h: hrs(y.hangout.ms), n: nf(y.hangout.n) })}</div></div>` : '') });
    }
    // 9 ─ emoji & words
    const em = y.emoji || [], wds = y.words_top || [];
    if (em.length || wds.length) L.push({ key: 'emoji', theme: 'emoji', dur: 9000, title: () => tx('s_emo_t'),
      html: () => {
        const top = em.slice(0, 3), order = [1, 0, 2].filter(i => top[i]);
        return `<div class="cp-kicker cp-a">${t('s_emo_k')}</div>` +
          `<div class="cp-h1 cp-a" style="--d:100">${em.length ? t('s_emo_h') : t('s_words_h')}</div>` +
          (top.length ? `<div class="cp-podium">${order.map(i =>
            `<div class="cp-pod"><div class="pe" style="--d:${[600, 300, 0][i]}">${emo(top[i][0])}</div>` +
            `<div class="pb" style="--h:${[150, 108, 78][i]}px;--d:${[300, 150, 0][i]}"><b>${i + 1}</b><span>${nf(top[i][1])}×</span></div></div>`).join('')}</div>` : '') +
          (em.length > 3 ? `<div class="cp-small cp-a" style="--d:1150">${em.slice(3, 8).map(x => emo(x[0]) + ' ' + nf(x[1])).join(' &nbsp;·&nbsp; ')}</div>` : '') +
          (wds.length ? `<div class="cp-pop-lbl cp-a" style="--d:1250">${t('top_words')}</div><div class="cp-chips">${wds.slice(0, 14).map((w, i) =>
            `<span class="cp-chip" style="--i:${i};--s:${(1.25 - i * 0.03).toFixed(2)}">${E(w[0])}<small>${nf(w[1])}</small></span>`).join('')}</div>` : '');
      } });
    // 10 ─ games
    const gm = y.games || [];
    if (gm.length) L.push({ key: 'games', theme: 'games', dur: 8000, title: () => tx('s_games_t'),
      html: () => `<div class="cp-kicker cp-a">${t('s_games_k')}</div>` +
        `<div class="cp-h1 cp-a" style="--d:100">${t('s_games_h', { name: gameName(gm[0]) })}</div>` +
        `<div class="cp-glist">${gm.map((g, i) => `<div class="cp-grow cp-a" style="--d:${240 + i * 120}">${gameIcon(g, 44)}` +
          `<div class="gn">${E(gameName(g))}</div><div class="gh">${nf1(g.hours)}h<small>${t('total_lbl')}</small></div></div>`).join('')}</div>` +
        `<div class="cp-small cp-a" style="--d:${300 + gm.length * 120}">${t('games_note', { y: y.year })}</div>` });
    // 11 ─ fun facts
    const ev = y.events || {}, facts = [];
    const f = (e, n, k) => { if (n) facts.push(card(e, nf(n), k)); };
    f('😂', y.laughs, t('f_laughs'));
    f('❓', y.questions, t('f_questions'));
    f('📢', y.caps, t('f_caps'));
    if (y.links) facts.push(card('🔗', nf(y.links), y.domains && y.domains[0] ? t('f_links', { d: y.domains[0][0] }) : t('f_links0')));
    f('👍', ev.add_reaction, t('f_react'));
    f('📱', ev.app_opened, t('f_opens'));
    f('✏️', ev.message_edited, t('f_edits'));
    f('⚡', (ev.slash_command_used || 0) + (ev.application_command_used || 0), t('f_slash'));
    if (facts.length < 6) f('📎', y.attachments, t('f_att'));
    const wide = [];
    const mn = (y.mentions || [])[0];
    if (mn && mn[1]) wide.push(`<div class="cp-card wide"><div class="k">@ ${t('f_mention', { name: mn[1], n: nf(mn[2]) })}</div></div>`);
    if (y.longest && y.longest.len > 40) wide.push(`<div class="cp-card wide click" data-act="msg" data-ch="${E(y.longest.ch)}" data-mid="${E(y.longest.id)}" tabindex="0" role="button">` +
      `<div class="k">💬 ${t('f_longest', { n: nf(y.longest.len) })}</div><div class="cp-q">“${E(y.longest.preview)}”</div></div>`);
    else if (y.first && y.first.preview) wide.push(`<div class="cp-card wide click" data-act="msg" data-ch="${E(y.first.ch)}" data-mid="${E(y.first.id)}" tabindex="0" role="button">` +
      `<div class="k">🌱 ${t('f_first', { y: y.year, d: fmtShort(y.first.ts) })}</div><div class="cp-q">“${E(y.first.preview)}”</div></div>`);
    if (facts.length >= 2) L.push({ key: 'fun', theme: 'fun', dur: 9500, title: () => tx('s_fun_t'),
      html: () => `<div class="cp-kicker cp-a">${t('s_fun_k')}</div>` +
        `<div class="cp-h1 cp-a" style="--d:100">${t('s_fun_h')}</div>` +
        `<div class="cp-grid">${facts.slice(0, 6).map((h, i) => h.replace('class="cp-card"', `class="cp-card cp-pop-in" style="--d:${240 + i * 110}"`)).join('')}` +
        wide.map((h, i) => h.replace('class="cp-card wide', `style="--d:${900 + i * 150}" class="cp-a cp-card wide`)).join('') + `</div>` });
    // 12 ─ summary / share card
    L.push({ key: 'summary', theme: 'summary', dur: Infinity, title: () => tx('s_sum_t'),
      html: () => `<div class="cp-kicker cp-a">${t('s_sum_k', { y: y.year })}</div>` +
        `<div class="cp-share cp-a" style="--d:120"><img class="cp-share-img" id="cp-share-img" alt="${t('share_alt', { y: y.year })}">` +
        `<div class="cp-actions"><button class="cp-act" type="button" data-act="save">⬇️ ${t('save_png')}</button>` +
        (canCopy() ? `<button class="cp-act ghost" type="button" data-act="copy">📋 ${t('copy_img')}</button>` : '') +
        `<button class="cp-act ghost" type="button" data-act="replay">↺ ${t('replay')}</button></div>` +
        `<label class="cp-toggle"><input type="checkbox" data-act="hide"${S.shareHide ? ' checked' : ''}> ${t('hide_names')}</label></div>`,
      after: () => { renderShare(y); if (!RM) setTimeout(() => S.open && confetti(120), 300); } });
    return L;
  }

  // ── share card (canvas) ───────────────────────────────────────────
  const canCopy = () => !!(navigator.clipboard && navigator.clipboard.write && window.ClipboardItem);
  function rr(c, x, y, w, h, r) {
    c.beginPath();
    c.moveTo(x + r, y); c.arcTo(x + w, y, x + w, y + h, r); c.arcTo(x + w, y + h, x, y + h, r);
    c.arcTo(x, y + h, x, y, r); c.arcTo(x, y, x + w, y, r); c.closePath();
  }
  function fitText(c, s, maxW) {
    s = String(s || '');
    if (c.measureText(s).width <= maxW) return s;
    while (s.length > 1 && c.measureText(s + '…').width > maxW) s = s.slice(0, -1);
    return s + '…';
  }
  function wrapText(c, s, x, y, maxW, lh, maxLines) {
    const words = String(s || '').split(/\s+/);
    let line = '', n = 0;
    for (let i = 0; i < words.length; i++) {
      const test = line ? line + ' ' + words[i] : words[i];
      if (c.measureText(test).width > maxW && line) {
        if (++n >= maxLines) { c.fillText(fitText(c, line + ' ' + words.slice(i).join(' '), maxW), x, y); return; }
        c.fillText(line, x, y); y += lh; line = words[i];
      } else line = test;
    }
    if (line) c.fillText(line, x, y);
  }
  function loadImg(src) {
    return new Promise(res => {
      if (!src || !src.startsWith('data:')) return res(null);     // only data: URIs keep the canvas exportable
      const im = new Image(); im.onload = () => res(im); im.onerror = () => res(null); im.src = src;
    });
  }
  async function renderShare(y) {
    const img = $('#cp-share-img');
    if (!img) return;
    const W = 1080, H = 1350, cv = document.createElement('canvas');
    cv.width = W; cv.height = H;
    const c = cv.getContext('2d');
    try { if (document.fonts && document.fonts.load) await Promise.race([document.fonts.load('800 60px "Noto Sans"'), new Promise(r => setTimeout(r, 700))]); } catch (e) { /* offline */ }
    const F = (w, s) => `${w} ${s}px "Noto Sans", "Segoe UI", system-ui, sans-serif`;
    const hide = S.shareHide, P = persona(y);
    let g = c.createLinearGradient(0, 0, W, H);
    g.addColorStop(0, '#1e1b4b'); g.addColorStop(0.5, '#3b2a9e'); g.addColorStop(1, '#831843');
    c.fillStyle = g; c.fillRect(0, 0, W, H);
    [[170, 200, 430, 'rgba(88,101,242,.6)'], [960, 1180, 520, 'rgba(235,69,158,.5)'], [930, 260, 320, 'rgba(0,212,255,.28)']].forEach(([x, yy, r, col]) => {
      const rg = c.createRadialGradient(x, yy, 0, x, yy, r); rg.addColorStop(0, col); rg.addColorStop(1, 'rgba(0,0,0,0)');
      c.fillStyle = rg; c.fillRect(0, 0, W, H);
    });
    c.textBaseline = 'alphabetic'; c.textAlign = 'left';
    c.fillStyle = 'rgba(255,255,255,.85)'; c.font = F(800, 34);
    c.fillText('🏁  CHECKPOINT ' + y.year + (y.partial ? '  ·  ' + tx('until', { d: fmtShort(y.range[1]) }) : ''), 80, 112);
    // avatar + name
    const bg = heroAvatarCss();
    const m = /^url\("?(.*?)"?\)$/.exec(bg || '');
    const av = await loadImg(m ? m[1] : '');
    c.save(); c.beginPath(); c.arc(150, 230, 70, 0, Math.PI * 2); c.closePath();
    if (av) { c.clip(); c.drawImage(av, 80, 160, 140, 140); }
    else {
      const ag = c.createLinearGradient(80, 160, 220, 300); ag.addColorStop(0, '#5865f2'); ag.addColorStop(1, '#eb459e');
      c.fillStyle = ag; c.fill(); c.fillStyle = '#fff'; c.font = F(800, 60); c.textAlign = 'center';
      c.fillText(initials(USER.global_name || USER.username), 150, 252); c.textAlign = 'left';
    }
    c.restore();
    c.strokeStyle = 'rgba(255,255,255,.35)'; c.lineWidth = 6; c.beginPath(); c.arc(150, 230, 73, 0, Math.PI * 2); c.stroke();
    c.fillStyle = '#fff'; c.font = F(800, 60);
    c.fillText(fitText(c, hide ? '•••••' : (USER.global_name || USER.username), 760), 250, 232);
    c.fillStyle = 'rgba(255,255,255,.7)'; c.font = F(500, 30);
    c.fillText(fitText(c, hide ? '' : '@' + USER.username, 760), 250, 278);
    // persona
    c.fillStyle = 'rgba(255,255,255,.12)'; rr(c, 80, 340, 920, 190, 36); c.fill();
    c.fillStyle = '#fff'; c.font = F(400, 92); c.fillText(P.e, 112, 470);
    c.fillStyle = '#fff'; c.font = F(800, 50); c.fillText(fitText(c, P.title, 700), 250, 420);
    c.fillStyle = 'rgba(255,255,255,.82)'; c.font = F(500, 27); wrapText(c, P.desc, 250, 466, 710, 36, 2);
    // stats grid
    const topEmoji = (y.emoji || []).map(e => e[0]).find(e => e[0] !== '<') || '—';
    const stats = [
      [nf(y.msgs), tx('messages')], [nf(y.words), tx('words')],
      y.voice && y.voice.ms ? [hrs(y.voice.ms), tx('in_voice')] : [nf(y.active_days), tx('active_days')],
      [nf(y.streak ? y.streak.len : 0), tx('streak')], [topEmoji, tx('top_emoji')],
      [y.busiest ? nf(y.busiest[1]) : '—', tx('best_day')],
    ];
    stats.forEach((s, i) => {
      const x = 80 + (i % 3) * 310, yy = 570 + Math.floor(i / 3) * 190;
      c.fillStyle = 'rgba(255,255,255,.1)'; rr(c, x, yy, 300, 170, 30); c.fill();
      c.fillStyle = '#fff'; c.font = F(800, 58); c.fillText(fitText(c, s[0], 250), x + 28, yy + 90);
      c.fillStyle = 'rgba(255,255,255,.75)'; c.font = F(600, 25); c.fillText(fitText(c, s[1], 250), x + 28, yy + 134);
    });
    // people + server
    const ppl = y.people || [];
    c.fillStyle = 'rgba(255,255,255,.12)'; rr(c, 80, 960, 920, 250, 36); c.fill();
    c.fillStyle = 'rgba(255,255,255,.65)'; c.font = F(800, 22);
    c.fillText(tx('sidekick'), 120, 1010); c.fillText(tx('squad'), 120, 1110);
    c.fillStyle = '#fff'; c.font = F(800, 44);
    c.fillText(fitText(c, ppl[0] ? (hide ? '•••••' : nameOf(ppl[0])) : '—', 820), 120, 1062);
    c.font = F(700, 32);
    const sq = ppl.slice(1, 4).map(p => (hide ? '•••' : nameOf(p))).join('  ·  ') || '—';
    c.fillText(fitText(c, sq, 840), 120, 1158);
    const srv = (y.top_servers || [])[0];
    if (srv) {
      c.fillStyle = 'rgba(255,255,255,.65)'; c.font = F(800, 22); c.textAlign = 'right';
      c.fillText(tx('top_server'), 960, 1010);
      c.fillStyle = '#fff'; c.font = F(700, 30); c.fillText(fitText(c, hide ? '•••••' : srv.name, 380), 960, 1062);
      c.textAlign = 'left';
    }
    c.fillStyle = 'rgba(255,255,255,.55)'; c.font = F(600, 24);
    c.fillText('Discord Archive Viewer  ·  ' + fmtDay(y.range[0], { day: 'numeric', month: 'short' }) + ' – ' + fmtDay(y.range[1]), 80, 1290);
    try {
      cv.toBlob(b => {
        if (!b || !img.isConnected) return;
        if (S.shareUrl) URL.revokeObjectURL(S.shareUrl);
        S.shareUrl = URL.createObjectURL(b); S.shareBlob = b; img.src = S.shareUrl;
      }, 'image/png');
    } catch (e) { console.warn('[Checkpoint] share card export failed', e); }
  }
  function saveShare() {
    if (!S.shareUrl) return;
    const a = document.createElement('a');
    a.href = S.shareUrl; a.download = `checkpoint-${S.year}.png`;
    document.body.appendChild(a); a.click(); a.remove();
    if (has('showToast')) showToast(tx('saved'));
  }
  function copyShare() {
    if (!S.shareBlob || !canCopy()) return;
    navigator.clipboard.write([new ClipboardItem({ 'image/png': S.shareBlob })])
      .then(() => has('showToast') && showToast(tx('copied')), () => has('showToast') && showToast(tx('copy_fail')));
  }

  // ── actions (delegated) ───────────────────────────────────────────
  function act(a) {
    const y = DATA.data[S.year] || {};
    switch (a.dataset.act) {
      case 'flip': a.classList.toggle('flipped'); break;
      case 'person': { const p = (y.people || [])[Number(a.dataset.i)]; if (p) showPop(a, popPerson(p, y)); break; }
      case 'group': { const g = (y.groups || [])[Number(a.dataset.i)]; if (g) showPop(a, popGroup(g, y)); break; }
      case 'server': { const s = (y.top_servers || [])[Number(a.dataset.i)]; if (s) showPop(a, popServer(s, y)); break; }
      case 'day': showPop(a, popDay(a.dataset.day)); break;
      case 'msg': openChannelAt(a.dataset.ch, { mid: a.dataset.mid }); break;
      case 'open': openChannelAt(a.dataset.ch, { day: a.dataset.day || null }); break;
      case 'srvdetail': closePop(true); close(false); openSrvDetail(a.dataset.gid, a.dataset.name); break;
      case 'close-pop': closePop(); break;
      case 'save': saveShare(); break;
      case 'copy': copyShare(); break;
      case 'replay': go(0, -1); break;
      case 'hide': S.shareHide = !!a.checked; renderShare(y); break;
      case 'open-cp': open(); break;
      default: break;
    }
  }
  CP.act = act;

  // ── Home: rail icon, banner, sections ─────────────────────────────
  function buildRail() {
    const home = $('#rail-home-wrap');
    if (!home || $('#rail-cp')) return;
    const w = document.createElement('div');
    w.className = 'rail-wrap'; w.id = 'rail-cp-wrap';
    let seen = false;
    try { seen = localStorage.getItem('cp-seen') === '1'; } catch (e) { /* ignore */ }
    w.innerHTML = '<div class="rail-pill"></div><div class="rail-icon" id="rail-cp" data-tip="Checkpoint" tabindex="0" role="button" aria-label="Checkpoint">🏁</div>' +
      (seen ? '' : '<span class="cp-new">NEW</span>');
    home.after(w);
    const ic = $('#rail-cp');
    ic.addEventListener('click', () => open());
    ic.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); } });
  }
  function renderBanner() {
    const hero = $('#home .hero');
    if (!hero) return;
    let sec = $('#cp-banner-sec');
    if (!sec) {
      sec = document.createElement('div'); sec.className = 'cp-banner-sec'; sec.id = 'cp-banner-sec';
      hero.after(sec);
    }
    sec.innerHTML = `<div class="cp-banner" role="button" tabindex="0" data-act="open-cp"><div class="cp-banner-emoji">🏁</div>` +
      `<div class="cp-banner-text"><div class="cp-banner-title">${t('banner_title', { y: defaultYear() })}</div>` +
      `<div class="cp-banner-sub">${t('banner_sub')}</div></div><div class="cp-banner-cta">${t('banner_cta')}</div></div>`;
  }
  const HMS = { year: null };
  function hmYears() { return Array.from(new Set(Object.keys(HM).map(d => d.slice(0, 4)))).sort(); }
  function renderHeatmap(animate) {
    const sec = $('#cp-sec-heatmap'), ys = hmYears();
    if (!sec || !ys.length) return;
    sec.hidden = false;
    if (!HMS.year || !ys.includes(HMS.year)) HMS.year = ys[ys.length - 1];
    $('#cp-hm-tabs').innerHTML = ys.slice().reverse().map(y =>
      `<button class="cp-tab${y === HMS.year ? ' on' : ''}" type="button" role="tab" aria-selected="${y === HMS.year}" data-year="${y}">${y}</button>`).join('');
    const days = Object.keys(HM).filter(d => d.startsWith(HMS.year));
    const total = days.reduce((s, d) => s + HM[d][0], 0);
    const swatch = ['rgba(255,255,255,.055)', 'rgba(88,101,242,.32)', 'rgba(88,101,242,.55)', 'rgba(120,132,255,.82)', '#a5b0ff'];
    let html = heatmapHtml(HMS.year, false);
    if (!animate) html = html.replace(' anim"', '"');
    $('#cp-hm').innerHTML = html +
      `<div class="cp-hm-foot"><span class="cp-hm-stats">${t('hm_stats', { n: nf(total), d: nf(days.length), s: nf(yearStreak(HMS.year)) })}` +
      ((typeof GEN_TZ !== 'undefined') && GEN_TZ ? ` · ${t('tz_note', { tz: GEN_TZ })}` : '') + `</span>` +
      `<span class="cp-hm-legend">${t('hm_less')} ${swatch.map(c => `<i style="background:${c}"></i>`).join('')} ${t('hm_more')}</span></div>`;
  }
  function renderOTD() {
    const sec = $('#cp-sec-otd');
    if (!sec || !Object.keys(OTD).length) return;
    sec.hidden = false;
    const now = new Date(), Y = now.getFullYear();
    const pick = d => (OTD[`${pad(d.getMonth() + 1)}-${pad(d.getDate())}`] || []).filter(r => r[0] < Y);
    let rows = pick(now), when = fmtDay(keyOf(now), { day: 'numeric', month: 'long' });
    for (let k = 1; k <= 3 && !rows.length; k++) {
      for (const s of [-k, k]) {
        const d = new Date(now); d.setDate(d.getDate() + s);
        const r = pick(d);
        if (r.length) { rows = r; when = tx('otd_near', { d: fmtDay(keyOf(d), { day: 'numeric', month: 'long' }) }); break; }
      }
    }
    $('#cp-otd-date').textContent = when;
    $('#cp-otd').innerHTML = rows.length ? rows.map((r, i) => {
      const [yr, n, prevw, ch, , mid] = r, ago = Y - yr;
      return `<div class="cp-otd-card cp-glass" style="--i:${i}" data-act="${mid ? 'msg' : 'open'}" data-ch="${E(ch)}" data-mid="${E(mid)}" tabindex="0" role="button">` +
        `<div class="cp-otd-yr"><b>${yr}</b><span>${ago === 1 ? t('year_ago') : t('years_ago', { n: ago })} · ${t('n_msgs', { n: nf(n) })}</span></div>` +
        (prevw ? `<div class="cp-otd-q">“${E(prevw)}”</div>` : '') + `<div class="cp-otd-ch">${E(chLabel(ch))}</div></div>`;
    }).join('') : `<div class="cp-empty">${t('otd_none')}</div>`;
  }
  function renderMilestones() {
    const sec = $('#cp-sec-miles');
    if (!sec) return;
    const items = [];
    if ((typeof USER !== 'undefined') && USER.created_at) items.push({ ico: '🎂', title: tx('ms_account'), d: USER.created_at.slice(0, 10) });
    MILES.forEach(m => items.push({
      ico: m.n === 1 ? '🌱' : m.n >= 100000 ? '🏆' : m.n >= 10000 ? '🥇' : '⭐',
      title: m.n === 1 ? tx('ms_first') : tx('ms_nth', { n: nf(m.n) }), d: m.ts.slice(0, 10), q: m.preview, ch: m.ch, mid: m.id }));
    const nitro = (typeof NITRO_HISTORY !== 'undefined') && (NITRO_HISTORY || []).find(x => x.started);
    if (nitro) items.push({ ico: '💎', title: tx('ms_nitro', { tier: nitro.tier || 'Nitro' }), d: nitro.started });
    let best = null;
    Object.keys(HM).forEach(k => { if (!best || HM[k][0] > HM[best][0]) best = k; });
    if (best && HM[best][0] > 1) items.push({ ico: '🔥', title: tx('ms_bigday', { n: nf(HM[best][0]) }), d: best, day: best });
    if (!items.length) return;
    sec.hidden = false;
    items.sort((a, b) => (a.d < b.d ? -1 : a.d > b.d ? 1 : 0));
    $('#cp-miles').innerHTML = items.map(it => {
      const attrs = it.mid ? `data-act="msg" data-ch="${E(it.ch)}" data-mid="${E(it.mid)}" tabindex="0" role="button"`
        : it.day ? `data-act="day" data-day="${E(it.day)}" tabindex="0" role="button"` : '';
      return `<div class="cp-ms cp-glass${attrs ? ' click' : ''}" ${attrs}><div class="cp-ms-ico">${it.ico}</div><div class="cp-ms-main">` +
        `<div class="cp-ms-t">${E(it.title)}</div><div class="cp-ms-d">${E(fmtDay(it.d))}${it.ch ? ' · ' + E(chLabel(it.ch)) : ''}</div>` +
        (it.q ? `<div class="cp-ms-q">“${E(it.q)}”</div>` : '') + `</div></div>`;
    }).join('');
    const els = $$('#cp-miles .cp-ms');
    if (RM || !('IntersectionObserver' in window)) { els.forEach(e => e.classList.add('vis')); return; }
    const io = new IntersectionObserver(ents => ents.forEach(en => {
      if (en.isIntersecting) { en.target.classList.add('vis'); io.unobserve(en.target); }
    }), { root: $('#home'), threshold: 0.15 });
    els.forEach((e, i) => { e.style.transitionDelay = (i % 6) * 70 + 'ms'; io.observe(e); });
  }
  function renderGames() {
    const sec = $('#cp-sec-games');
    if (!sec || !GMS.length) return;
    sec.hidden = false;
    $('#cp-games').innerHTML = GMS.map((g, i) => `<div class="cp-game cp-glass" style="--i:${i}">${gameIcon(g, 46)}` +
      `<div style="min-width:0"><div class="cp-game-name" title="${E(gameName(g))}">${E(gameName(g))}</div>` +
      `<div class="cp-game-meta">${g.last_played ? t('last_played', { d: fmtDay(g.last_played, { month: 'short', year: 'numeric' }) }) : ''}</div></div>` +
      `<div class="cp-game-h">${nf1(g.hours)}h<small>${t('total_lbl')}</small></div></div>`).join('');
  }
  function osIcon(s) {
    const x = (String(s.os) + ' ' + String(s.platform)).toLowerCase();
    return /android/.test(x) ? '🤖' : /ios|iphone|ipad/.test(x) ? '📱' : /mac|darwin/.test(x) ? '🍎'
      : /linux/.test(x) ? '🐧' : /web|browser|chrome|firefox/.test(x) ? '🌐' : /windows/.test(x) ? '💻' : '🖥️';
  }
  function renderDevices() {
    const sec = $('#cp-sec-devices');
    if (!sec || !SES.length) return;
    sec.hidden = false;
    $('#cp-devices').innerHTML = SES.map(s => `<div class="cp-dev cp-glass"><div class="cp-dev-ico">${osIcon(s)}</div>` +
      `<div class="cp-dev-main"><div class="cp-dev-t">${E(s.os || '?')} · ${E(s.platform || '?')}</div>` +
      `<div class="cp-dev-d">${t('dev_detail', { c: s.created ? fmtDay(s.created) : '—', l: s.last_used ? fmtDay(s.last_used) : '—' })}${s.ip ? ' · ' + E(s.ip) : ''}</div></div>` +
      `<span class="cp-badge${s.mfa ? '' : ' off'}">${s.mfa ? '2FA' : t('no_mfa')}</span></div>`).join('');
  }
  function renderPoker() {
    const sec = $('#cp-sec-poker');
    if (!sec || !PKR || !PKR.games_played) return;
    sec.hidden = false;
    const rows = [['🃏', PKR.games_played, 'pk_games'], ['🏆', PKR.games_won, 'pk_won'], ['💰', PKR.biggest_pot, 'pk_pot'],
      ['🪙', PKR.most_chips, 'pk_chips'], ['🔥', PKR.all_ins, 'pk_allin'], ['🙅', PKR.folds, 'pk_folds'], ['⏱️', PKR.play_time_min, 'pk_time']];
    $('#cp-poker').innerHTML = rows.filter(r => r[1] !== undefined).map(r =>
      `<div class="cp-stat cp-glass"><b>${r[0]} ${nf(r[1])}</b><span>${t(r[2])}</span></div>`).join('');
  }
  function renderHome(animate) {
    $$('[data-cp-t]').forEach(el => { el.textContent = tx(el.dataset.cpT); });
    if (YEARS.length) renderBanner();
    renderHeatmap(animate);
    renderOTD(); renderMilestones(); renderGames(); renderDevices(); renderPoker();
    const rc = $('#rail-cp'); if (rc) rc.dataset.tip = 'Checkpoint';
  }

  // ── wiring ────────────────────────────────────────────────────────
  function bind() {
    const stage = $('#cp-stage');
    if (stage) {
      let down = null, holdT = 0;
      stage.addEventListener('pointerdown', e => {
        if (e.button !== 0 || e.target.closest('button,a,select,input,label,[data-act]')) { down = null; return; }
        down = { x: e.clientX, y: e.clientY };
        holdT = setTimeout(() => { S.hold = true; }, 230);
      });
      stage.addEventListener('pointerup', e => {
        clearTimeout(holdT);
        const wasHold = S.hold; S.hold = false;
        if (!down) return;
        const dx = e.clientX - down.x, dy = e.clientY - down.y; down = null;
        if (Math.abs(dx) > 45 && Math.abs(dx) > Math.abs(dy)) { if (dx < 0) next(); else prev(); return; }
        if (dy > 100 && Math.abs(dy) > Math.abs(dx) * 1.5) { close(); return; }
        if (wasHold || Math.hypot(dx, dy) > 10) return;
        const r = stage.getBoundingClientRect();
        if (e.clientX - r.left < r.width * 0.3) prev(); else next();
      });
      stage.addEventListener('pointercancel', () => { clearTimeout(holdT); S.hold = false; down = null; });
      stage.addEventListener('click', e => {
        const a = e.target.closest('[data-act]');
        if (a && stage.contains(a)) { e.stopPropagation(); act(a); }
      });
      stage.addEventListener('change', e => { const a = e.target.closest('[data-act="hide"]'); if (a) act(a); });
    }
    const on = (id, ev, fn) => { const el = $(id); if (el) el.addEventListener(ev, fn); };
    on('#cp-close', 'click', () => close());
    on('#cp-pause', 'click', () => setPaused(!S.paused));
    on('#cp-prev', 'click', () => prev());
    on('#cp-next', 'click', () => next());
    on('#cp-year', 'change', e => { setYear(e.target.value); e.target.blur(); });
    on('#cp-progress', 'click', e => { const s = e.target.closest('.cp-seg'); if (s) go(Number(s.dataset.j), Number(s.dataset.j) < S.i ? -1 : 1); });
    on('#cp .cp-backdrop', 'click', () => close());
    on('#cp-pop', 'click', e => { const a = e.target.closest('[data-act]'); if (a) act(a); });
    document.addEventListener('pointerdown', e => {
      const p = $('#cp-pop');
      if (p && !p.hidden && !p.contains(e.target) && !(POP.anchor && POP.anchor.contains(e.target))) closePop(true);
    }, true);
    document.addEventListener('keydown', e => { if (e.key === 'Escape' && !S.open && popOpen()) closePop(); });
    window.addEventListener('resize', () => closePop(true));
    const home = $('#home');
    if (home) {
      home.addEventListener('scroll', () => closePop(true), { passive: true });
      home.addEventListener('click', e => {
        const a = e.target.closest('[data-act]');
        if (a && (a.closest('.cp-home') || a.closest('.cp-banner-sec'))) { act(a); return; }
        const tb = e.target.closest('#cp-hm-tabs .cp-tab');
        if (tb) { HMS.year = tb.dataset.year; renderHeatmap(true); return; }
        const cell = e.target.closest('#cp-hm .c[data-day]');
        if (cell && Number(cell.dataset.n) > 0) { tip(null); showPop(cell, popDay(cell.dataset.day)); return; }
        const col = e.target.closest('.cp-collapse');
        if (col) { col.classList.toggle('open'); const tg = $('#' + col.dataset.target); if (tg) tg.classList.toggle('cp-collapsed'); }
      });
      home.addEventListener('keydown', e => {
        if (e.key !== 'Enter' && e.key !== ' ') return;
        const a = e.target.closest && e.target.closest('[data-act]');
        if (a && a.tagName !== 'BUTTON' && (a.closest('.cp-home') || a.closest('.cp-banner-sec'))) { e.preventDefault(); act(a); }
      });
      home.addEventListener('mouseover', e => {
        const cell = e.target.closest('#cp-hm .c[data-day]');
        if (!cell) return;
        const n = Number(cell.dataset.n), d = fmtDay(cell.dataset.day, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
        const r = cell.getBoundingClientRect();
        tip(n ? tx('hm_tip', { n: nf(n), d }) : tx('hm_tip0', { d }), r.left + r.width / 2, r.top);
      });
      home.addEventListener('mouseout', e => { if (e.target.closest('#cp-hm .c')) tip(null); });
    }
    document.addEventListener('visibilitychange', () => { S.hidden = document.hidden; });
    document.addEventListener('dv:lang', () => {
      renderHome(false);
      if (S.open) { labelControls(); setYear(S.year); }
      if ((typeof curCh !== 'undefined') && curCh) CP.onDateRange();
    });
  }
  function init() {
    if (!YEARS.length && !Object.keys(HM).length && !GMS.length && !SES.length) return;
    try {
      if (YEARS.length) buildRail();
      bind();
      renderHome(true);
    } catch (e) { console.error('[Checkpoint] init failed', e); }
  }
  init();
})();
