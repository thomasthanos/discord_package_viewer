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
  const EMO_IMG = (typeof EMOJI_IMG !== 'undefined' && EMOJI_IMG) || {};   // emoji id → data URI
  const SRV_IMG = (typeof SERVER_ICONS !== 'undefined' && SERVER_ICONS) || {};
  const motionPreference = window.matchMedia('(prefers-reduced-motion: reduce)');
  const RM = motionPreference.matches;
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
      hint_tap: 'Πάτα → ή κάνε κλικ για συνέχεια',
      s_intro_t: 'Το {y} σου', s_intro_h: 'Αυτή ήταν η χρονιά σου, {name}',
      s_msgs_t: 'Μηνύματα', s_msgs_k: 'Το {y} έστειλες', messages: 'μηνύματα',
      vs_prev: 'σε σχέση με την ίδια περίοδο του {y}', words: 'λέξεις', active_days: 'ενεργές μέρες',
      per_day: 'ανά ενεργή μέρα', attachments: 'συνημμένα',
      s_rhythm_t: 'Ρυθμός', s_rhythm_k: 'Ήσουν εδώ', s_rhythm_h: 'μέρες από τις {t}',
      an_busy: '{n} μηνύματα, {d}', an_streak: 'σερί {n} ημερών, {a} – {b}',
      s_rhythm_foot: 'Κάθε γραμμή είναι μία μέρα. Όσο πιο ψηλή, τόσο περισσότερα μηνύματα.',
      s_clock_t: 'Οι ώρες σου', s_clock_k: 'Πότε γράφεις', peak_hour: 'η πιο ενεργή σου ώρα', your_type: 'Ο τύπος σου',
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
      s_voice_t: 'Voice', s_voice_k: 'Καταγεγραμμένος χρόνος σε voice', hours: 'ώρες',
      voice_days: 'ισοδυναμεί με {n} μέρες', sessions: 'συνδέσεις',
      longest_call: 'μεγαλύτερη κλήση', dm_calls: 'σε κλήσεις DM', server_voice: 'σε κανάλια server',
      golive: 'σε Go Live', talked: 'Μίλησες', listened: 'Άκουγες',
      dur_hm: '{h} ώ {m} λ', dur_h: '{h} ώρες', dur_m: '{m} λεπτά',
      s_side_t: 'Sidekick', s_side_k: 'Ο Sidekick σου', s_side_h: 'Αυτό το άτομο ήταν πάντα εκεί',
      tap_reveal: 'Πάτα για αποκάλυψη', reveal: 'Αποκάλυψη', h_calls: 'ώρες σε κλήση',
      since: 'μιλάτε από {d}', side_note: 'Με βάση τα μηνύματα που έστειλες εσύ και τον χρόνο σε κλήσεις DM.',
      s_squad_t: 'Squad', s_squad_k: 'Το Squad σου', s_squad_h: 'Η ομάδα που κράτησε τη χρονιά ζωντανή',
      n_msgs: '{n} μηνύματα', n_msgs_short: '{n} μην.',
      crew_meta: '{n} μηνύματα · {m} άτομα',
      squad_note: 'Οι blocked δεν μετράνε. Το package δεν λέει ποιοι ήταν μαζί σου σε voice server.',
      s_srv_t: 'Servers', s_srv_k: 'Τα στέκια σου', s_srv_h: 'Το {name} ήταν το σπίτι σου',
      hangout: 'Το στέκι σου στο voice', voice_channel: 'Voice κανάλι', hangout_meta: '{h} ώρες · {n} συνδέσεις',
      s_emo_t: 'Emoji', s_emo_k: 'Η γλώσσα σου', s_emo_h: 'Τα αγαπημένα σου emoji', s_words_h: 'Οι λέξεις σου',
      top_words: 'Οι λέξεις σου',
      s_games_t: 'Παιχνίδια', s_games_k: 'Game time', s_games_h: 'Η χρονιά του {name}', total_lbl: 'συνολικά',
      also_played: 'Έπαιξες επίσης', goty: 'Παιχνίδι της χρονιάς',
      games_note: 'Παιχνίδια που έπαιξες το {y}. Οι ώρες είναι οι συνολικές όλων των χρόνων, γιατί το package δεν τις χωρίζει ανά χρονιά.',
      game_unknown: 'Παιχνίδι #{id}',
      s_fun_t: 'Fun facts', s_fun_k: 'Μικρά μυστικά', s_fun_h: 'Και μερικά ακόμα νούμερα',
      f_laughs: 'μηνύματα με γέλιο', f_questions: 'ερωτήσεις', f_caps: 'μηνύματα με ΚΕΦΑΛΑΙΑ',
      f_links: 'links, κυρίως {d}', f_links0: 'links', f_react: 'reactions',
      f_opens: 'φορές άνοιξες το Discord', f_edits: 'διορθωμένα μηνύματα', f_slash: 'slash εντολές',
      f_mention: 'πιο συχνό mention: {name}', f_longest: 'Το μεγαλύτερο μήνυμά σου, {n} χαρακτήρες',
      f_first: 'Το πρώτο σου μήνυμα για το {y}, {d}',
      s_cmp_t: 'Σύγκριση', s_cmp_k: 'Σε σχέση με το {y}',
      cmp_same: 'Και οι δύο χρονιές για την ίδια περίοδο, {d}.', cmp_side_same: 'Ο Sidekick σου δεν άλλαξε',
      cmp_side_new: 'Νέος Sidekick', cmp_newcrew: 'Νέοι στο Squad', cmp_server: 'Νέο στέκι', cmp_again: 'και φέτος',
      s_sum_t: 'Σύνοψη', s_sum_k: 'Το {y} σε μία κάρτα', share_alt: 'Κάρτα Checkpoint {y}',
      save_png: 'Αποθήκευση PNG', copy_img: 'Αντιγραφή', replay: 'Ξανά', hide_names: 'Απόκρυψη ονομάτων',
      saved: 'Η εικόνα αποθηκεύτηκε', copied: 'Αντιγράφηκε στο πρόχειρο',
      copy_fail: 'Η αντιγραφή απέτυχε, δοκίμασε την αποθήκευση', in_voice: 'ώρες σε voice',
      streak: 'μεγαλύτερο σερί', top_emoji: 'top emoji', best_day: 'η καλύτερη μέρα',
      sidekick: 'Sidekick', squad: 'Squad', top_server: 'Top server', until: 'μέχρι {d}',
      pause: 'Παύση', play: 'Συνέχεια', close: 'Κλείσιμο', prev: 'Προηγούμενο', next: 'Επόμενο', year_pick: 'Χρονιά {y}',
      share: 'Κοινοποίηση', share_all: 'Όλο το recap', sh_title: 'Μοιράσου το Checkpoint {y}',
      sh_sub: '{n} κάρτες για stories, μία αφίσα με όλο το recap και κείμενο έτοιμο για το Discord.',
      sh_making: 'Ετοιμάζω τις κάρτες… {i}/{n}', sh_ready: '{n} εικόνες έτοιμες. Πάτα μία για να την κατεβάσεις.',
      sh_native: 'Κοινοποίηση…', sh_poster_copy: 'Αντιγραφή αφίσας', sh_poster_save: 'Λήψη αφίσας',
      sh_zip: 'Λήψη όλων (ZIP)', sh_text: 'Αντιγραφή κειμένου', sh_card_dl: 'Λήψη εικόνας',
      sh_video: 'Λήψη βίντεο (WebM)', sh_video_cancel: 'Ακύρωση βίντεο',
      sh_video_prep: 'Προετοιμασία βίντεο…',
      sh_video_progress: 'Δημιουργία βίντεο… {p}%. Κράτησε ανοιχτή αυτή την καρτέλα.',
      sh_video_saved: 'Το βίντεο είναι έτοιμο για λήψη.',
      sh_video_cancelled: 'Η δημιουργία του βίντεο ακυρώθηκε.',
      sh_video_hidden: 'Η δημιουργία σταμάτησε όταν άλλαξες καρτέλα. Μπορείς να ξεκινήσεις ξανά.',
      sh_video_motion: 'Η εξαγωγή βίντεο είναι ανενεργή όταν έχεις επιλέξει μειωμένη κίνηση.',
      sh_video_fail: 'Δεν δημιουργήθηκε το βίντεο. Δοκίμασε ξανά.',
      sh_note: 'Οι εικόνες έχουν μόνο νούμερα και ονόματα, κανένα κείμενο από τα μηνύματά σου.',
      sh_text_copied: 'Το κείμενο αντιγράφηκε. Κάνε επικόλληση στο Discord.',
      sh_poster_copied: 'Η αφίσα αντιγράφηκε. Κάνε επικόλληση στο Discord.',
      sh_saved_zip: 'Το ZIP αποθηκεύτηκε', sh_fail: 'Η κοινοποίηση δεν ολοκληρώθηκε',
      open_chat: 'Άνοιγμα συνομιλίας', msgs_in: 'μηνύματα το {y}', call_time: 'σε κλήσεις', calls: 'κλήσεις',
      first_dm: 'πρώτο DM', per_month: 'Ανά μήνα · {y}', srv_detail: 'Λεπτομέρειες server',
      open_top_ch: 'Άνοιγμα #{c}', voice_h: 'ώρες voice', top_channels_day: 'Πού έγραψες εκείνη τη μέρα',
      ch_missing: 'Το κανάλι δεν βρέθηκε', msg_missing: 'Το μήνυμα δεν βρέθηκε', clear_filter: 'Καθαρισμός φίλτρου',
      sofar_t: 'Το {y} μέχρι τώρα', sofar_until: 'Το {y} μέχρι {d}', sofar_day: 'μέρα {d} από {t}',
      sofar_vs: '{p} από πέρσι τέτοια εποχή', sofar_streak: 'τρέχον σερί', sofar_pace: 'εκτίμηση για όλη τη χρονιά',
      banner_title: 'Το Checkpoint σου είναι έτοιμο',
      banner_sub: 'Sidekick, Squad, ώρες σε voice, emoji και πολλά ακόμα', banner_cta: 'Άνοιγμα',
      hm_title: '📅 Δραστηριότητα ανά μέρα', hm_less: 'Λιγότερα', hm_more: 'Περισσότερα',
      hm_stats: '<b>{n}</b> μηνύματα · <b>{d}</b> ενεργές μέρες · σερί <b>{s}</b>',
      hm_tip: '{n} μηνύματα · {d}', hm_tip0: 'Κανένα μήνυμα · {d}', tz_note: 'ώρες {tz}',
      otd_title: '🕰️ Σαν σήμερα', otd_near: 'κοντινή μέρα · {d}',
      otd_none: 'Δεν έγραψες τίποτα γύρω από αυτή την ημερομηνία τα προηγούμενα χρόνια.',
      years_ago: 'πριν {n} χρόνια', year_ago: 'πριν 1 χρόνο',
      ms_title: '🏆 Ορόσημα', ms_first: 'Το πρώτο σου μήνυμα',
      ms_nth: 'Το {n}ό μήνυμά σου', ms_nitro: 'Πρώτο {tier}', ms_bigday: 'Η πιο γεμάτη σου μέρα: {n} μηνύματα',
      games_title: '🎮 Top Games', games_sub: 'συνολικός χρόνος παιχνιδιού', last_played: 'τελευταία φορά {d}',
      dev_title: '💻 Συσκευές & συνδέσεις', dev_sub: 'οι IP φαίνονται μόνο μερικώς',
      dev_detail: 'από {c} · τελευταία χρήση {l}', no_mfa: 'χωρίς 2FA',
      poker_title: '🃏 Poker Night', pk_games: 'παρτίδες', pk_won: 'νίκες', pk_pot: 'μεγαλύτερο pot',
      pk_chips: 'περισσότερες μάρκες', pk_allin: 'all-in', pk_folds: 'folds', pk_time: 'λεπτά παιχνιδιού',
    },
    en: {
      hint_tap: 'Press → or tap to continue',
      s_intro_t: 'Your {y}', s_intro_h: 'This was your year, {name}',
      s_msgs_t: 'Messages', s_msgs_k: 'In {y} you sent', messages: 'messages',
      vs_prev: 'vs the same period in {y}', words: 'words', active_days: 'active days',
      per_day: 'per active day', attachments: 'attachments',
      s_rhythm_t: 'Rhythm', s_rhythm_k: 'You showed up on', s_rhythm_h: 'days out of {t}',
      an_busy: '{n} messages, {d}', an_streak: '{n}-day streak, {a} – {b}',
      s_rhythm_foot: 'Each line is one day. The taller it is, the more you wrote.',
      s_clock_t: 'Your hours', s_clock_k: 'When you’re online', peak_hour: 'your busiest hour', your_type: 'Your type',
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
      s_voice_t: 'Voice', s_voice_k: 'Recorded time in voice', hours: 'hours',
      voice_days: 'equivalent to {n} days', sessions: 'voice sessions',
      longest_call: 'longest call', dm_calls: 'in DM calls', server_voice: 'in server channels',
      golive: 'streaming (Go Live)', talked: 'Talked', listened: 'Listened',
      dur_hm: '{h}h {m}m', dur_h: '{h}h', dur_m: '{m} min',
      s_side_t: 'Sidekick', s_side_k: 'Your Sidekick', s_side_h: 'This person was always there',
      tap_reveal: 'Tap to reveal', reveal: 'Reveal', h_calls: 'hours on calls',
      since: 'talking since {d}', side_note: 'Based on the messages you sent and your time in DM calls.',
      s_squad_t: 'Squad', s_squad_k: 'Your Squad', s_squad_h: 'The crew that kept your year going',
      n_msgs: '{n} messages', n_msgs_short: '{n} msgs',
      crew_meta: '{n} messages · {m} people',
      squad_note: 'Blocked users don’t count. The package doesn’t say who was with you in server voice.',
      s_srv_t: 'Servers', s_srv_k: 'Your places', s_srv_h: '{name} was your home base',
      hangout: 'Your voice hangout', voice_channel: 'Voice channel', hangout_meta: '{h} hours · {n} sessions',
      s_emo_t: 'Emoji', s_emo_k: 'Your language', s_emo_h: 'Your favourite emoji', s_words_h: 'Your words',
      top_words: 'Your top words',
      s_games_t: 'Games', s_games_k: 'Game time', s_games_h: 'The year of {name}', total_lbl: 'all-time',
      also_played: 'You also played', goty: 'Game of the year',
      games_note: 'Games you played in {y}. Hours are all-time totals — the package doesn’t split them by year.',
      game_unknown: 'Game #{id}',
      s_fun_t: 'Fun facts', s_fun_k: 'Fun facts', s_fun_h: 'A few more numbers',
      f_laughs: 'messages with a laugh', f_questions: 'questions asked', f_caps: 'messages in ALL CAPS',
      f_links: 'links, mostly {d}', f_links0: 'links', f_react: 'reactions',
      f_opens: 'times you opened Discord', f_edits: 'edited messages', f_slash: 'slash commands',
      f_mention: 'most mentioned: {name}', f_longest: 'Your longest message, {n} characters',
      f_first: 'Your first message of {y}, {d}',
      s_cmp_t: 'Year vs year', s_cmp_k: 'Compared with {y}',
      cmp_same: 'Both years over the same period, {d}.', cmp_side_same: 'Your Sidekick stayed the same',
      cmp_side_new: 'New Sidekick', cmp_newcrew: 'New in your Squad', cmp_server: 'New home base', cmp_again: 'again',
      s_sum_t: 'Summary', s_sum_k: 'Your {y} in one card', share_alt: 'Checkpoint {y} card',
      save_png: 'Save PNG', copy_img: 'Copy', replay: 'Replay', hide_names: 'Hide names',
      saved: 'Image saved', copied: 'Copied to clipboard', copy_fail: 'Copy failed — try Save instead',
      in_voice: 'hours in voice', streak: 'longest streak', top_emoji: 'top emoji', best_day: 'best day',
      sidekick: 'Sidekick', squad: 'Squad', top_server: 'Top server', until: 'until {d}',
      pause: 'Pause', play: 'Play', close: 'Close', prev: 'Previous', next: 'Next', year_pick: 'Year {y}',
      share: 'Share', share_all: 'Whole recap', sh_title: 'Share your Checkpoint {y}',
      sh_sub: '{n} story cards, one poster with the whole recap, and text ready for Discord.',
      sh_making: 'Making the cards… {i}/{n}', sh_ready: '{n} images ready. Click one to download it.',
      sh_native: 'Share…', sh_poster_copy: 'Copy poster', sh_poster_save: 'Download poster',
      sh_zip: 'Download all (ZIP)', sh_text: 'Copy text', sh_card_dl: 'Download image',
      sh_video: 'Download video (WebM)', sh_video_cancel: 'Cancel video',
      sh_video_prep: 'Preparing video…',
      sh_video_progress: 'Making video… {p}%. Keep this tab open.',
      sh_video_saved: 'Your video is ready to download.',
      sh_video_cancelled: 'Video export cancelled.',
      sh_video_hidden: 'Export stopped when you switched tabs. You can start it again.',
      sh_video_motion: 'Video export is disabled while reduced motion is enabled.',
      sh_video_fail: 'The video couldn’t be created. Try again.',
      sh_note: 'The images hold numbers and names only, never the text of your messages.',
      sh_text_copied: 'Text copied. Paste it into Discord.',
      sh_poster_copied: 'Poster copied. Paste it into Discord.',
      sh_saved_zip: 'ZIP saved', sh_fail: 'Sharing didn’t finish',
      open_chat: 'Open chat', msgs_in: 'messages in {y}', call_time: 'on calls', calls: 'calls',
      first_dm: 'first DM', per_month: 'Per month · {y}', srv_detail: 'Server details',
      open_top_ch: 'Open #{c}', voice_h: 'voice hours', top_channels_day: 'Where you wrote that day',
      ch_missing: 'Channel not found', msg_missing: 'Message not found', clear_filter: 'Clear filter',
      sofar_t: '{y} so far', sofar_until: '{y} until {d}', sofar_day: 'day {d} of {t}',
      sofar_vs: '{p} vs this time last year', sofar_streak: 'current streak', sofar_pace: 'on pace for the year',
      banner_title: 'Your Checkpoint is ready',
      banner_sub: 'Sidekick, Squad, hours in voice, emoji and more', banner_cta: 'Open',
      hm_title: '📅 Activity calendar', hm_less: 'Less', hm_more: 'More',
      hm_stats: '<b>{n}</b> messages · <b>{d}</b> active days · streak <b>{s}</b>',
      hm_tip: '{n} messages · {d}', hm_tip0: 'No messages · {d}', tz_note: 'times in {tz}',
      otd_title: '🕰️ On this day', otd_near: 'nearest day · {d}',
      otd_none: 'Nothing from around this date in past years.',
      years_ago: '{n} years ago', year_ago: '1 year ago',
      ms_title: '🏆 Milestones', ms_first: 'Your first message',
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
  const hrs = ms => {
    const h = (ms || 0) / 3600000;
    return h > 0 && h < 0.05 ? '< ' + nf1(0.1) : nf1(h);
  };
  function dur(ms) {
    if (ms > 0 && ms < 60000) return tx('dur_m', { m: '< 1' });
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
  const tile = h => (has('hslTile') ? hslTile(h) : `hsl(${h},38%,32%)`);   // flat, like the viewer's avatars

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
    const st = `width:${size}px;height:${size}px;font-size:${Math.round(size * 0.42)}px;background:${tile(h)}`;
    if (!url) return `<div class="cp-pav ${cls || ''}" style="${st}">${E(initials(name))}</div>`;
    return `<img class="cp-pav ${cls || ''}" style="${st}" src="${E(url)}" alt="" loading="lazy" ` +
      `referrerpolicy="no-referrer" data-fb="${E(initials(name))}" onerror="this.replaceWith(CP._fb(this))">`;
  }
  function srvIcon(gid, name, size) {
    const url = gid && (typeof SERVER_ICONS !== 'undefined') && SERVER_ICONS[gid];
    const bg = tile(has('srvColor') ? srvColor(name || '?') : 235);
    const st = `width:${size}px;height:${size}px;background:${bg}`;
    if (url) return `<img class="si" style="${st}" src="${E(url)}" alt="" loading="lazy" data-fb="${E(abbr(name))}" onerror="this.replaceWith(CP._fb(this))">`;
    return `<div class="si" style="${st}">${E(abbr(name))}</div>`;
  }
  function emo(e) {
    const m = /^<(a?):(\w+):(\d+)>$/.exec(e || '');
    if (m) return `<img class="cp-emoji-img" src="${E(EMO_IMG[m[3]] || `https://cdn.discordapp.com/emojis/${m[3]}.${m[1] ? 'gif' : 'webp'}?size=64&quality=lossless`)}" alt=":${E(m[2])}:" title=":${E(m[2])}:" loading="lazy" onerror="const s=document.createElement('span');s.className='emoji-alt';s.textContent=this.alt;this.replaceWith(s)">`;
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
    return `<div class="cp-spark"><svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">` +
      `<path class="ar" d="${line} L ${w} ${h} L 0 ${h} Z"/><path class="ln" d="${line}"/></svg>` +
      `<div class="cp-spark-l">${MON().map(m => `<span>${E(Array.from(m)[0])}</span>`).join('')}</div></div>`;
  }
  function heroAvatarCss() {
    const el = $('#hero-av-el');
    const bg = el ? getComputedStyle(el).backgroundImage : '';
    return bg && bg.startsWith('url(') ? bg : '';
  }

  // ── count-ups (shared with the Home totals, see ui/enhance.js) & confetti ──
  function countUps(root) {
    if (window.UIX && UIX.countUp) { UIX.countUp(root, 260); return; }
    $$('[data-count]', root).forEach(el => {
      const to = Number(el.dataset.count) || 0, dec = Number(el.dataset.dec) || 0;
      el.textContent = dec ? to.toLocaleString(loc(), { minimumFractionDigits: dec, maximumFractionDigits: dec }) : nf(to);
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
    const cols = ['#eceae4', '#a3aaff', '#f5b83d', '#3ecf8e', '#38c6d9'];   // paper + the section inks
    const cx = f.left - r.left + f.width / 2, cy = f.top - r.top + f.height * 0.36;
    for (let i = 0; i < (n || 100); i++) {
      const a = Math.random() * Math.PI * 2, sp = 3 + Math.random() * 9;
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
  function yearDays(year) {
    const y = Number(year), days = [];
    for (let d = new Date(y, 0, 1); d.getFullYear() === y; d.setDate(d.getDate() + 1)) days.push(new Date(d));
    return days;
  }
  // Home calendar. Each cell carries its own tooltip text for ui/enhance.js.
  function heatmapHtml(year) {
    const y = Number(year), jan1 = new Date(y, 0, 1), off = (jan1.getDay() + 6) % 7;
    const days = yearDays(y);
    const counts = days.map(d => (HM[keyOf(d)] || [0])[0]);
    const lv = levels(counts), today = keyOf(new Date());
    const weeks = Math.ceil((off + days.length) / 7);
    const mon = MON(), wd = WD(), long = { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' };
    let html = '';
    for (let m = 0; m < 12; m++) {
      const idx = off + Math.round((new Date(y, m, 1) - jan1) / 864e5);
      html += `<span class="m" style="grid-column:${Math.floor(idx / 7) + 2}">${E(mon[m])}</span>`;
    }
    [0, 2, 4].forEach(r => { html += `<span class="w" style="grid-row:${r + 2}">${E(wd[r])}</span>`; });
    days.forEach((d, i) => {
      const idx = off + i, w = Math.floor(idx / 7), r = idx % 7, k = keyOf(d), n = counts[i];
      const tipText = n ? tx('hm_tip', { n: nf(n), d: fmtDay(k, long) }) : tx('hm_tip0', { d: fmtDay(k, long) });
      html += `<i class="c l${lv(n)}${k === today ? ' today' : ''}" style="grid-column:${w + 2};grid-row:${r + 2};--i:${w}" data-day="${k}" data-n="${n}" data-uix-tip="${E(tipText)}"></i>`;
    });
    return `<div class="cp-hm${RM ? '' : ' anim'}" style="grid-template-columns:28px repeat(${weeks},12px)">${html}</div>`;
  }
  // Rhythm slide: the year as one line per day, with the busiest day and the
  // longest streak marked on it (the Home calendar already shows the grid).
  function barcodeHtml(y) {
    const days = yearDays(y.year), N = days.length;
    const counts = days.map(d => (HM[keyOf(d)] || [0])[0]);
    const mx = Math.max(1, ...counts), end = y.range && y.range[1] ? String(y.range[1]).slice(0, 10) : '9999';
    const busy = y.busiest ? days.findIndex(d => keyOf(d) === String(y.busiest[0]).slice(0, 10)) : -1;
    let bars = '';
    days.forEach((d, i) => {
      if (keyOf(d) > end) return;                                   // days after the export
      const c = counts[i], h = c ? 14 + 86 * Math.sqrt(c / mx) : 3;
      bars += `<rect x="${(i + 0.14).toFixed(2)}" y="${(100 - h).toFixed(1)}" width=".72" height="${h.toFixed(1)}"${!c ? ' class="z"' : i === busy ? ' class="top"' : ''}/>`;
    });
    const pct = i => ((i + 0.5) / N * 100).toFixed(2);
    const mon = MON();
    let months = '';
    for (let m = 0; m < 12; m += 1) {
      const i = Math.round((new Date(Number(y.year), m, 1) - days[0]) / 864e5);
      if (m % 2 === 0) months += `<span style="left:${(i / N * 100).toFixed(2)}%">${E(mon[m])}</span>`;
    }
    let mark = '';
    if (busy >= 0) {
      const right = busy > N * 0.55;
      mark = `<button class="cp-mark click${right ? ' r' : ''}" type="button" style="left:${pct(busy)}%" data-act="day" data-day="${E(keyOf(days[busy]))}">` +
        `<span>${t('an_busy', { n: nf(y.busiest[1]), d: fmtShort(y.busiest[0]) })}</span></button>`;
    }
    let streak = '';
    const st = y.streak;
    if (st && st.len > 1) {
      const a = days.findIndex(d => keyOf(d) === String(st.start).slice(0, 10));
      if (a >= 0) {
        const w = Math.max(0.6, (st.len / N) * 100), right = a > N * 0.55;
        streak = `<div class="cp-streak${right ? ' r' : ''}" style="left:${(a / N * 100).toFixed(2)}%;width:${w.toFixed(2)}%">` +
          `<span>${t('an_streak', { n: nf(st.len), a: fmtShort(st.start), b: fmtShort(st.end) })}</span></div>`;
      }
    }
    return `${mark}<svg class="scan" viewBox="0 0 ${N} 100" preserveAspectRatio="none" aria-hidden="true">${bars}</svg>` +
      `<div class="cp-code-m">${months}</div><div class="cp-code-foot">${streak}</div>`;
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
    return popHead('<div class="cp-pop-ico">👥</div>', E(g.name), t('crew_meta', { n: nf(g.msgs), m: g.members })) +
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
    return popHead(srvIcon(s.gid, s.name, 46), E(s.name), '') +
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
    return popHead('<div class="cp-pop-ico">📅</div>',
      E(fmtDay(day, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })), t('n_msgs', { n: nf(rec[0]) })) +
      `<div class="cp-pop-body">${rows ? `<div class="cp-pop-lbl">${t('top_channels_day')}</div><div class="cp-pop-list">${rows}</div>` : ''}</div>`;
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
    paused: false, hold: false, popPause: false, menuPause: false, sheetPause: false, hidden: false, lastFocus: null,
    shareHide: false, shareUrl: '', shareBlob: null };
  const isPaused = () => S.paused || S.hold || S.popPause || S.menuPause || S.sheetPause || S.hidden;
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
    el.innerHTML = sl.html();
    stage.appendChild(el);
    if (old) {
      old.classList.remove('enter', 'back');
      old.classList.add('leave');
      if (back) old.classList.add('back');
      setTimeout(() => old.remove(), RM || dir === 0 ? 0 : 440);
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
  // ── year picker: a listbox in the story's own type, with each year's size ──
  const yearMenuOpen = () => { const m = $('#cp-year-menu'); return !!(m && !m.hidden); };
  function fillYearMenu() {
    const btn = $('#cp-year'), menu = $('#cp-year-menu');
    if (!btn || !menu) return;
    const mx = Math.max(1, ...YEARS.map(y => DATA.data[y].msgs || 0));
    menu.innerHTML = YEARS.slice().reverse().map(y => {
      const d = DATA.data[y];
      return `<button class="cp-yo" type="button" role="option" aria-selected="${y === S.year}" data-year="${E(y)}">` +
        `<b>${E(y)}</b><i style="--w:${Math.round(((d.msgs || 0) / mx) * 100)}%"></i>` +
        `<span>${t('n_msgs', { n: nf(d.msgs || 0) })}${d.partial && d.range ? ', ' + t('until', { d: fmtShort(d.range[1]) }) : ''}</span></button>`;
    }).join('');
    btn.textContent = S.year;
    btn.setAttribute('aria-label', tx('year_pick', { y: S.year }));
  }
  function toggleYearMenu(show, noFocus) {
    const btn = $('#cp-year'), menu = $('#cp-year-menu');
    if (!btn || !menu) return;
    show = show === undefined ? menu.hidden : show;
    if (show === !menu.hidden) return;
    menu.hidden = !show;
    btn.setAttribute('aria-expanded', String(show));
    S.menuPause = show;
    if (show) {
      const cur = $('.cp-yo[aria-selected="true"]', menu) || $('.cp-yo', menu);
      if (cur) { cur.focus({ preventScroll: true }); cur.scrollIntoView({ block: 'nearest' }); }
    } else if (!noFocus) btn.focus({ preventScroll: true });
  }
  function setYear(year) {
    S.year = year;
    const y = DATA.data[year];
    closeSheet(true);
    S.slides = buildSlides(y);
    fillYearMenu();
    $('#cp-progress').innerHTML = S.slides.map((s, j) =>
      `<div class="cp-seg" data-j="${j}" title="${E(s.title())}"><i></i></div>`).join('');
    if (S.shareUrl) { URL.revokeObjectURL(S.shareUrl); S.shareUrl = ''; S.shareBlob = null; }
    go(0, 1);
  }
  function labelControls() {
    const set = (id, k, txt) => { const b = $(id); if (!b) return; b.setAttribute('aria-label', tx(k)); b.title = tx(k); if (txt) b.textContent = txt; };
    set('#cp-close', 'close', '✕'); set('#cp-prev', 'prev', '‹'); set('#cp-next', 'next', '›'); set('#cp-share', 'share');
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
    setYear(S.year);
    cancelAnimationFrame(S.raf); S.last = 0; S.raf = requestAnimationFrame(loop);
    document.addEventListener('keydown', onKey, true);
    // Focus the card itself (not a button) so Space pauses instead of pressing ✕
    setTimeout(() => { const f = $('#cp-frame'); if (f) f.focus({ preventScroll: true }); }, 80);
  }
  function close(restoreFocus) {
    if (!S.open) return;
    S.open = false; closePop(true); toggleYearMenu(false, true); closeSheet(true); cancelAnimationFrame(S.raf);
    document.removeEventListener('keydown', onKey, true);
    const ov = $('#cp');
    ov.classList.remove('open'); ov.classList.add('closing');
    const app = $('#app'); if (app) app.inert = false;
    setTimeout(() => { if (S.open) return; ov.hidden = true; ov.classList.remove('closing'); $('#cp-stage').innerHTML = ''; S.el = null; }, RM ? 0 : 200);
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
    if (e.key === 'Escape') {
      e.preventDefault(); e.stopPropagation();
      if (yearMenuOpen()) toggleYearMenu(false); else if (sheetOpen()) closeSheet(); else if (popOpen()) closePop(); else close();
      return;
    }
    if (yearMenuOpen()) {                 // arrows move through the years; Enter/Space click the focused one
      const items = $$('#cp-year-menu .cp-yo'), i = items.indexOf(document.activeElement), n = items.length;
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        const j = i < 0 ? 0 : (i + (e.key === 'ArrowDown' ? 1 : n - 1)) % n;
        if (items[j]) items[j].focus();
      } else if (e.key === 'Home' || e.key === 'End') {
        e.preventDefault();
        const it = items[e.key === 'Home' ? 0 : n - 1]; if (it) it.focus();
      } else if (e.key === 'Tab') toggleYearMenu(false, true);
      return;
    }
    if (sheetOpen() || tag === 'SELECT' || tag === 'INPUT') return;
    if (e.target.closest?.('.cp-vs-page') && (e.key === 'PageDown' || e.key === 'PageUp')) return;
    if ((e.key === 's' || e.key === 'S') && !e.ctrlKey && !e.metaKey && !e.altKey) { e.preventDefault(); openSheet(); return; }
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
  // Each slide has its own layout, shaped by its data. Shared pieces are only
  // the type styles (.cp-lead/.cp-h1/.cp-big) and the staggered .cp-a entrance.
  const A = (d, cls) => `class="${cls ? cls + ' ' : ''}cp-a" style="--d:${d}"`;
  function barsHtml(vals) {
    const mx = Math.max(1, ...vals), mon = MON(), peak = vals.indexOf(mx);
    return `<div class="cp-bars">${vals.map((v, i) =>
      `<i class="${i === peak && v ? 'peak' : ''}" style="--h:${Math.max(2, (v / mx) * 100)}%;--i:${i}" title="${E(mon[i])}: ${nf(v)}">` +
      (i === peak && v ? `<b>${nf(v)}</b>` : '') + `</i>`).join('')}</div>` +
      `<div class="cp-bars-l">${mon.map(m => `<span>${E(Array.from(m)[0])}</span>`).join('')}</div>`;
  }
  function clockSvg(hours) {
    const mx = Math.max(1, ...hours), peak = hours.indexOf(Math.max(...hours));
    let s = '<svg viewBox="-130 -130 260 260" aria-hidden="true"><circle class="ring" r="44"/>';
    hours.forEach((v, h) => {
      const a = (h / 24) * Math.PI * 2 - Math.PI / 2, r0 = 50, len = 4 + (v / mx) * 64;
      const x1 = Math.cos(a) * r0, y1 = Math.sin(a) * r0, x2 = Math.cos(a) * (r0 + len), y2 = Math.sin(a) * (r0 + len);
      s += `<line class="ray${h === peak && v ? ' peak' : ''}" x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" style="--len:${len.toFixed(1)};--i:${h}"/>`;
    });
    [0, 6, 12, 18].forEach(h => {
      const a = (h / 24) * Math.PI * 2 - Math.PI / 2;
      s += `<text class="tick" x="${(Math.cos(a) * 28).toFixed(1)}" y="${(Math.sin(a) * 28 + 3.5).toFixed(1)}" text-anchor="middle">${pad(h)}</text>`;
    });
    return s + '</svg>';
  }
  // A round paper seal: the persona's name runs round the edge, its emoji in the middle.
  let sealN = 0;
  function sealHtml(P) {
    const id = 'cpseal' + (++sealN);
    let ring = '';
    while (ring.length < 46) ring += P.title + ' ✦ ';
    return `<div class="cp-seal"><svg viewBox="0 0 128 128" aria-hidden="true"><defs><path id="${id}" d="M64,64 m-50,0 a50,50 0 1,1 100,0 a50,50 0 1,1 -100,0"/></defs>` +
      `<text><textPath href="#${id}" textLength="312" lengthAdjust="spacing">${E(ring)}</textPath></text></svg><div class="pe">${P.e}</div></div>`;
  }
  function rangeText(y) {
    const r = y.range || [];
    if (!r[0] || !r[1]) return '';
    return fmtDay(r[0], { day: 'numeric', month: 'long' }) + ' – ' + fmtDay(r[1]);
  }
  // Year vs year: the same period last year (from the generator), plus what changed.
  function versusRows(y) {
    const pv = y.prev, va = pv.voice_ms || null, vb = y.voice?.ms || null;
    return [[tx('messages'), pv.msgs, y.msgs], [tx('active_days'), pv.active_days || 0, y.active_days || 0],
      va || vb ? [tx('in_voice'), va, vb, true] : null].filter(Boolean)
      .map(([l, a, b, voice]) => ({ l, a, b, voice, d: a && b != null ? Math.round(((b - a) / a) * 100) : null }));
  }
  const versusValue = (row, value) => value == null ? '—' : row.voice ? hrs(value) : nf(value);
  const versusPartial = y => y.partial || (y.range && y.range[0].slice(5) !== '01-01');
  function versusChanges(y, py, name) {
    const out = [], a = (py.people || [])[0], b = (y.people || [])[0];
    if (a && b) out.push(a.id === b.id ? ['🤝', tx('cmp_side_same'), name(b)] : ['🤝', tx('cmp_side_new'), name(a) + '  →  ' + name(b)]);
    const before = new Set((py.people || []).map(p => p.id));
    const fresh = (y.people || []).slice(1, 4).filter(p => !before.has(p.id));
    if (fresh.length) out.push(['🆕', tx('cmp_newcrew'), fresh.map(name).join(', ')]);
    const sa = (py.top_servers || [])[0], sb = (y.top_servers || [])[0];
    if (sa && sb && (sa.gid || sa.name) !== (sb.gid || sb.name)) out.push(['🏠', tx('cmp_server'), name(sa) + '  →  ' + name(sb)]);
    const pa = persona(py), pb = persona(y);
    out.push(['🎭', tx('your_type'), pa.key === pb.key ? `${pb.e} ${pb.title}, ${tx('cmp_again')}` : `${pa.title}  →  ${pb.e} ${pb.title}`]);
    return out.slice(0, 4);
  }
  const dayMonth = (y) => (y.range && y.range[1]
    ? fmtDay(y.range[0], { day: 'numeric', month: 'long' }) + ' – ' + fmtDay(y.range[1], { day: 'numeric', month: 'long' }) : '');
  function rangeDays(y) {
    const r = y.range || [];
    if (r[0] && r[1]) return Math.round((dayDate(r[1]) - dayDate(r[0])) / 864e5) + 1;
    return yearDays(y.year).length;
  }

  function buildSlides(y) {
    const L = [];
    const name = USER.global_name || USER.username || '';
    const P = persona(y);
    // 1 ─ intro: a cover — who, the year set huge, the dates it covers
    L.push({ key: 'intro', theme: 'intro', dur: 5000, title: () => tx('s_intro_t', { y: y.year }),
      html: () => {
        const bg = heroAvatarCss();
        return `<div class="cp-cover-who cp-a"><div class="cp-cover-av"${bg ? ` style="background-image:${E(bg)}"` : ''}>${bg ? '' : E(initials(name))}</div>` +
          `<span>@${E(USER.username || '')}</span></div>` +
          `<div class="cp-finish" aria-hidden="true"></div>` +
          `<div class="cp-year-big" aria-label="${E(y.year)}">${Array.from(String(y.year)).map((c, i) => `<span style="--i:${i}">${E(c)}</span>`).join('')}</div>` +
          `<div ${A(520, 'cp-h1')}>${t('s_intro_h', { name })}</div>` +
          `<div ${A(640, 'cp-range')}>${E(rangeText(y))}</div>` +
          `<div class="cp-hint">${t('hint_tap')}</div>`;
      } });
    // 2 ─ messages: the figure, a ledger row, then the months as a chart
    const delta = y.prev && y.prev.msgs ? Math.round(((y.msgs - y.prev.msgs) / y.prev.msgs) * 100) : null;
    L.push({ key: 'msgs', theme: 'msgs', dur: 8000, title: () => tx('s_msgs_t'),
      html: () => `<div ${A(0, 'cp-lead')}>${t('s_msgs_k', { y: y.year })}</div>` +
        `<div ${A(80, 'cp-big')} data-count="${y.msgs}">0</div>` +
        `<div ${A(160, 'cp-unit')}>${t('messages')}</div>` +
        (delta !== null ? `<div ${A(300, 'cp-delta ' + (delta >= 0 ? 'up' : 'down'))}><b>${delta >= 0 ? '▲' : '▼'} ${Math.abs(delta)}%</b> ${t('vs_prev', { y: y.prev.year })}</div>` : '') +
        `<div ${A(420, 'cp-figs')}>` +
        `<div><b data-count="${y.words || 0}">0</b><span>${t('words')}</span></div>` +
        `<div><b>${nf(y.active_days ? y.msgs / y.active_days : 0)}</b><span>${t('per_day')}</span></div>` +
        `<div><b>${nf(y.attachments)}</b><span>${t('attachments')}</span></div></div>` +
        `<div ${A(520, 'cp-months')}>${barsHtml(y.monthly || [])}</div>` });
    // 3 ─ rhythm: days present, and the year drawn as one line per day
    if (y.active_days) L.push({ key: 'rhythm', theme: 'rhythm', dur: 8500, title: () => tx('s_rhythm_t'),
      html: () => `<div ${A(0, 'cp-lead')}>${t('s_rhythm_k')}</div>` +
        `<div ${A(80, 'cp-big')} data-count="${y.active_days}">0</div>` +
        `<div ${A(160, 'cp-unit')}>${t('s_rhythm_h', { t: nf(rangeDays(y)) })}</div>` +
        `<div ${A(260, 'cp-code')}>${barcodeHtml(y)}<div class="cp-code-id"><span>CHECKPOINT ${E(y.year)}</span>` +
        `<span>${nf(y.active_days)} / ${nf(rangeDays(y))}</span></div></div>` +
        `<div ${A(700, 'cp-note')}>${t('s_rhythm_foot')}</div>` });
    // 4 ─ clock: the 24-hour dial beside the busiest hour, then the persona stamp
    if (y.msgs) L.push({ key: 'clock', theme: 'clock', dur: 9500, title: () => tx('s_clock_t'),
      html: () => {
        const H = y.hours || new Array(24).fill(0), W = y.weekdays || new Array(7).fill(0);
        const peak = H.indexOf(Math.max(...H)), wmx = Math.max(1, ...W), wd = WD();
        return `<div ${A(0, 'cp-lead')}>${t('s_clock_k')}</div>` +
          `<div class="cp-clockrow"><div ${A(60, 'cp-clock')}>${clockSvg(H)}</div>` +
          `<div ${A(200)}><div class="cp-peak"><b>${pad(peak)}:00</b><span>${t('peak_hour')}</span></div>` +
          `<div class="cp-wd">${W.map((v, i) => `<div><i class="${v === wmx ? 'peak' : ''}" style="--h:${Math.max(4, (v / wmx) * 100)}%;--i:${i}"></i><span>${E(Array.from(wd[i])[0])}</span></div>`).join('')}</div></div></div>` +
          `<div class="cp-persona" style="--d:1500">${sealHtml(P)}` +
          `<div class="cp-persona-t"><div class="pk">${t('your_type')}</div><div class="pt">${E(P.title)}</div><div class="pd">${E(P.desc)}</div></div>` +
          (P.traits.length ? `<div class="cp-traits">${P.traits.map(x => `<span class="cp-trait">${E(x)}</span>`).join('')}</div>` : '') + `</div>`;
      } });
    // 5 ─ voice: hours, how the time split, and a short ledger
    const v = y.voice;
    if (v && v.ms > 0) L.push({ key: 'voice', theme: 'voice', dur: 9000, title: () => tx('s_voice_t'),
      html: () => {
        const talk = (v.speaking_ms || 0) + (v.listening_ms || 0);
        const sp = talk ? Math.round((v.speaking_ms / talk) * 100) : 0;
        const dmp = v.ms ? Math.round((v.dm_ms / v.ms) * 100) : 0;
        const lg = v.longest || {};
        const split = (a, b, la, lb, d) => `<div ${A(d)}><div class="cp-split-l"><span>${la}</span><span>${lb}</span></div>` +
          `<div class="cp-split"><i style="width:${a}%"></i><i style="width:${b}%"></i></div></div>`;
        const row = (k, val, small) => `<div><dt>${k}</dt><dd>${val}${small ? `<small>${small}</small>` : ''}</dd></div>`;
        return `<div ${A(0, 'cp-lead')}>${t('s_voice_k')}</div>` +
          `<div ${A(80, 'cp-big')}>${E(hrs(v.ms))}</div>` +
          `<div ${A(160, 'cp-unit')}>${t('hours')}</div>` +
          (v.ms >= 86400000 ? `<div ${A(240, 'cp-sub')}>${t('voice_days', { n: nf1(v.ms / 86400000) })}</div>` : '') +
          `<div class="cp-splits">` +
          (talk ? split(sp, 100 - sp, `🗣️ ${t('talked')} <b>${sp}%</b>`, `${t('listened')} <b>${100 - sp}%</b> 👂`, 360) : '') +
          (v.dm_ms && v.server_ms ? split(dmp, 100 - dmp, `📞 ${t('dm_calls')} <b>${hrs(v.dm_ms)}h</b>`, `<b>${hrs(v.server_ms)}h</b> ${t('server_voice')} 🔊`, 460) : '') +
          `</div><dl ${A(560, 'cp-dl')}>` +
          row(t('sessions'), nf(v.sessions)) +
          (lg.ms ? row(t('longest_call'), E(dur(lg.ms)), [lg.where ? E(lg.where) : '', lg.ts ? E(fmtShort(lg.ts)) : ''].filter(Boolean).join(', ')) : '') +
          (v.stream_ms ? row(t('golive'), hrs(v.stream_ms) + 'h') : '') +
          (v.dm_ms && v.server_ms ? '' : row(v.dm_ms ? t('dm_calls') : t('server_voice'), hrs(v.dm_ms || v.server_ms) + 'h')) +
          `</dl>`;
      } });
    // 6 ─ sidekick: a card that turns over
    const ppl = y.people || [];
    if (ppl[0]) {
      const p = ppl[0];
      L.push({ key: 'sidekick', theme: 'sidekick', dur: 9000, title: () => tx('s_side_t'),
        html: () => `<div ${A(0, 'cp-lead')}>${t('s_side_k')}</div>` +
          `<div ${A(80, 'cp-h1')}>${t('s_side_h')}</div>` +
          `<div ${A(200, 'cp-flip')} data-act="flip" tabindex="0" role="button" aria-label="${t('reveal')}"><div class="cp-flip-in">` +
          `<div class="cp-face front"><div class="qm">?</div><div class="cp-note">${t('tap_reveal')}</div></div>` +
          `<div class="cp-face back click" data-act="person" data-i="0">${avatarHtml(p.id, nameOf(p), 96)}<div class="nm">${E(nameOf(p))}</div>` +
          `<div class="st"><div><b>${nf(p.msgs)}</b>${t('messages')}</div>${p.call_ms ? `<div><b>${hrs(p.call_ms)}</b>${t('h_calls')}</div>` : ''}</div>` +
          (p.since ? `<div class="cp-note">${t('since', { d: fmtDay(p.since, { month: 'long', year: 'numeric' }) })}</div>` : '') +
          `</div></div></div><div ${A(480, 'cp-note')}>${t('side_note')}</div>`,
        after: el => setTimeout(() => {
          const f = $('.cp-flip', el);
          if (f && el.isConnected && !f.classList.contains('flipped')) f.classList.add('flipped');
        }, RM ? 0 : 1400) });
    }
    // 7 ─ squad: the crew as a stack of faces, then the standings (#1 was the sidekick)
    const squad = ppl.slice(1, 4), crew = (y.groups || [])[0];
    if (squad.length || crew) L.push({ key: 'squad', theme: 'squad', dur: 9000, title: () => tx('s_squad_t'),
      html: () => `<div ${A(0, 'cp-lead')}>${t('s_squad_k')}</div>` +
        `<div ${A(80, 'cp-h1')}>${t('s_squad_h')}</div>` +
        (squad.length ? `<div class="cp-stack">${squad.map((p, i) => `<span style="--i:${i}">${avatarHtml(p.id, nameOf(p), 72)}</span>`).join('')}</div>` : '') +
        `<ol class="cp-rank">${squad.map((p, i) =>
          `<li ${A(420 + i * 110, 'click')} data-act="person" data-i="${i + 1}" tabindex="0" role="button">` +
          `<span class="rk">${pad(i + 2)}</span><span class="nm">${E(nameOf(p))}</span>` +
          `<span class="mt">${t('n_msgs_short', { n: nf(p.msgs) })}${p.call_ms ? ', ' + hrs(p.call_ms) + 'h' : ''}</span></li>`).join('')}` +
        (crew ? `<li ${A(420 + squad.length * 110, 'crew click')} data-act="group" data-i="0" tabindex="0" role="button">` +
          `<span class="rk">👥</span><span class="nm">${E(crew.name)}</span><span class="mt">${t('crew_meta', { n: nf(crew.msgs), m: crew.members })}</span></li>` : '') +
        `</ol><div ${A(900, 'cp-note')}>${t('squad_note')}</div>` });
    // 8 ─ servers: a bar chart, home base first
    const srvs = y.top_servers || [];
    if (srvs.length) {
      const score = s => s.msgs + s.voice_ms / 60000, mx = Math.max(1, ...srvs.map(score));
      L.push({ key: 'servers', theme: 'servers', dur: 9000, title: () => tx('s_srv_t'),
        html: () => `<div ${A(0, 'cp-lead')}>${t('s_srv_k')}</div>` +
          `<div ${A(80, 'cp-h1')}>${t('s_srv_h', { name: srvs[0].name })}</div>` +
          `<div class="cp-hbars">${srvs.map((s, i) =>
            `<div ${A(200 + i * 90, 'cp-hrow click')} data-act="server" data-i="${i}" tabindex="0" role="button">${srvIcon(s.gid, s.name, 28)}` +
            `<span class="sn">${E(s.name)}</span><span class="sv">${t('n_msgs_short', { n: nf(s.msgs) })}${s.voice_ms ? ', 🎙️ ' + hrs(s.voice_ms) + 'h' : ''}</span>` +
            `<div class="cp-hbar"><i style="--w:${Math.max(3, (score(s) / mx) * 100)}%;--i:${i}"></i></div></div>`).join('')}</div>` +
          (y.hangout ? `<div ${A(300 + srvs.length * 90, 'cp-hangout')}>🔊 ${t('hangout')}: <b>${E(y.hangout.name || tx('voice_channel'))}</b>` +
            `${y.hangout.server ? ', ' + E(y.hangout.server) : ''}<span>${t('hangout_meta', { h: hrs(y.hangout.ms), n: nf(y.hangout.n) })}</span></div>` : '') });
    }
    // 9 ─ emoji: a podium, then the words set as a line of type
    const em = y.emoji || [], wds = y.words_top || [];
    if (em.length || wds.length) L.push({ key: 'emoji', theme: 'emoji', dur: 9000, title: () => tx('s_emo_t'),
      html: () => {
        const top = em.slice(0, 3), order = [1, 0, 2].filter(i => top[i]);
        return `<div ${A(0, 'cp-lead')}>${t('s_emo_k')}</div>` +
          `<div ${A(80, 'cp-h1')}>${em.length ? t('s_emo_h') : t('s_words_h')}</div>` +
          (top.length ? `<div class="cp-podium">${order.map(i =>
            `<div class="cp-pod"><div class="pe" style="--d:${[500, 250, 0][i]}">${emo(top[i][0])}</div>` +
            `<div class="pb" style="--h:${[150, 108, 80][i]}px;--d:${[260, 130, 0][i]}"><b>${i + 1}</b><span>${nf(top[i][1])}×</span></div></div>`).join('')}</div>` : '') +
          (em.length > 3 ? `<div ${A(1100, 'cp-more')}>${em.slice(3, 8).map(x => emo(x[0]) + ' ' + nf(x[1])).join('&emsp;')}</div>` : '') +
          (wds.length ? `<div ${A(1150, 'cp-note')}>${t('top_words')}</div><div class="cp-words">${wds.slice(0, 14).map((w, i) =>
            `<span style="--i:${i};--s:${(1.5 - i * 0.045).toFixed(2)}">${E(w[0])}<small>${nf(w[1])}</small></span>`).join('')}</div>` : '');
      } });
    // 10 ─ games: the year's main game large, the rest on a shelf
    // (hours are all-time and already listed on Home, so only the top game shows them)
    const gm = y.games || [];
    if (gm.length) L.push({ key: 'games', theme: 'games', dur: 8000, title: () => tx('s_games_t'),
      html: () => `<div ${A(0, 'cp-lead')}>${t('s_games_k')}</div>` +
        `<div ${A(80, 'cp-h1')}>${t('s_games_h', { name: gameName(gm[0]) })}</div>` +
        `<div ${A(220, 'cp-gtop')}>${gameIcon(gm[0], 88)}<div class="gn">${E(gameName(gm[0]))}</div>` +
        `<div class="gh">${nf1(gm[0].hours)}h <small>${t('total_lbl')}</small></div></div>` +
        (gm.length > 1 ? `<div ${A(380, 'cp-shelf-l')}>${t('also_played')}</div><div class="cp-shelf">${gm.slice(1, 5).map((g, i) =>
          `<div ${A(440 + i * 80)}>${gameIcon(g, 48)}<span>${E(gameName(g))}</span></div>`).join('')}</div>` : '') +
        `<div ${A(700, 'cp-note')}>${t('games_note', { y: y.year })}</div>` });
    // 11 ─ fun facts: printed like a receipt, then one message quoted
    const ev = y.events || {}, facts = [];
    const f = (e, n, k) => { if (n) facts.push([e, n, k]); };
    f('😂', y.laughs, t('f_laughs'));
    f('❓', y.questions, t('f_questions'));
    f('📢', y.caps, t('f_caps'));
    if (y.links) facts.push(['🔗', y.links, y.domains && y.domains[0] ? t('f_links', { d: y.domains[0][0] }) : t('f_links0')]);
    f('👍', ev.add_reaction, t('f_react'));
    f('📱', ev.app_opened, t('f_opens'));
    f('✏️', ev.message_edited, t('f_edits'));
    f('⚡', (ev.slash_command_used || 0) + (ev.application_command_used || 0), t('f_slash'));
    const mn = (y.mentions || [])[0];
    let quote = '';
    if (y.longest && y.longest.len > 40) quote = `<div ${A(900, 'cp-quote click')} data-act="msg" data-ch="${E(y.longest.ch)}" data-mid="${E(y.longest.id)}" tabindex="0" role="button">` +
      `<div class="k">${t('f_longest', { n: nf(y.longest.len) })}</div><div class="cp-q">“${E(y.longest.preview)}”</div></div>`;
    else if (y.first && y.first.preview) quote = `<div ${A(900, 'cp-quote click')} data-act="msg" data-ch="${E(y.first.ch)}" data-mid="${E(y.first.id)}" tabindex="0" role="button">` +
      `<div class="k">${t('f_first', { y: y.year, d: fmtShort(y.first.ts) })}</div><div class="cp-q">“${E(y.first.preview)}”</div></div>`;
    if (facts.length >= 2) L.push({ key: 'fun', theme: 'fun', dur: 9500, title: () => tx('s_fun_t'),
      html: () => `<div ${A(0, 'cp-lead')}>${t('s_fun_k')}</div>` +
        `<div ${A(80, 'cp-h1')}>${t('s_fun_h')}</div>` +
        `<div ${A(160, 'cp-receipt')}><div class="cp-receipt-h"><span>CHECKPOINT</span><span>${E(y.year)}</span></div>${facts.slice(0, 7).map(([e, n, k], i) =>
          `<div class="cp-rc" style="--i:${i}"><span>${e} ${k}</span><i></i><b data-count="${n}">0</b></div>`).join('')}` +
        (mn && mn[1] ? `<div class="cp-rc cp-rc-at" style="--i:${Math.min(7, facts.length)}"><span>@ ${t('f_mention', { name: mn[1] })}</span><i></i><b>${nf(mn[2])}×</b></div>` : '') +
        `</div>${quote}` });
    // 12 ─ versus: last year against this one, as a scoreboard
    const pyd = y.prev && DATA.data[y.prev.year];
    if (pyd) L.push({ key: 'versus', theme: 'versus', dur: 9500, title: () => tx('s_cmp_t'),
      html: () => {
        const rows = versusRows(y), chg = versusChanges(y, pyd, o => E(nameOf(o)));
        return `<div class="cp-vs-page" tabindex="0"><div ${A(0, 'cp-lead')}>${t('s_cmp_k', { y: y.prev.year })}</div>` +
          `<div ${A(80, 'cp-vs-head')}><span>${E(y.prev.year)}</span><i aria-hidden="true"></i><b>${E(y.year)}</b></div>` +
          `<div class="cp-vs">${rows.map((r, i) => `<div ${A(240 + i * 120, 'cp-vs-row')}>` +
            `<span class="a">${E(versusValue(r, r.a))}</span>` +
            `<span class="l">${r.l}${r.d !== null ? `<em class="${r.d >= 0 ? 'up' : 'down'}">${r.d >= 0 ? '▲' : '▼'} ${Math.abs(r.d)}%</em>` : ''}</span>` +
            `<span class="b">${E(versusValue(r, r.b))}</span></div>`).join('')}</div>` +
          `<div class="cp-vs-chg">${chg.map((c, i) => `<div ${A(720 + i * 110)}><span class="cp-vs-icon" aria-hidden="true">${c[0]}</span><div><small>${c[1]}</small><b>${c[2]}</b></div></div>`).join('')}</div>` +
          (versusPartial(y) ? `<div ${A(1150, 'cp-note')}>${t('cmp_same', { d: dayMonth(y) })}</div>` : '') + '</div>';
      } });
    // 13 ─ summary / share card
    L.push({ key: 'summary', theme: 'summary', dur: Infinity, title: () => tx('s_sum_t'),
      html: () => `<div ${A(0, 'cp-lead')}>${t('s_sum_k', { y: y.year })}</div>` +
        `<div ${A(100, 'cp-share')}><img class="cp-share-img" id="cp-share-img" alt="${t('share_alt', { y: y.year })}">` +
        `<div class="cp-actions"><button class="cp-act primary" type="button" data-act="save" disabled>${t('save_png')}</button>` +
        (canCopy() ? `<button class="cp-act" type="button" data-act="copy" disabled>${t('copy_img')}</button>` : '') +
        `<button class="cp-act" type="button" data-act="share">${t('share_all')}…</button>` +
        `<button class="cp-act" type="button" data-act="replay">↺ ${t('replay')}</button></div>` +
        `<label class="cp-toggle"><input type="checkbox" data-act="hide"${S.shareHide ? ' checked' : ''}> ${t('hide_names')}</label></div>`,
      // the one celebratory moment of the story
      after: () => { renderShare(y); if (!RM) setTimeout(() => S.open && confetti(100), 260); } });
    return L;
  }

  // ── canvas kit: shared by the summary card, the story cards and the poster ──
  const canCopy = () => !!(navigator.clipboard && navigator.clipboard.write && window.ClipboardItem);
  const toBlob = cv => new Promise((res, rej) => {
    try { cv.toBlob(b => (b ? res(b) : rej(new Error('empty canvas'))), 'image/png'); } catch (e) { rej(e); }
  });
  const PAPER = '#f0ede4', PINK = '#19181c', PMUTED = '#6e6a61';
  const CF = (w, s) => `${w} ${s}px "Sofia Sans", "Segoe UI", system-ui, sans-serif`;
  const CD = (w, s) => `${w} ${s}px "Sofia Sans Extra Condensed", "Arial Narrow", sans-serif`;
  const CS = (w, s) => `italic ${w} ${s}px "Noto Serif Display", Georgia, serif`;
  const CM = (w, s) => `${w} ${s}px "JetBrains Mono", Consolas, monospace`;
  async function loadFonts() {
    try {
      if (document.fonts && document.fonts.load) {
        await Promise.race([Promise.all([document.fonts.load(CD(900, 60)), document.fonts.load(CF(600, 30)),
          document.fonts.load(CS(700, 60)), document.fonts.load(CM(500, 30))]), new Promise(r => setTimeout(r, 900))]);
      }
    } catch (e) { /* offline: the system fallbacks draw instead */ }
  }
  function mixHex(a, b, k) {
    const p = h => [1, 3, 5].map(i => parseInt(h.slice(i, i + 2), 16));
    const x = p(a), z = p(b);
    return '#' + x.map((v, i) => Math.round(v * k + z[i] * (1 - k)).toString(16).padStart(2, '0')).join('');
  }
  const cap = s => { s = String(s || ''); return s.charAt(0).toUpperCase() + s.slice(1); };
  function checker(c, x, y0, w, h, sq) {
    for (let i = 0; i * sq < w; i++) {
      for (let j = 0; j * sq < h; j++) {
        c.fillStyle = (i + j) % 2 ? PAPER : PINK;
        c.fillRect(x + i * sq, y0 + j * sq, Math.min(sq, w - i * sq), Math.min(sq, h - j * sq));
      }
    }
  }
  function hatch(c, color) {
    const p = document.createElement('canvas'); p.width = p.height = 14;
    const q = p.getContext('2d');
    q.strokeStyle = color; q.lineWidth = 3.5; q.lineCap = 'square';
    [[0, 14, 14, 0], [-7, 7, 7, -7], [7, 21, 21, 7]].forEach(([a, b, d, e]) => { q.beginPath(); q.moveTo(a, b); q.lineTo(d, e); q.stroke(); });
    return c.createPattern(p, 'repeat');
  }
  function grain(c, W, H, rgb, n) {
    for (let i = 0; i < n; i++) {
      c.fillStyle = `rgba(${rgb},${(Math.random() * 0.05).toFixed(3)})`;
      c.fillRect(Math.random() * W, Math.random() * H, 2, 2);
    }
  }
  function rr(c, x, y, w, h, r) {
    c.beginPath();
    c.moveTo(x + r, y); c.arcTo(x + w, y, x + w, y + h, r); c.arcTo(x + w, y + h, x, y + h, r);
    c.arcTo(x, y + h, x, y, r); c.arcTo(x, y, x + w, y, r); c.closePath();
  }
  function fitText(c, s, maxW) {
    s = String(s == null ? '' : s);
    if (c.measureText(s).width <= maxW) return s;
    while (s.length > 1 && c.measureText(s + '…').width > maxW) s = s.slice(0, -1);
    return s + '…';
  }
  function textLines(c, s, maxW, maxLines) {
    const words = String(s || '').split(/\s+/).filter(Boolean), out = [];
    let line = '';
    for (let i = 0; i < words.length; i++) {
      const test = line ? line + ' ' + words[i] : words[i];
      if (c.measureText(test).width > maxW && line) {
        if (out.length + 1 >= maxLines) { out.push(fitText(c, line + ' ' + words.slice(i).join(' '), maxW)); return out; }
        out.push(line); line = words[i];
      } else line = test;
    }
    if (line) out.push(fitText(c, line, maxW));
    return out;
  }
  function wrapText(c, s, x, y, maxW, lh, maxLines) {
    const ls = textLines(c, s, maxW, maxLines);
    ls.forEach((l, i) => c.fillText(l, x, y + i * lh));
    return ls.length;
  }
  function loadImg(src) {
    return new Promise(res => {
      if (!src || !src.startsWith('data:')) return res(null);     // only data: URIs keep the canvas exportable
      const im = new Image(); im.onload = () => res(im); im.onerror = () => res(null); im.src = src;
    });
  }
  async function drawPic(c, src, x, y, size, round) {
    const im = await loadImg(src || '');
    if (!im) return false;
    c.save(); c.beginPath();
    if (round) c.arc(x + size / 2, y + size / 2, size / 2, 0, Math.PI * 2); else rr(c, x, y, size, size, size * 0.22);
    c.clip(); c.drawImage(im, x, y, size, size); c.restore();
    return true;
  }
  const customEmoji = e => { const m = /^<a?:(\w+):(\d+)>$/.exec(e || ''); return m ? { name: m[1], src: EMO_IMG[m[2]] || '' } : null; };
  const avatarSrc = id => (id && PPL[id] && PPL[id].avatar) || '';
  async function avatarImg() {
    const m = /^url\("?(.*?)"?\)$/.exec(heroAvatarCss() || '');
    return loadImg(m ? m[1] : '');
  }
  const deltaOf = y => (y.prev && y.prev.msgs ? Math.round(((y.msgs - y.prev.msgs) / y.prev.msgs) * 100) : null);
  const peakHour = y => { const H = y.hours || []; return H.length ? H.indexOf(Math.max(...H)) : 0; };
  const shown = s => (S.shareHide ? '•••••' : s);

  // ── the summary card (4:5): a printed keepsake on paper ───────────
  async function drawSummaryCard(y) {
    const W = 1080, H = 1350, cv = document.createElement('canvas');
    cv.width = W; cv.height = H;
    const c = cv.getContext('2d');
    await loadFonts();
    const INK = { ink: PINK, muted: PMUTED, line: 'rgba(25,24,28,.22)', msg: '#4650d6',
      days: '#c9561f', voice: '#12895a', people: '#b77708', crew: '#c43c5c', server: '#137f8c' };
    const hide = S.shareHide, P = persona(y);
    const rule = (x1, y1, x2, y2, dash) => {
      c.strokeStyle = INK.line; c.lineWidth = 2; c.setLineDash(dash ? [6, 8] : []);
      c.beginPath(); c.moveTo(x1, y1); c.lineTo(x2, y2); c.stroke(); c.setLineDash([]);
    };
    c.fillStyle = PAPER; c.fillRect(0, 0, W, H);
    grain(c, W, H, '25,24,28', 2600);
    checker(c, 0, 0, W, 56, 28);
    c.textBaseline = 'alphabetic'; c.textAlign = 'left';
    c.fillStyle = INK.ink; c.font = CD(900, 56); c.fillText('CHECKPOINT', 80, 150);
    c.textAlign = 'right'; c.fillStyle = INK.msg; c.font = CD(900, 150); c.fillText(String(y.year), 1004, 196);
    if (y.partial) { c.fillStyle = INK.muted; c.font = CM(500, 22); c.fillText(tx('until', { d: fmtShort(y.range[1]) }), 1000, 230); }
    c.textAlign = 'left';
    c.fillStyle = INK.muted; c.font = CS(500, 28);
    c.fillText(fitText(c, hide ? tx('s_intro_h', { name: '' }).replace(/[,\s]+$/, '') : tx('s_intro_h', { name: USER.global_name || USER.username }), 560), 80, 196);
    rule(80, 252, 1000, 252);
    const av = hide ? null : await avatarImg();
    c.save(); c.beginPath(); c.arc(135, 330, 55, 0, Math.PI * 2); c.closePath();
    if (av) { c.clip(); c.drawImage(av, 80, 275, 110, 110); }
    else {
      c.fillStyle = '#5865f2'; c.fill(); c.fillStyle = '#fff'; c.font = CD(900, 56); c.textAlign = 'center';
      c.fillText(hide ? '?' : initials(USER.global_name || USER.username), 135, 350); c.textAlign = 'left';
    }
    c.restore();
    c.strokeStyle = INK.ink; c.lineWidth = 3; c.beginPath(); c.arc(135, 330, 58, 0, Math.PI * 2); c.stroke();
    c.fillStyle = INK.ink; c.font = CD(900, 76);
    c.fillText(fitText(c, shown(String(USER.global_name || USER.username).toUpperCase()), 770), 218, 340);
    c.fillStyle = INK.muted; c.font = CM(500, 24);
    c.fillText(fitText(c, hide ? '' : '@' + USER.username, 770), 220, 378);
    c.fillStyle = INK.ink; rr(c, 80, 420, 920, 200, 18); c.fill();
    c.fillStyle = '#7cb8ff'; c.font = CM(500, 22); c.fillText(tx('your_type'), 116, 470);
    c.fillStyle = PAPER; c.font = CS(700, 54); c.fillText(fitText(c, P.title, 700), 116, 532);
    c.fillStyle = '#c9c6bd'; c.font = CF(500, 25); wrapText(c, P.desc, 116, 574, 700, 32, 2);
    c.font = CF(400, 100); c.textAlign = 'right'; c.fillText(P.e, 966, 560); c.textAlign = 'left';
    const first = customEmoji(((y.emoji || [])[0] || [])[0]);
    const topPic = first && first.src ? await loadImg(first.src) : null;
    const topEmoji = topPic ? '' : (y.emoji || []).map(e => e[0]).find(e => e[0] !== '<') || '—';
    const stats = [
      [nf(y.msgs), tx('messages'), INK.msg], [nf(y.words), tx('words'), INK.ink],
      y.voice && y.voice.ms ? [hrs(y.voice.ms), tx('in_voice'), INK.voice] : [nf(y.active_days), tx('active_days'), INK.days],
      [nf(y.streak ? y.streak.len : 0), tx('streak'), INK.days], [topEmoji, tx('top_emoji'), INK.ink],
      [y.busiest ? nf(y.busiest[1]) : '—', tx('best_day'), INK.people],
    ];
    const cw = 920 / 3;
    rule(80, 660, 1000, 660); rule(80, 840, 1000, 840); rule(80, 1020, 1000, 1020);
    [1, 2].forEach(k => rule(80 + cw * k, 680, 80 + cw * k, 1000));
    stats.forEach((s, i) => {
      const x = 80 + (i % 3) * cw + (i % 3 ? 28 : 0), yy = 660 + Math.floor(i / 3) * 180;
      if (i === 4 && topPic) c.drawImage(topPic, x, yy + 28, 88, 88);
      else { c.fillStyle = s[2]; c.font = i === 4 ? CF(400, 72) : CD(900, 96); c.fillText(fitText(c, s[0], cw - 48), x, yy + 104); }
      c.fillStyle = INK.muted; c.font = CF(600, 25); c.fillText(fitText(c, s[1], cw - 48), x, yy + 146);
    });
    const ppl = y.people || [];
    c.font = CM(500, 22);
    c.fillStyle = INK.people; c.fillText(tx('sidekick'), 80, 1070);
    c.fillStyle = INK.crew; c.fillText(tx('squad'), 80, 1166);
    c.fillStyle = INK.ink; c.font = CD(900, 56);
    c.fillText(fitText(c, ppl[0] ? shown(String(nameOf(ppl[0])).toUpperCase()) : '—', 520), 80, 1124);
    c.font = CF(700, 30);
    c.fillText(fitText(c, ppl.slice(1, 4).map(p => (hide ? '•••' : nameOf(p))).join(', ') || '—', 900), 80, 1206);
    const srv = (y.top_servers || [])[0];
    if (srv) {
      c.textAlign = 'right';
      c.fillStyle = INK.server; c.font = CM(500, 22); c.fillText(tx('top_server'), 1000, 1070);
      c.fillStyle = INK.ink; c.font = CD(800, 44); c.fillText(fitText(c, shown(srv.name), 380), 1000, 1122);
      c.textAlign = 'left';
    }
    rule(80, 1244, 1000, 1244, true);
    checker(c, 80, 1270, 32, 32, 16);
    c.fillStyle = INK.muted; c.font = CM(500, 22);
    c.fillText('Discord Archive Viewer', 128, 1294);
    c.textAlign = 'right';
    c.fillText(rangeText(y), 1000, 1294);
    c.textAlign = 'left';
    return cv;
  }
  let summaryRender = 0;
  async function renderShare(y) {
    const slide = S.el;
    const img = slide && $('#cp-share-img', slide);
    if (!img) return;
    const job = ++summaryRender;
    const buttons = $$('[data-act="save"], [data-act="copy"]', slide);
    buttons.forEach(button => { button.disabled = true; });
    if (S.shareUrl) URL.revokeObjectURL(S.shareUrl);
    S.shareUrl = ''; S.shareBlob = null;
    img.removeAttribute('src');
    try {
      const b = await toBlob(await drawSummaryCard(y));
      if (job !== summaryRender || !S.open || S.el !== slide) return;
      S.shareUrl = URL.createObjectURL(b); S.shareBlob = b; img.src = S.shareUrl;
      buttons.forEach(button => { button.disabled = false; });
    } catch (e) { console.warn('[Checkpoint] share card export failed', e); }
  }

  // ── story cards (9:16): one per slide, same inks and type as the story ──
  // They carry numbers and names only — never the text of a message.
  const SINK = { intro: '#8f98ff', msgs: '#a3aaff', rhythm: '#ff9b5c', clock: '#7cb8ff', voice: '#3ecf8e',
    people: '#f5b83d', servers: '#38c6d9', emoji: '#ffd84d', games: '#a6e05a', fun: '#e8a3ff', versus: '#ece9e0' };
  const SOFT = 'rgba(240,237,228,.72)', LINE = 'rgba(240,237,228,.16)';
  function storyBase(key, y, page, total) {
    const W = 1080, H = 1920, cv = document.createElement('canvas');
    cv.width = W; cv.height = H;
    const c = cv.getContext('2d'), ink = SINK[key] || SINK.msgs;
    c.fillStyle = mixHex(ink, '#0e0e11', 0.15); c.fillRect(0, 0, W, H);
    const hx = page % 2 ? 900 : 180, hy = page % 3 === 1 ? 1480 : 420;          // halftone spot
    c.fillStyle = ink;
    for (let x = hx - 440; x < hx + 440; x += 18) {
      for (let yy = hy - 440; yy < hy + 440; yy += 18) {
        const d = Math.hypot(x - hx, yy - hy) / 440;
        if (d >= 1) continue;
        c.globalAlpha = 0.42 * (1 - d); c.beginPath(); c.arc(x, yy, 3.2, 0, Math.PI * 2); c.fill();
      }
    }
    c.globalAlpha = 1;
    grain(c, W, H, '255,255,255', 3200);
    c.textBaseline = 'alphabetic'; c.textAlign = 'left';
    const seg = (920 - (total - 1) * 8) / total;                                // the story's progress bar
    for (let i = 0; i < total; i++) { c.fillStyle = i <= page ? PAPER : 'rgba(240,237,228,.22)'; c.fillRect(80 + i * (seg + 8), 60, seg, 6); }
    checker(c, 80, 104, 40, 40, 20);
    c.fillStyle = PAPER; c.font = CD(900, 54); c.fillText('CHECKPOINT', 138, 142);
    c.textAlign = 'right'; c.fillStyle = ink; c.fillText(String(y.year), 1000, 142); c.textAlign = 'left';
    c.fillStyle = 'rgba(240,237,228,.55)'; c.font = CM(500, 28);
    c.fillText('Discord Archive Viewer', 80, 1850);
    if (!S.shareHide && USER.username) { c.textAlign = 'right'; c.fillText('@' + USER.username, 1000, 1850); c.textAlign = 'left'; }
    return { cv, c, ink, y: 250 };
  }
  // layout pieces; each draws at the cursor k.y and moves it down
  const SL = {
    lead(k, s) { const c = k.c; c.fillStyle = mixHex(k.ink, PAPER, 0.5); c.font = CS(500, 56); const n = wrapText(c, s, 80, k.y + 56, 920, 66, 2); k.y += 56 + (n - 1) * 66 + 36; },
    h1(k, s) { const c = k.c; c.fillStyle = PAPER; c.font = CS(700, 80); const n = wrapText(c, s, 80, k.y + 78, 920, 88, 3); k.y += 78 + (n - 1) * 88 + 44; },
    big(k, s, max, color) {
      const c = k.c; let sz = max || 340;
      c.font = CD(900, sz);
      while (c.measureText(s).width > 930 && sz > 100) { sz -= 10; c.font = CD(900, sz); }
      c.fillStyle = color || PAPER; c.fillText(s, 72, k.y + sz * 0.8); k.y += sz * 0.84 + 4;
    },
    unit(k, s) { const c = k.c; c.fillStyle = k.ink; c.font = CD(800, 74); c.fillText(fitText(c, String(s).toUpperCase(), 920), 80, k.y + 64); k.y += 100; },
    sub(k, s) { const c = k.c; c.fillStyle = SOFT; c.font = CS(500, 44); c.fillText(fitText(c, s, 920), 80, k.y + 44); k.y += 74; },
    pill(k, s, bg) {
      const c = k.c; c.font = CM(600, 30); const w = c.measureText(s).width + 48;
      c.fillStyle = bg; rr(c, 80, k.y, w, 58, 29); c.fill();
      c.fillStyle = PINK; c.fillText(s, 104, k.y + 40); k.y += 90;
    },
    rows(k, list) {
      const c = k.c;
      list.filter(Boolean).forEach(([lab, val, small]) => {
        c.fillStyle = LINE; c.fillRect(80, k.y, 920, 2);
        c.fillStyle = SOFT; c.font = CF(500, 38); c.fillText(fitText(c, lab, val ? 560 : 920), 80, k.y + 68);
        if (val) { c.textAlign = 'right'; c.fillStyle = PAPER; c.font = CD(800, 66); c.fillText(fitText(c, val, 400), 1000, k.y + 74); }
        if (small) { c.textAlign = 'right'; c.fillStyle = 'rgba(240,237,228,.55)'; c.font = CM(400, 24); c.fillText(fitText(c, small, 520), 1000, k.y + 110); }
        c.textAlign = 'left'; k.y += small ? 130 : 106;
      });
      c.fillStyle = LINE; c.fillRect(80, k.y, 920, 2); k.y += 30;
    },
    bars(k, vals, labels, top, bottom) {
      const c = k.c, n = vals.length, gap = n > 14 ? 8 : 12, w = (920 - gap * (n - 1)) / n;
      const mx = Math.max(1, ...vals), peak = vals.indexOf(mx), base = bottom - 44, hmax = base - top - 50;
      const pat = hatch(c, mixHex(k.ink, '#0e0e11', 0.6));
      vals.forEach((v, i) => {
        const h = Math.max(4, (v / mx) * hmax), x = 80 + i * (w + gap);
        if (i === peak && v) {
          c.fillStyle = k.ink; c.fillRect(x, base - h, w, h);
          c.font = CD(800, 40); c.textAlign = 'center'; c.fillText(nf(v), x + w / 2, base - h - 14); c.textAlign = 'left';
        } else {
          c.fillStyle = pat; c.fillRect(x, base - h, w, h);
          c.strokeStyle = mixHex(k.ink, '#0e0e11', 0.5); c.lineWidth = 2; c.strokeRect(x + 1, base - h + 1, w - 2, h - 2);
        }
        if (labels[i]) { c.fillStyle = SOFT; c.font = CM(500, 24); c.textAlign = 'center'; c.fillText(labels[i], x + w / 2, bottom - 6); c.textAlign = 'left'; }
      });
      k.y = bottom + 30;
    },
    split(k, pct, left, right) {
      const c = k.c;
      c.font = CF(600, 36); c.fillStyle = SOFT; c.fillText(left, 80, k.y + 40);
      c.textAlign = 'right'; c.fillText(right, 1000, k.y + 40); c.textAlign = 'left';
      const w = Math.round(9.2 * pct);
      c.fillStyle = k.ink; rr(c, 80, k.y + 62, Math.max(8, w - 4), 30, 6); c.fill();
      c.fillStyle = hatch(c, mixHex(k.ink, '#0e0e11', 0.6)); rr(c, 80 + w + 4, k.y + 62, Math.max(8, 920 - w - 4), 30, 6); c.fill();
      k.y += 124;
    },
  };

  function storyDefs(y) {
    const D = [], v = y.voice, ppl = y.people || [], squad = ppl.slice(1, 4), crew = (y.groups || [])[0];
    const srvs = y.top_servers || [], em = y.emoji || [], wds = y.words_top || [], gm = y.games || [];
    const name = USER.global_name || USER.username || '', P = persona(y);
    D.push({ key: 'cover', ink: 'intro', draw: async k => {
      const c = k.c, av = S.shareHide ? null : await avatarImg();
      c.save(); c.beginPath(); c.arc(130, 316, 50, 0, Math.PI * 2); c.closePath();
      if (av) { c.clip(); c.drawImage(av, 80, 266, 100, 100); }
      else { c.fillStyle = '#5865f2'; c.fill(); c.fillStyle = '#fff'; c.font = CD(900, 52); c.textAlign = 'center'; c.fillText(S.shareHide ? '?' : initials(name), 130, 334); c.textAlign = 'left'; }
      c.restore();
      c.strokeStyle = k.ink; c.lineWidth = 4; c.beginPath(); c.arc(130, 316, 56, 0, Math.PI * 2); c.stroke();
      if (!S.shareHide) { c.fillStyle = SOFT; c.font = CM(500, 32); c.fillText('@' + (USER.username || ''), 208, 328); }
      c.save(); c.translate(540, 1000); c.rotate(-0.087);
      c.shadowColor = 'rgba(0,0,0,.45)'; c.shadowBlur = 30; c.shadowOffsetY = 12;
      checker(c, -760, -40, 1520, 80, 40); c.restore();
      const yr = String(y.year); let sz = 480;
      c.font = CD(900, sz);
      while (c.measureText(yr).width > 940 && sz > 200) { sz -= 10; c.font = CD(900, sz); }
      let x = 70;
      Array.from(yr).forEach((ch, i, arr) => { c.fillStyle = i === arr.length - 1 ? k.ink : PAPER; c.fillText(ch, x, 1470); x += c.measureText(ch).width; });
      const h = S.shareHide ? tx('s_intro_h', { name: '' }).replace(/[,\s]+$/, '') : tx('s_intro_h', { name });
      c.fillStyle = PAPER; c.font = CS(700, 84);
      const n = wrapText(c, h, 80, 1600, 920, 92, 2);
      c.fillStyle = SOFT; c.font = CM(500, 32); c.fillText(rangeText(y), 80, 1600 + n * 92 + 6);
    } });
    D.push({ key: 'messages', ink: 'msgs', draw: k => {
      const d = deltaOf(y);
      SL.lead(k, tx('s_msgs_k', { y: y.year })); SL.big(k, nf(y.msgs)); SL.unit(k, tx('messages'));
      if (d !== null) SL.pill(k, `${d >= 0 ? '▲' : '▼'} ${Math.abs(d)}%  ${tx('vs_prev', { y: y.prev.year })}`, d >= 0 ? k.ink : '#f0565a');
      SL.rows(k, [[cap(tx('words')), nf(y.words)], [cap(tx('per_day')), nf(y.active_days ? y.msgs / y.active_days : 0)], [cap(tx('attachments')), nf(y.attachments)]]);
      SL.bars(k, y.monthly || new Array(12).fill(0), MON().map(m => Array.from(m)[0]), Math.max(k.y, 1360), 1770);
    } });
    if (y.active_days) D.push({ key: 'rhythm', ink: 'rhythm', draw: k => {
      const c = k.c;
      SL.lead(k, tx('s_rhythm_k')); SL.big(k, nf(y.active_days)); SL.unit(k, tx('s_rhythm_h', { t: nf(rangeDays(y)) }));
      const top = k.y + 30, H = 430, days = yearDays(y.year), N = days.length;
      const counts = days.map(d => (HM[keyOf(d)] || [0])[0]), mx = Math.max(1, ...counts);
      const end = y.range && y.range[1] ? String(y.range[1]).slice(0, 10) : '9999';
      const busy = y.busiest ? days.findIndex(d => keyOf(d) === String(y.busiest[0]).slice(0, 10)) : -1;
      c.save(); c.translate(540, top + H / 2); c.rotate(-0.02); c.translate(-540, -(top + H / 2));
      c.shadowColor = 'rgba(0,0,0,.4)'; c.shadowBlur = 40; c.shadowOffsetY = 16;
      c.fillStyle = PAPER; rr(c, 80, top, 920, H, 12); c.fill();
      c.shadowColor = 'transparent';
      const bx = 120, bw = 840, bTop = top + 70, bBot = top + 300;
      days.forEach((d, i) => {
        if (keyOf(d) > end) return;
        const n = counts[i], h = n ? 20 + (bBot - bTop - 20) * Math.sqrt(n / mx) : 5;
        c.fillStyle = !n ? 'rgba(25,24,28,.2)' : i === busy ? mixHex(k.ink, '#000000', 0.7) : PINK;
        c.fillRect(bx + (i / N) * bw, bBot - h, Math.max(1.2, (bw / N) * 0.72), h);
      });
      if (busy >= 0) {
        const mx2 = bx + ((busy + 0.5) / N) * bw, right = busy > N * 0.55;
        c.fillStyle = PINK; c.fillRect(mx2, top + 44, 2, 22);
        c.font = CM(600, 24); c.textAlign = right ? 'right' : 'left';
        c.fillText(tx('an_busy', { n: nf(y.busiest[1]), d: fmtShort(y.busiest[0]) }), mx2 + (right ? 8 : -6), top + 38); c.textAlign = 'left';
      }
      c.fillStyle = 'rgba(25,24,28,.22)'; c.fillRect(bx, bBot + 8, bw, 2);
      c.fillStyle = PMUTED; c.font = CM(500, 22);
      MON().forEach((m, i) => { if (i % 2 === 0) c.fillText(m, bx + (Math.round((new Date(Number(y.year), i, 1) - days[0]) / 864e5) / N) * bw, bBot + 40); });
      const st = y.streak;
      if (st && st.len > 1) {
        const a = days.findIndex(d => keyOf(d) === String(st.start).slice(0, 10));
        if (a >= 0) {
          const sx = bx + (a / N) * bw, sw = Math.max(6, (st.len / N) * bw);
          c.strokeStyle = PINK; c.lineWidth = 3; c.beginPath(); c.moveTo(sx, bBot + 56); c.lineTo(sx, bBot + 70); c.lineTo(sx + sw, bBot + 70); c.lineTo(sx + sw, bBot + 56); c.stroke();
          c.fillStyle = PINK; c.font = CM(600, 24); c.fillText(tx('an_streak', { n: nf(st.len), a: fmtShort(st.start), b: fmtShort(st.end) }), Math.min(sx, 560), bBot + 104);
        }
      }
      c.setLineDash([8, 8]); c.strokeStyle = 'rgba(25,24,28,.25)'; c.lineWidth = 2;
      c.beginPath(); c.moveTo(110, top + H - 46); c.lineTo(970, top + H - 46); c.stroke(); c.setLineDash([]);
      c.fillStyle = PMUTED; c.font = CM(600, 24); c.fillText('CHECKPOINT ' + y.year, 120, top + H - 14);
      c.textAlign = 'right'; c.fillText(`${nf(y.active_days)} / ${nf(rangeDays(y))}`, 960, top + H - 14); c.textAlign = 'left';
      c.restore();
      k.y = top + H + 60;
      SL.rows(k, [y.busiest ? [cap(tx('best_day')), nf(y.busiest[1]), fmtDay(y.busiest[0])] : null,
        y.streak && y.streak.len ? [cap(tx('streak')), nf(y.streak.len), fmtShort(y.streak.start) + ' – ' + fmtShort(y.streak.end)] : null]);
    } });
    if (y.msgs) D.push({ key: 'hours', ink: 'clock', draw: k => {
      const c = k.c, H = y.hours || new Array(24).fill(0);
      SL.lead(k, tx('s_clock_k')); SL.big(k, pad(peakHour(y)) + ':00', 300, k.ink); SL.unit(k, tx('peak_hour'));
      SL.bars(k, H, H.map((_, i) => (i % 6 === 0 ? pad(i) : '')), k.y, k.y + 300);
      const top = Math.max(k.y + 10, 1250), h = 500;
      c.fillStyle = PAPER; rr(c, 80, top, 920, h, 24); c.fill();
      c.fillStyle = PINK; c.beginPath(); c.arc(230, top + 160, 110, 0, Math.PI * 2); c.fill();
      c.font = CF(400, 120); c.textAlign = 'center'; c.fillText(P.e, 230, top + 205); c.textAlign = 'left';
      c.fillStyle = mixHex(k.ink, '#000000', 0.6); c.font = CM(600, 28); c.fillText(tx('your_type'), 380, top + 100);
      c.fillStyle = PINK; c.font = CS(700, 72); const n = wrapText(c, P.title, 380, top + 176, 580, 76, 2);
      c.fillStyle = PMUTED; c.font = CF(500, 34); wrapText(c, P.desc, 120, top + 330 + Math.max(0, n - 2) * 40, 840, 44, 2);
      let tx0 = 120; c.font = CF(700, 28);
      P.traits.forEach(tr => {
        const w = c.measureText(tr).width + 36;
        if (tx0 + w > 960) return;
        c.fillStyle = PINK; rr(c, tx0, top + h - 86, w, 50, 25); c.fill();
        c.fillStyle = PAPER; c.fillText(tr, tx0 + 18, top + h - 51); tx0 += w + 12;
      });
    } });
    if (v && v.ms > 0) D.push({ key: 'voice', ink: 'voice', draw: k => {
      const talk = (v.speaking_ms || 0) + (v.listening_ms || 0), sp = talk ? Math.round((v.speaking_ms / talk) * 100) : 0;
      const dmp = v.ms ? Math.round((v.dm_ms / v.ms) * 100) : 0, lg = v.longest || {};
      SL.lead(k, tx('s_voice_k')); SL.big(k, hrs(v.ms)); SL.unit(k, tx('hours'));
      if (v.ms >= 86400000) SL.sub(k, tx('voice_days', { n: nf1(v.ms / 86400000) }));
      k.y += 20;
      if (talk) SL.split(k, sp, `${tx('talked')} ${sp}%`, `${tx('listened')} ${100 - sp}%`);
      if (v.dm_ms && v.server_ms) SL.split(k, dmp, `${tx('dm_calls')} ${hrs(v.dm_ms)}h`, `${hrs(v.server_ms)}h ${tx('server_voice')}`);
      k.y += 20;
      SL.rows(k, [[cap(tx('sessions')), nf(v.sessions)],
        lg.ms ? [cap(tx('longest_call')), dur(lg.ms), [lg.where && !S.shareHide ? lg.where : '', lg.ts ? fmtShort(lg.ts) : ''].filter(Boolean).join(', ')] : null,
        v.stream_ms ? [cap(tx('golive')), hrs(v.stream_ms) + 'h'] : null]);
    } });
    if (ppl[0]) D.push({ key: 'people', ink: 'people', draw: async k => {
      const p = ppl[0], c = k.c;
      if (!S.shareHide && avatarSrc(p.id)) {
        c.save(); c.strokeStyle = k.ink; c.lineWidth = 6; c.beginPath(); c.arc(900, k.y + 130, 96, 0, Math.PI * 2); c.stroke(); c.restore();
        await drawPic(c, avatarSrc(p.id), 812, k.y + 42, 176, true);
      }
      SL.lead(k, tx('s_side_k')); SL.big(k, shown(String(nameOf(p)).toUpperCase()), 250, k.ink);
      SL.rows(k, [[cap(tx('messages')), nf(p.msgs)], p.call_ms ? [cap(tx('h_calls')), hrs(p.call_ms)] : null,
        p.since ? [cap(tx('first_dm')), fmtDay(p.since, { month: 'short', year: 'numeric' })] : null]);
      if (squad.length || crew) {
        k.y += 30; SL.lead(k, tx('s_squad_k'));
        const list = squad.map((q, i) => ({ r: pad(i + 2), src: S.shareHide ? '' : avatarSrc(q.id), name: shown(nameOf(q)), v: nf(q.msgs) }))
          .concat(crew ? [{ r: '👥', src: '', name: shown(crew.name), v: nf(crew.msgs) }] : []);
        for (const it of list) {                         // standings: place, face, name, messages
          c.fillStyle = LINE; c.fillRect(80, k.y, 920, 2);
          c.fillStyle = k.ink; c.font = CD(900, 56); c.fillText(it.r, 80, k.y + 74);
          const has = await drawPic(c, it.src, 168, k.y + 20, 66, true);
          c.fillStyle = PAPER; c.font = CF(700, 40); c.fillText(fitText(c, it.name, 520), has ? 256 : 168, k.y + 66);
          c.textAlign = 'right'; c.font = CD(800, 62); c.fillText(it.v, 1000, k.y + 72); c.textAlign = 'left';
          k.y += 106;
        }
        c.fillStyle = LINE; c.fillRect(80, k.y, 920, 2); k.y += 30;
      }
    } });
    if (srvs.length) D.push({ key: 'servers', ink: 'servers', draw: async k => {
      const c = k.c, score = s => s.msgs + s.voice_ms / 60000, mx = Math.max(1, ...srvs.map(score));
      SL.lead(k, tx('s_srv_k')); SL.h1(k, tx('s_srv_h', { name: shown(srvs[0].name) }));
      k.y += 10;
      for (let i = 0; i < srvs.length; i++) {
        const s = srvs[i];
        const has = !S.shareHide && await drawPic(c, SRV_IMG[s.gid], 80, k.y - 8, 64, false);
        c.fillStyle = PAPER; c.font = CF(700, 42); c.fillText(fitText(c, shown(s.name), has ? 520 : 600), has ? 160 : 80, k.y + 44);
        c.textAlign = 'right'; c.fillStyle = SOFT; c.font = CM(500, 28);
        c.fillText(tx('n_msgs_short', { n: nf(s.msgs) }) + (s.voice_ms ? ', ' + hrs(s.voice_ms) + 'h' : ''), 1000, k.y + 42); c.textAlign = 'left';
        const w = Math.max(16, (score(s) / mx) * 920);
        c.fillStyle = i ? hatch(c, mixHex(k.ink, '#0e0e11', 0.65)) : k.ink; rr(c, 80, k.y + 66, w, 30, 6); c.fill();
        k.y += 136;
      }
      if (y.hangout) {
        k.y += 20;
        SL.rows(k, [[`🔊 ${shown(y.hangout.name || tx('voice_channel'))}`, hrs(y.hangout.ms) + 'h', tx('hangout')]]);
      }
    } });
    if (em.length || wds.length) D.push({ key: 'emoji', ink: 'emoji', draw: async k => {
      const c = k.c;
      SL.lead(k, tx('s_emo_k')); SL.h1(k, em.length ? tx('s_emo_h') : tx('s_words_h'));
      for (let i = 0; i < Math.min(3, em.length); i++) {
        const e = em[i], x = 80 + i * 310, cm = customEmoji(e[0]);
        c.fillStyle = k.ink; c.font = CD(900, 96); c.fillText(String(i + 1), x, k.y + 90);
        if (!(cm && await drawPic(c, cm.src, x, k.y + 116, 160, false))) {
          c.font = cm ? CF(700, 44) : CF(400, 150); c.fillStyle = PAPER;
          c.fillText(cm ? fitText(c, ':' + cm.name + ':', 280) : e[0], x, k.y + 260);
        }
        c.fillStyle = SOFT; c.font = CM(500, 30); c.fillText(nf(e[1]) + '×', x, k.y + 320);
      }
      if (em.length) k.y += 400;
      if (wds.length) {
        c.fillStyle = SOFT; c.font = CS(500, 44); c.fillText(tx('top_words'), 80, k.y + 40); k.y += 80;
        const lines = [[]];
        let x = 80;
        wds.slice(0, 16).forEach((w, i) => {
          const sz = Math.round(100 - i * 3.5);
          c.font = CD(800, sz);
          const wd = c.measureText(w[0]).width;
          if (x + wd > 1000 && lines[lines.length - 1].length) { lines.push([]); x = 80; }
          lines[lines.length - 1].push({ w: w[0], sz, x, i });
          x += wd + 28;
        });
        let top = k.y;
        lines.forEach(ln => {
          const hi = Math.max(...ln.map(o => o.sz));
          if (top + hi > 1780) return;
          ln.forEach(o => { c.font = CD(800, o.sz); c.fillStyle = o.i < 3 ? k.ink : PAPER; c.fillText(o.w, o.x, top + hi * 0.82); });
          top += hi * 0.98;
        });
      }
    } });
    if (gm.length) D.push({ key: 'games', ink: 'games', draw: async k => {
      const c = k.c, top = k.y, gname = String(gameName(gm[0])).toUpperCase();
      SL.lead(k, tx('s_games_k')); SL.h1(k, tx('s_games_h', { name: gameName(gm[0]) }));
      c.font = CD(900, 104);
      const ct = k.y + 20, h = 420 + textLines(c, gname, 640, 2).length * 96;
      c.save(); c.shadowColor = 'rgba(0,0,0,.4)'; c.shadowBlur = 40; c.shadowOffsetY = 16;
      c.fillStyle = PAPER; rr(c, 80, ct, 920, h, 28); c.fill(); c.restore();
      c.save(); rr(c, 80, ct, 920, h, 28); c.clip();
      c.fillStyle = k.ink; c.fillRect(80, ct, 920, 96); checker(c, 80, ct + 96, 920, 24, 24);
      c.restore();
      c.fillStyle = PINK; c.font = CM(700, 28); c.fillText(tx('goty').toUpperCase() + '  ' + y.year, 116, ct + 60);
      if (!await drawPic(c, gm[0].icon, 104, ct + 176, 190, false)) { c.font = CF(400, 150); c.fillText('🎮', 110, ct + 330); }
      c.font = CD(900, 104); const n = wrapText(c, gname, 330, ct + 250, 640, 96, 2);
      c.fillStyle = mixHex(k.ink, '#000000', 0.55); c.font = CD(900, 120); c.fillText(nf1(gm[0].hours) + 'h', 330, ct + 250 + n * 96 + 90);
      c.fillStyle = PMUTED; c.font = CM(500, 26); c.fillText(tx('total_lbl'), 330, ct + 250 + n * 96 + 136);
      k.y = Math.max(top, ct + h + 50);
      if (gm.length > 1) { SL.lead(k, tx('also_played')); SL.rows(k, gm.slice(1, 5).map(g => ['🎮  ' + gameName(g), ''])); }
    } });
    const ev = y.events || {}, facts = [];
    const f = (e, n, l) => { if (n) facts.push([e, n, l]); };
    f('😂', y.laughs, tx('f_laughs')); f('❓', y.questions, tx('f_questions')); f('📢', y.caps, tx('f_caps'));
    if (y.links) facts.push(['🔗', y.links, y.domains && y.domains[0] ? tx('f_links', { d: y.domains[0][0] }) : tx('f_links0')]);
    f('👍', ev.add_reaction, tx('f_react')); f('📱', ev.app_opened, tx('f_opens'));
    f('✏️', ev.message_edited, tx('f_edits')); f('⚡', (ev.slash_command_used || 0) + (ev.application_command_used || 0), tx('f_slash'));
    const pyd = y.prev && DATA.data[y.prev.year];
    const versusCard = !pyd ? null : { key: 'versus', ink: 'versus', draw: k => {
      const c = k.c;
      SL.lead(k, tx('s_cmp_k', { y: y.prev.year }));
      c.font = CD(900, 230); c.fillStyle = SOFT; c.fillText(String(y.prev.year), 80, k.y + 190, 390);
      c.textAlign = 'right'; c.fillStyle = PAPER; c.fillText(String(y.year), 1000, k.y + 190, 390); c.textAlign = 'left';
      c.save(); c.translate(540, k.y + 110); c.rotate(Math.PI / 4); checker(c, -34, -34, 68, 68, 34); c.restore();
      k.y += 240;
      c.fillStyle = 'rgba(240,237,228,.5)'; c.fillRect(80, k.y, 920, 3);
      versusRows(y).forEach(r => {
        c.fillStyle = SOFT; c.font = CD(800, 84); c.fillText(versusValue(r, r.a), 80, k.y + 108, 290);
        c.textAlign = 'right'; c.fillStyle = PAPER; c.font = CD(900, 100); c.fillText(versusValue(r, r.b), 1000, k.y + 112, 290);
        c.textAlign = 'center'; c.fillStyle = SOFT; c.font = CF(600, 32); c.fillText(fitText(c, r.l, 340), 540, k.y + 64);
        if (r.d !== null) {
          const t2 = `${r.d >= 0 ? '▲' : '▼'} ${Math.abs(r.d)}%`; c.font = CM(700, 28);
          const w = c.measureText(t2).width + 32;
          c.fillStyle = r.d >= 0 ? '#3ecf8e' : '#f0565a'; rr(c, 540 - w / 2, k.y + 84, w, 46, 23); c.fill();
          c.fillStyle = r.d >= 0 ? '#0c2a1b' : '#350b0d'; c.fillText(t2, 540, k.y + 117);
        }
        c.textAlign = 'left'; k.y += 150;
        c.fillStyle = LINE; c.fillRect(80, k.y, 920, 2);
      });
      k.y += 50;
      versusChanges(y, pyd, o => shown(nameOf(o))).forEach(([ico, lab, txt]) => {
        c.fillStyle = 'rgba(240,237,228,.07)'; rr(c, 80, k.y, 920, 116, 18); c.fill();
        c.fillStyle = PAPER; rr(c, 100, k.y + 20, 76, 76, 12); c.fill();
        c.fillStyle = PINK; c.font = '48px "Segoe UI Emoji", "Apple Color Emoji", "Noto Color Emoji", sans-serif';
        c.textAlign = 'center'; c.textBaseline = 'middle'; c.fillText(ico, 138, k.y + 58);
        c.textAlign = 'left'; c.textBaseline = 'alphabetic';
        c.fillStyle = SOFT; c.font = CM(500, 24); c.fillText(lab, 196, k.y + 44);
        c.fillStyle = PAPER; c.font = CF(700, 36); c.fillText(fitText(c, txt, 770), 196, k.y + 90);
        k.y += 132;
      });
      if (versusPartial(y)) { c.fillStyle = 'rgba(240,237,228,.55)'; c.font = CF(500, 28); c.fillText(fitText(c, tx('cmp_same', { d: dayMonth(y) }), 920), 80, Math.min(k.y + 30, 1790)); }
    } };
    if (facts.length >= 2) D.push({ key: 'fun', ink: 'fun', draw: k => {
      const c = k.c, mn = (y.mentions || [])[0];
      SL.lead(k, tx('s_fun_k')); SL.h1(k, tx('s_fun_h'));
      const rows = facts.slice(0, 8).map(([e, n, l]) => [e + '  ' + l, nf(n)]);
      if (mn && mn[1] && !S.shareHide) rows.push(['@  ' + tx('f_mention', { name: mn[1] }), nf(mn[2]) + '×']);
      const top = k.y + 10, h = 110 + rows.length * 84 + 40;
      c.save(); c.translate(540, top + h / 2); c.rotate(0.012); c.translate(-540, -(top + h / 2));
      c.shadowColor = 'rgba(0,0,0,.4)'; c.shadowBlur = 36; c.shadowOffsetY = 14;
      c.fillStyle = PAPER; c.beginPath(); c.moveTo(80, top); c.lineTo(1000, top); c.lineTo(1000, top + h);
      for (let x = 1000; x > 80; x -= 24) { c.lineTo(x - 12, top + h - 14); c.lineTo(Math.max(80, x - 24), top + h); }
      c.closePath(); c.fill(); c.shadowColor = 'transparent';
      c.fillStyle = PMUTED; c.font = CM(700, 26); c.fillText('CHECKPOINT', 120, top + 64);
      c.textAlign = 'right'; c.fillText(String(y.year), 960, top + 64); c.textAlign = 'left';
      c.setLineDash([8, 8]); c.strokeStyle = 'rgba(25,24,28,.3)'; c.lineWidth = 2;
      c.beginPath(); c.moveTo(120, top + 92); c.lineTo(960, top + 92); c.stroke();
      rows.forEach(([l, val], i) => {
        const yy = top + 150 + i * 84;
        c.fillStyle = PINK; c.font = CF(500, 36); const lab = fitText(c, l, 600); c.fillText(lab, 120, yy);
        c.font = CM(700, 38); const vw = c.measureText(val).width;
        c.textAlign = 'right'; c.fillText(val, 960, yy); c.textAlign = 'left';
        c.font = CF(500, 36); const lw = c.measureText(lab).width;
        c.setLineDash([3, 9]); c.beginPath(); c.moveTo(120 + lw + 14, yy - 8); c.lineTo(960 - vw - 14, yy - 8); c.stroke();
      });
      c.setLineDash([]); c.restore();
    } });
    if (versusCard) D.push(versusCard);
    return D;
  }

  // ── the share pack: story cards + summary card + poster, built once per year/names/language ──
  // A message-channel hop gives the page a frame without timer throttling.
  const yieldTask = () => new Promise(r => {
    const ch = new MessageChannel();
    ch.port1.onmessage = () => { ch.port1.close(); ch.port2.close(); r(); };
    ch.port2.postMessage(0);
  });
  const PACK = { key: '', files: [], poster: null, token: 0 };
  const packKey = () => [S.year, S.shareHide ? 1 : 0, lang()].join('|');
  function dropPack() {
    PACK.files.concat(PACK.poster ? [PACK.poster] : []).forEach(f => f.url && URL.revokeObjectURL(f.url));
    PACK.files = []; PACK.poster = null; PACK.key = '';
  }
  async function buildPoster(y, files) {
    const cards = files.filter(f => f.kind === 'story'), summary = files.find(f => f.kind === 'summary');
    const cols = 4, W = 1440, M = 48, G = 24, cw = (W - 2 * M - (cols - 1) * G) / cols, ch = cw * 16 / 9;
    const slots = cards.length + (summary && cards.length % cols ? 1 : 0), rows = Math.ceil(slots / cols), top = 230;
    const H = Math.round(top + rows * ch + (rows - 1) * G + 120);
    const cv = document.createElement('canvas'); cv.width = W; cv.height = H;
    const c = cv.getContext('2d');
    c.fillStyle = '#0e0e11'; c.fillRect(0, 0, W, H);
    checker(c, 0, 0, W, 48, 24);
    c.textBaseline = 'alphabetic';
    c.fillStyle = PAPER; c.font = CD(900, 92); c.fillText('CHECKPOINT', M, 176);
    const tw = c.measureText('CHECKPOINT ').width;
    c.fillStyle = '#8f98ff'; c.fillText(String(y.year), M + tw, 176);
    if (!S.shareHide) { c.textAlign = 'right'; c.fillStyle = SOFT; c.font = CS(600, 46); c.fillText(fitText(c, USER.global_name || USER.username || '', 560), W - M, 170); c.textAlign = 'left'; }
    const draw = async (f, i) => {
      const x = M + (i % cols) * (cw + G), yy = top + Math.floor(i / cols) * (ch + G);
      const bmp = await createImageBitmap(f.blob);
      c.save(); rr(c, x, yy, cw, ch, 16); c.clip();
      if (f.kind === 'summary') {                        // 4:5 card centred in a 9:16 slot
        c.fillStyle = '#1b1a20'; c.fillRect(x, yy, cw, ch);
        const sh = cw * 1350 / 1080; c.drawImage(bmp, x, yy + (ch - sh) / 2, cw, sh);
      } else c.drawImage(bmp, x, yy, cw, ch);
      c.restore();
      if (bmp.close) bmp.close();
    };
    for (let i = 0; i < cards.length; i++) await draw(cards[i], i);
    if (summary && cards.length % cols) await draw(summary, cards.length);
    c.fillStyle = 'rgba(240,237,228,.55)'; c.font = CM(500, 26);
    c.fillText('Discord Archive Viewer', M, H - 48);
    c.textAlign = 'right'; c.fillText(rangeText(y), W - M, H - 48); c.textAlign = 'left';
    return { name: `checkpoint-${y.year}-poster.png`, kind: 'poster', blob: await toBlob(cv) };
  }
  async function buildPack(onStep) {
    const key = packKey();
    if (PACK.key === key && PACK.files.length) return PACK;
    dropPack();
    const token = ++PACK.token, y = DATA.data[S.year];
    const stale = () => token !== PACK.token || key !== packKey();
    await loadFonts();
    if (stale()) return null;
    const defs = storyDefs(y), total = defs.length + 2, files = [];
    for (let i = 0; i < defs.length; i++) {
      const k = storyBase(defs[i].ink, y, i, defs.length);
      await defs[i].draw(k);
      files.push({ name: `checkpoint-${y.year}-${pad(i + 1)}-${defs[i].key}.png`, kind: 'story', blob: await toBlob(k.cv) });
      if (stale()) return null;
      onStep(i + 1, total);
      await yieldTask();                                 // let the sheet repaint between cards
    }
    files.push({ name: `checkpoint-${y.year}-${pad(defs.length + 1)}-summary.png`, kind: 'summary', blob: await toBlob(await drawSummaryCard(y)) });
    if (stale()) return null;
    onStep(total - 1, total);
    const poster = await buildPoster(y, files);
    if (stale()) return null;
    onStep(total, total);
    files.forEach(f => { f.url = URL.createObjectURL(f.blob); });
    poster.url = URL.createObjectURL(poster.blob);
    Object.assign(PACK, { key, files, poster });
    return PACK;
  }

  // ── a text recap in Discord markdown ──────────────────────────────
  function shareText(y) {
    const hide = S.shareHide, P = persona(y), v = y.voice || {}, ppl = y.people || [], d = deltaOf(y);
    const name = hide ? '' : (USER.global_name || USER.username || '');
    const out = [`🏁 **Checkpoint ${y.year}**${name ? ' · ' + name : ''}`];
    out.push(`💬 **${nf(y.msgs)}** ${tx('messages')}${d !== null ? ` (${d >= 0 ? '▲' : '▼'}${Math.abs(d)}%)` : ''}, **${nf(y.words)}** ${tx('words')}`);
    if (y.active_days) out.push(`📅 **${nf(y.active_days)}**/${nf(rangeDays(y))} ${tx('active_days')}` + (y.streak && y.streak.len > 1 ? `, ${tx('streak')} **${nf(y.streak.len)}**` : ''));
    if (y.msgs) out.push(`🕙 ${cap(tx('peak_hour'))} **${pad(peakHour(y))}:00**, ${P.e} **${P.title}**`);
    if (v.ms) out.push(`🎙️ **${hrs(v.ms)}** ${tx('in_voice')}`);
    if (ppl[0]) out.push(`🤝 ${tx('sidekick')}: **${hide ? '•••' : nameOf(ppl[0])}**` + (ppl.length > 1 ? `, ${tx('squad')}: ${ppl.slice(1, 4).map(p => (hide ? '•••' : nameOf(p))).join(', ')}` : ''));
    const srv = (y.top_servers || [])[0];
    if (srv) out.push(`🏠 ${tx('top_server')}: **${hide ? '•••' : srv.name}**`);
    const emj = (y.emoji || []).map(e => e[0]).filter(e => e[0] !== '<').slice(0, 5);
    if (emj.length) out.push(`${emj[0]} ${cap(tx('top_emoji'))}: ${emj.join(' ')}`);
    if ((y.games || [])[0]) out.push(`🎮 **${gameName(y.games[0])}**`);
    out.push('-# Discord Archive Viewer');
    return out.join('\n');
  }

  // ── ZIP (stored, no compression: PNGs are compressed already) ─────
  const CRC_T = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
    return t;
  })();
  function crc32(u8) { let c = 0xFFFFFFFF; for (let i = 0; i < u8.length; i++) c = CRC_T[(c ^ u8[i]) & 255] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }
  async function zipFiles(files) {
    const enc = new TextEncoder(), now = new Date(), parts = [], central = [];
    const time = (now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1);
    const date = ((now.getFullYear() - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate();
    let off = 0, cdSize = 0;
    for (const f of files) {
      const data = new Uint8Array(await f.blob.arrayBuffer()), name = enc.encode(f.name), crc = crc32(data);
      const h = new DataView(new ArrayBuffer(30));
      [[0, 0x04034b50, 4], [4, 20, 2], [6, 0x0800, 2], [8, 0, 2], [10, time, 2], [12, date, 2], [14, crc, 4],
        [18, data.length, 4], [22, data.length, 4], [26, name.length, 2], [28, 0, 2]]
        .forEach(([o, v, n]) => (n === 4 ? h.setUint32(o, v, true) : h.setUint16(o, v, true)));
      parts.push(h, name, data);
      const cd = new DataView(new ArrayBuffer(46));
      [[0, 0x02014b50, 4], [4, 20, 2], [6, 20, 2], [8, 0x0800, 2], [10, 0, 2], [12, time, 2], [14, date, 2], [16, crc, 4],
        [20, data.length, 4], [24, data.length, 4], [28, name.length, 2], [30, 0, 2], [32, 0, 2], [34, 0, 2], [36, 0, 2], [38, 0, 4], [42, off, 4]]
        .forEach(([o, v, n]) => (n === 4 ? cd.setUint32(o, v, true) : cd.setUint16(o, v, true)));
      central.push(cd, name);
      off += 30 + name.length + data.length; cdSize += 46 + name.length;
    }
    const e = new DataView(new ArrayBuffer(22));
    [[0, 0x06054b50, 4], [4, 0, 2], [6, 0, 2], [8, files.length, 2], [10, files.length, 2], [12, cdSize, 4], [16, off, 4], [20, 0, 2]]
      .forEach(([o, v, n]) => (n === 4 ? e.setUint32(o, v, true) : e.setUint16(o, v, true)));
    return new Blob(parts.concat(central, [e]), { type: 'application/zip' });
  }
  CP._zip = zipFiles;                                    // for tests
  CP._pack = () => buildPack(() => {});
  CP._text = () => shareText(DATA.data[S.year]);

  // ── saving and copying ────────────────────────────────────────────
  const toast = k => has('showToast') && showToast(tx(k));
  function download(url, name) {
    const a = document.createElement('a');
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
  }
  function copyImage(blob, okKey) {
    if (!blob || !canCopy()) return;
    navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })]).then(() => toast(okKey), () => toast('copy_fail'));
  }
  function saveShare() { if (S.shareUrl) { download(S.shareUrl, `checkpoint-${S.year}.png`); toast('saved'); } }
  function copyShare() { copyImage(S.shareBlob, 'copied'); }
  const canShareFiles = () => {
    try { return !!(navigator.canShare && navigator.canShare({ files: [new File([new Blob(['x'])], 'x.png', { type: 'image/png' })] })); } catch (e) { return false; }
  };

  // Record only the generated story images, using the same wipe as the live recap.
  const videoMime = () => window.MediaRecorder && HTMLCanvasElement.prototype.captureStream &&
    ['video/webm;codecs=vp8', 'video/webm;codecs=vp9', 'video/webm'].find(type => MediaRecorder.isTypeSupported(type));
  let videoJob = null;
  async function recordStories(files, mimeType, signal, onProgress) {
    const canvas = document.createElement('canvas'), w = canvas.width = 720, h = canvas.height = 1280;
    const ctx = canvas.getContext('2d', { alpha: false });
    const frames = [];
    let stream, recorder, raf;
    try {
      for (const file of files) {
        signal.throwIfAborted();
        frames.push(await createImageBitmap(file.blob, { resizeWidth: w, resizeHeight: h, resizeQuality: 'high' }));
      }
      signal.throwIfAborted();
      ctx.drawImage(frames[0], 0, 0, w, h);
      stream = canvas.captureStream(30);
      recorder = new MediaRecorder(stream, { mimeType, videoBitsPerSecond: 4_000_000 });
      return await new Promise((resolve, reject) => {
        const chunks = [], hold = 3000, wipe = 420, duration = frames.length * hold;
        const start = performance.now();
        let lastFrame = 0, percent = -1;
        const frame = now => {
          const elapsed = Math.max(0, now - start);
          if (elapsed >= duration) { recorder.stop(); return; }
          if (elapsed - lastFrame >= 31) {
            const page = Math.floor(elapsed / hold), age = elapsed % hold;
            if (page > 0 && age < wipe) {
              const p = age / wipe, width = Math.round(w * p * p * (3 - 2 * p));
              ctx.drawImage(frames[page - 1], 0, 0, w, h);
              ctx.save();
              ctx.beginPath(); ctx.rect(w - width, 0, width, h); ctx.clip();
              ctx.drawImage(frames[page], 0, 0, w, h);
              ctx.restore();
            } else ctx.drawImage(frames[page], 0, 0, w, h);
            lastFrame = elapsed;
            const nextPercent = Math.floor(elapsed * 20 / duration) * 5;
            if (percent !== nextPercent) { percent = nextPercent; onProgress(percent); }
          }
          raf = requestAnimationFrame(frame);
        };
        signal.addEventListener('abort', () => reject(signal.reason), { once: true });
        recorder.ondataavailable = e => { if (e.data.size) chunks.push(e.data); };
        recorder.onerror = e => reject(e.error);
        recorder.onstop = () => {
          if (chunks.length) resolve(new Blob(chunks, { type: 'video/webm' }));
          else reject(new Error('The WebM recorder returned no data'));
        };
        recorder.start();
        raf = requestAnimationFrame(frame);
      });
    } finally {
      cancelAnimationFrame(raf);
      if (recorder && recorder.state !== 'inactive') recorder.stop();
      if (stream) stream.getTracks().forEach(track => track.stop());
      frames.forEach(frame => frame.close());
    }
  }
  function updateVideoButton() {
    const button = $('#cp-sheet [data-sheet="video"]');
    if (!button) return;
    button.disabled = PACK.key !== packKey() || motionPreference.matches;
    button.title = motionPreference.matches ? tx('sh_video_motion') : '';
  }
  async function exportVideo(button) {
    if (videoJob) { videoJob.abort('sh_video_cancelled'); return; }
    const key = packKey(), mime = videoMime(), year = S.year;
    if (!mime || motionPreference.matches || PACK.key !== key || document.hidden) return;
    const files = PACK.files.filter(file => file.kind === 'story');
    if (!files.length) return;
    const job = videoJob = new AbortController();
    const status = $('#cp-sheet-status');
    button.textContent = tx('sh_video_cancel');
    status.textContent = tx('sh_video_prep');
    try {
      const blob = await recordStories(files, mime, job.signal, p => {
        status.textContent = tx('sh_video_progress', { p });
      });
      if (job.signal.aborted || !button.isConnected || packKey() !== key) return;
      const url = URL.createObjectURL(blob);
      download(url, `checkpoint-${year}.webm`);
      setTimeout(() => URL.revokeObjectURL(url), 30000);
      status.textContent = tx('sh_video_saved');
    } catch (e) {
      if (!job.signal.aborted) console.warn('[Checkpoint] video export failed', e);
      status.textContent = tx(job.signal.aborted ? job.signal.reason : 'sh_video_fail');
    } finally {
      if (videoJob === job) videoJob = null;
      button.textContent = tx('sh_video');
      if (button.isConnected) updateVideoButton();
    }
  }

  // ── the share sheet ───────────────────────────────────────────────
  const sheetOpen = () => { const s = $('#cp-sheet'); return !!(s && !s.hidden); };
  function openSheet() {
    const sh = $('#cp-sheet');
    if (!S.open || !sh) return;
    if (videoJob) { videoJob.abort('sh_video_cancelled'); videoJob = null; }
    closePop(true); toggleYearMenu(false, true);
    sh.hidden = false; S.sheetPause = true;
    const y = DATA.data[S.year], n = storyDefs(y).length + 2;
    sh.innerHTML = `<div class="cp-sheet-in">` +
      `<div class="cp-sheet-head"><div class="t" id="cp-sheet-t">${t('sh_title', { y: S.year })}</div>` +
      `<button class="cp-btn" type="button" data-sheet="close" aria-label="${t('close')}">✕</button></div>` +
      `<div class="cp-sheet-sub">${t('sh_sub', { n: n - 1 })}</div>` +
      `<div class="cp-strip" id="cp-strip">${Array.from({ length: n }, (_, i) => `<span class="sk${i === n - 1 ? ' poster' : ''}"></span>`).join('')}</div>` +
      `<div class="cp-sheet-status" id="cp-sheet-status" aria-live="polite">${t('sh_making', { i: 0, n })}</div>` +
      `<div class="cp-sheet-acts">` +
      (canShareFiles() ? `<button class="cp-act primary" type="button" data-sheet="native" disabled>${t('sh_native')}</button>` : '') +
      (canCopy() ? `<button class="cp-act${canShareFiles() ? '' : ' primary'}" type="button" data-sheet="poster-copy" disabled>${t('sh_poster_copy')}</button>` : '') +
      `<button class="cp-act" type="button" data-sheet="poster-save" disabled>${t('sh_poster_save')}</button>` +
      `<button class="cp-act" type="button" data-sheet="zip" disabled>${t('sh_zip')}</button>` +
      (videoMime() ? `<button class="cp-act" type="button" data-sheet="video" disabled>${t('sh_video')}</button>` : '') +
      `<button class="cp-act" type="button" data-sheet="text">${t('sh_text')}</button></div>` +
      `<label class="cp-toggle"><input type="checkbox" data-sheet="hide"${S.shareHide ? ' checked' : ''}> ${t('hide_names')}</label>` +
      `<div class="cp-sheet-note">${t('sh_note')}</div></div>`;
    setTimeout(() => { const x = $('[data-sheet="close"]', sh); if (x) x.focus({ preventScroll: true }); }, 60);
    fillPack();
  }
  function closeSheet(noFocus) {
    const sh = $('#cp-sheet');
    if (!sh || sh.hidden) return;
    if (videoJob) { videoJob.abort('sh_video_cancelled'); videoJob = null; }
    PACK.token++;
    sh.hidden = true; sh.innerHTML = ''; S.sheetPause = false;
    if (!noFocus) { const b = $('#cp-share'); if (b) b.focus({ preventScroll: true }); }
  }
  async function fillPack() {
    const status = $('#cp-sheet-status');
    try {
      const pack = await buildPack((i, n) => { status.textContent = tx('sh_making', { i, n }); });
      if (!pack || !status.isConnected) return;
      const all = pack.files.concat([pack.poster]);
      $('#cp-strip').innerHTML = all.map(f => `<a href="${f.url}" download="${E(f.name)}" class="${f.kind}" title="${t('sh_card_dl')}">` +
        `<img src="${f.url}" alt="${E(f.name)}"></a>`).join('');
      $$('#cp-sheet [data-sheet][disabled]:not([data-sheet="video"])').forEach(b => { b.disabled = false; });
      updateVideoButton();
      status.textContent = tx('sh_ready', { n: all.length });
    } catch (e) {
      console.error('[Checkpoint] share pack failed', e);
      status.textContent = tx('sh_fail');
    }
  }
  async function sheetAct(el) {
    const y = DATA.data[S.year];
    switch (el.dataset.sheet) {
      case 'close': closeSheet(); break;
      case 'video': await exportVideo(el); break;
      case 'text': {
        const text = shareText(y);
        if (window.UIX && UIX.copy) UIX.copy(text, '', tx('sh_text_copied'));
        else if (navigator.clipboard) navigator.clipboard.writeText(text).then(() => toast('sh_text_copied'));
        break;
      }
      case 'poster-copy': copyImage(PACK.poster && PACK.poster.blob, 'sh_poster_copied'); break;
      case 'poster-save': if (PACK.poster) { download(PACK.poster.url, PACK.poster.name); toast('saved'); } break;
      case 'zip': {
        if (!PACK.files.length) break;
        el.disabled = true;
        try {
          const blob = await zipFiles(PACK.files.concat([PACK.poster, { name: `checkpoint-${S.year}.txt`, blob: new Blob([shareText(y)], { type: 'text/plain' }) }]));
          const url = URL.createObjectURL(blob);
          download(url, `checkpoint-${S.year}.zip`); toast('sh_saved_zip');
          setTimeout(() => URL.revokeObjectURL(url), 30000);
        } finally { el.disabled = false; }
        break;
      }
      case 'native': {
        const files = PACK.files.concat([PACK.poster]).map(f => new File([f.blob], f.name, { type: 'image/png' }));
        try { await navigator.share({ files, title: 'Checkpoint ' + S.year, text: shareText(y) }); }
        catch (e) { if (!e || e.name !== 'AbortError') toast('sh_fail'); }
        break;
      }
      case 'hide': {
        S.shareHide = !!el.checked;
        const t2 = $('#cp-stage [data-act="hide"]'); if (t2) t2.checked = S.shareHide;
        renderShare(y); openSheet();
        break;
      }
      default: break;
    }
  }
  CP.share = openSheet;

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
      case 'share': openSheet(); break;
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
    w.innerHTML = '<div class="rail-pill"></div><div class="rail-icon" id="rail-cp" data-tip="Checkpoint" tabindex="0" role="button" aria-label="Checkpoint"><i class="cp-flag"></i></div>' +
      (seen ? '' : '<span class="cp-new">NEW</span>');
    home.after(w);
    const ic = $('#rail-cp');
    ic.addEventListener('click', () => open());
    ic.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); } });
  }
  function renderBanner(animate) {
    // After the totals and the emoji strip: the masthead stays the first thing on Home.
    const anchor = $('#stats-row2-el') || $('#stats-row-el') || $('#home .hero');
    if (!anchor) return;
    let sec = $('#cp-banner-sec');
    if (!sec) {
      sec = document.createElement('div'); sec.className = 'cp-banner-sec'; sec.id = 'cp-banner-sec';
      anchor.after(sec);
    }
    sec.innerHTML = `<div class="cp-banner" role="button" tabindex="0" data-act="open-cp">` +
      `<div class="cp-banner-year">${E(defaultYear())}</div>` +
      `<div class="cp-banner-title">${t('banner_title')}</div>` +
      `<div class="cp-banner-sub">${t('banner_sub')}</div>` +
      `<div class="cp-banner-cta">${t('banner_cta')} <kbd>C</kbd></div></div>` + soFarHtml();
    if (animate !== false && window.UIX && UIX.countUp) UIX.countUp(sec, 300);
    else if (animate !== false) setTimeout(() => { if (window.UIX && UIX.countUp) UIX.countUp(sec, 0); }, 0);
  }
  // "This year so far": the current year up to today (or up to the export, if
  // the package is older), against the same date last year.
  function soFarHtml() {
    const now = new Date(), Y = String(now.getFullYear()), d = DATA.data[Y];
    if (!d || !d.msgs) return '';
    const todayK = keyOf(now), end = d.range && d.range[1] ? String(d.range[1]).slice(0, 10) : todayK;
    const ref = end < todayK ? end : todayK, live = ref === todayK;
    const sumTo = (y, md) => Object.keys(HM).reduce((acc, k) => {
      if (k.slice(0, 4) === y && k.slice(5) <= md) { acc.n += HM[k][0]; if (HM[k][0] > 0) acc.days++; }
      return acc;
    }, { n: 0, days: 0 });
    const cur = sumTo(Y, ref.slice(5)), last = sumTo(String(Number(Y) - 1), ref.slice(5));
    const delta = last.n >= 30 ? Math.round(((cur.n - last.n) / last.n) * 100) : null;
    let streak = 0;
    for (let x = dayDate(ref); ; x.setDate(x.getDate() - 1)) {   // today may still be empty
      const n = (HM[keyOf(x)] || [0])[0];
      if (n > 0) streak++; else if (streak || keyOf(x) !== ref) break;
    }
    const dayNo = Math.round((dayDate(ref) - new Date(Number(Y), 0, 1)) / 864e5) + 1, total = yearDays(Y).length;
    const pace = Math.round((cur.n / dayNo) * total), pct = (dayNo / total) * 100;
    const fig = (n, lbl, extra) => `<div class="stat-card"><div class="stat-card-body"><div class="stat-card-num" data-count="${n}">${nf(n)}</div>` +
      `<div class="stat-card-lbl">${lbl}${extra || ''}</div></div></div>`;
    const months = MON().map((m, i) => `<span style="left:${((new Date(Number(Y), i, 1) - new Date(Number(Y), 0, 1)) / 864e5 / total * 100).toFixed(2)}%">${E(Array.from(m)[0])}</span>`).join('');
    return `<div class="cp-sofar"><div class="cp-sofar-h"><span class="t">${live ? t('sofar_t', { y: Y }) : t('sofar_until', { y: Y, d: fmtShort(ref) })}</span>` +
      `<span class="d">${t('sofar_day', { d: nf(dayNo), t: nf(total) })}</span></div>` +
      `<div class="cp-sofar-bar" role="img" aria-label="${E(Math.round(pct))}%"><i style="width:${pct.toFixed(2)}%"></i><b style="left:${pct.toFixed(2)}%"></b>${months}</div>` +
      `<div class="cp-sofar-figs">` +
      fig(cur.n, t('messages'), delta !== null ? ` <em class="${delta >= 0 ? 'up' : 'down'}">${delta >= 0 ? '▲' : '▼'} ${t('sofar_vs', { p: Math.abs(delta) + '%' })}</em>` : '') +
      fig(cur.days, t('active_days')) + fig(streak, t('sofar_streak')) + (live && dayNo < total ? fig(pace, t('sofar_pace')) : '') +
      `</div></div>`;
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
    let html = heatmapHtml(HMS.year);
    if (!animate) html = html.replace(' anim"', '"');
    $('#cp-hm').innerHTML = html +
      `<div class="cp-hm-foot"><span class="cp-hm-stats">${t('hm_stats', { n: nf(total), d: nf(days.length), s: nf(yearStreak(HMS.year)) })}` +
      ((typeof GEN_TZ !== 'undefined') && GEN_TZ ? ` · ${t('tz_note', { tz: GEN_TZ })}` : '') + `</span>` +
      `<span class="cp-hm-legend">${t('hm_less')} ${[0, 1, 2, 3, 4].map(l => `<i class="c l${l}"></i>`).join('')} ${t('hm_more')}</span></div>`;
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
      return `<div class="cp-otd-card tile click" style="--i:${i}" data-act="${mid ? 'msg' : 'open'}" data-ch="${E(ch)}" data-mid="${E(mid)}" tabindex="0" role="button">` +
        `<div class="cp-otd-yr"><b>${yr}</b><span>${ago === 1 ? t('year_ago') : t('years_ago', { n: ago })}, ${t('n_msgs', { n: nf(n) })}</span></div>` +
        (prevw ? `<div class="cp-otd-q">“${E(prevw)}”</div>` : '') + `<div class="cp-otd-ch">${E(chLabel(ch))}</div></div>`;
    }).join('') : `<div class="cp-empty">${t('otd_none')}</div>`;
  }
  // The account's creation date is in the Home masthead, so the timeline starts
  // with the first message.
  function renderMilestones() {
    const sec = $('#cp-sec-miles');
    if (!sec) return;
    const items = [];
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
      return `<div class="cp-ms${attrs ? ' click' : ''}" ${attrs}><div class="cp-ms-d">${E(fmtDay(it.d, { day: 'numeric', month: 'short', year: 'numeric' }))}</div><div>` +
        `<div class="cp-ms-t"><span>${it.ico}</span>${E(it.title)}</div>` + (it.ch ? `<div class="cp-ms-ch">${E(chLabel(it.ch))}</div>` : '') +
        (it.q ? `<div class="cp-ms-q">“${E(it.q)}”</div>` : '') + `</div></div>`;
    }).join('');
    const els = $$('#cp-miles .cp-ms');
    if (RM || !('IntersectionObserver' in window)) { els.forEach(e => e.classList.add('vis')); return; }
    const io = new IntersectionObserver(ents => ents.forEach(en => {
      if (en.isIntersecting) { en.target.classList.add('vis'); io.unobserve(en.target); }
    }), { root: $('#home'), threshold: 0.15 });
    els.forEach((e, i) => { e.style.transitionDelay = (i % 6) * 50 + 'ms'; io.observe(e); });
  }
  function renderGames() {
    const sec = $('#cp-sec-games');
    if (!sec || !GMS.length) return;
    sec.hidden = false;
    $('#cp-games').innerHTML = GMS.map(g => `<div class="cp-game tile">${gameIcon(g, 42)}` +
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
    $('#cp-devices').innerHTML = SES.map(s => `<div class="cp-dev"><div class="cp-dev-ico">${osIcon(s)}</div>` +
      `<div class="cp-dev-main"><div class="cp-dev-t">${E(s.os || '?')} · ${E(s.platform || '?')}</div>` +
      `<div class="cp-dev-d">${t('dev_detail', { c: s.created ? fmtDay(s.created) : '—', l: s.last_used ? fmtDay(s.last_used) : '—' })}${s.ip ? ' · ' + E(s.ip) : ''}</div></div>` +
      `<span class="cp-badge${s.mfa ? '' : ' off'}">${s.mfa ? '2FA' : t('no_mfa')}</span></div>`).join('');
  }
  // Poker totals use the same figure cells as the Home totals band.
  function renderPoker() {
    const sec = $('#cp-sec-poker');
    if (!sec || !PKR || !PKR.games_played) return;
    sec.hidden = false;
    const rows = [['🃏', PKR.games_played, 'pk_games'], ['🏆', PKR.games_won, 'pk_won'], ['💰', PKR.biggest_pot, 'pk_pot'],
      ['🪙', PKR.most_chips, 'pk_chips'], ['🔥', PKR.all_ins, 'pk_allin'], ['🙅', PKR.folds, 'pk_folds'], ['⏱️', PKR.play_time_min, 'pk_time']];
    $('#cp-poker').innerHTML = rows.filter(r => r[1] !== undefined).map(r =>
      `<div class="stat-card"><div class="stat-card-body"><div class="stat-card-num">${nf(r[1])}</div>` +
      `<div class="stat-card-lbl">${r[0]} ${t(r[2])}</div></div></div>`).join('');
  }
  function renderHome(animate) {
    $$('[data-cp-t]').forEach(el => { el.textContent = tx(el.dataset.cpT); });
    if (YEARS.length) renderBanner(animate);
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
        if (a && stage.contains(a) && a.dataset.act !== 'hide') { e.stopPropagation(); act(a); }
      });
      stage.addEventListener('change', e => { const a = e.target.closest('[data-act="hide"]'); if (a) act(a); });
    }
    const on = (id, ev, fn) => { const el = $(id); if (el) el.addEventListener(ev, fn); };
    on('#cp-close', 'click', () => close());
    on('#cp-share', 'click', () => (sheetOpen() ? closeSheet() : openSheet()));
    on('#cp-sheet', 'click', e => {
      const el = e.target.closest('[data-sheet]');
      if (el && el.dataset.sheet !== 'hide') sheetAct(el);
      else if (e.target === e.currentTarget) closeSheet();      // click on the dimmed area
    });
    on('#cp-sheet', 'change', e => { const el = e.target.closest('[data-sheet="hide"]'); if (el) sheetAct(el); });
    on('#cp-pause', 'click', () => setPaused(!S.paused));
    on('#cp-prev', 'click', () => prev());
    on('#cp-next', 'click', () => next());
    on('#cp-year', 'click', () => toggleYearMenu());
    on('#cp-year-menu', 'click', e => {
      const o = e.target.closest('.cp-yo');
      if (!o) return;
      toggleYearMenu(false);
      if (o.dataset.year !== S.year) setYear(o.dataset.year);
    });
    document.addEventListener('pointerdown', e => {
      if (!yearMenuOpen() || e.target.closest('.cp-yearpick')) return;
      toggleYearMenu(false, true);
      if (e.target.closest('#cp-stage')) e.stopPropagation();   // the tap only closes the menu
    }, true);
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
        if (cell && Number(cell.dataset.n) > 0) showPop(cell, popDay(cell.dataset.day));
      });
      home.addEventListener('keydown', e => {
        if (e.key !== 'Enter' && e.key !== ' ') return;
        const a = e.target.closest && e.target.closest('[data-act]');
        if (a && a.tagName !== 'BUTTON' && (a.closest('.cp-home') || a.closest('.cp-banner-sec'))) { e.preventDefault(); act(a); }
      });
    }
    document.addEventListener('visibilitychange', () => {
      S.hidden = document.hidden;
      if (S.hidden && videoJob) videoJob.abort('sh_video_hidden');
    });
    motionPreference.addEventListener('change', () => {
      if (motionPreference.matches && videoJob) videoJob.abort('sh_video_motion');
      updateVideoButton();
    });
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
