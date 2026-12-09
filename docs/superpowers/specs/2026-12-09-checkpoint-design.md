# Checkpoint (ετήσια ανασκόπηση) + βελτιώσεις του Discord Archive Viewer

## Context

Ο χρήστης θέλει ο viewer να έχει κάτι σαν το **Discord Checkpoint**: ανασκόπηση ανά χρονιά, με ώρες σε call, Sidekick, Squad, emoji, servers κ.λπ. Πρέπει να έχει ωραία animations, popouts και πολύ καλή εμπειρία χρήσης, σε ελληνικά και αγγλικά.

Αποφάσεις του χρήστη:
- **όλα μαζί** σε αυτόν τον γύρο,
- Checkpoint σε **στυλ stories**,
- **ονόματα παιχνιδιών** από το Discord.

Τι βρήκαμε στον κώδικα (`generate_discord_viewer.py`, ~7760 γραμμές):
- Όλα τα στατιστικά είναι σε **UTC** (slicing του `ts`, 592-594), οπότε οι ώρες και οι μέρες είναι λάθος για Ελλάδα.
- Το `channel.json` δεν διαβάζεται, άρα δεν ξέρουμε ποιος είναι σε κάθε DM. Τα group DMs πέφτουν σαν «SERVER».
- Το `load_activity` κρατάει μόνο πλήθη events. Δεν βγαίνουν ώρες voice.
- Τα `load_top_games`, `load_sessions` και `load_poker` δεν καλούνται ποτέ.
- Το Chart.js έρχεται από CDN, οπότε χωρίς internet δεν δουλεύουν τα γραφήματα.
- Υπάρχουν bugs που επηρεάζουν τα νέα features:
  - Το φίλτρο ημερομηνίας χάνει την πρώτη μέρα (σύγκριση `' '` με `'T'`, 4622-4631).
  - Το `getMsgs` κρατάει στην cache κενά αποτελέσματα (3778).
  - Τα `first_ts` και `last_ts` είναι ανάποδα (627, 4418).
  - Κρασάρει αν κάποιο label στο `index.json` είναι null (538).
  - Το word cloud γεμίζει «https», «com».
  - Η κάρτα «Words» δείχνει το άθροισμα των top-40, όχι τις συνολικές λέξεις.
  - Η κάρτα «Servers» μετράει κανάλια, όχι servers.

Όρια των δεδομένων (θα γράφονται τίμια και μέσα στο UI):
- Το package έχει μόνο τα **δικά σου** μηνύματα.
- Δεν φαίνεται ποιοι ήταν μαζί σου σε voice **server**. Μόνο οι κλήσεις σε DM αντιστοιχίζονται σε άτομο.
- Τα παιχνίδια έχουν μόνο **συνολικές** ώρες, όχι ανά χρονιά.
- Τα ονόματα πεδίων των activity events προέρχονται από εργαλεία τρίτων. Ο κώδικας θα είναι αμυντικός και κάθε κάρτα χωρίς δεδομένα θα κρύβεται.

---

## Τι θα δει ο χρήστης

### Checkpoint (stories, πλήρης οθόνη)

**Πώς ανοίγει:**
- Νέο εικονίδιο 🏁 στο rail κάτω από το 🏠, με tooltip και ένα σήμα «NEW» μέχρι το πρώτο άνοιγμα (localStorage).
- Banner στην αρχική: «Το Checkpoint 2026 σου είναι έτοιμο →», με κινούμενο gradient.

**Χειρισμός:**
- Μπάρες προόδου πάνω.
- Αυτόματη προώθηση κάθε ~7s.
- Κλικ στο δεξί ή αριστερό μέρος της οθόνης, βελάκια, swipe.
- Παύση όσο κρατάς πατημένο ή με Space. Υπάρχει και κουμπί ⏸.
- Το Esc κλείνει.
- Επιλογή χρονιάς πάνω αριστερά. Αν η χρονιά δεν έχει τελειώσει, φαίνεται σήμα «μέχρι 5 Δεκ».

**Slides** (κάθε slide έχει δικό του κινούμενο gradient φόντο και κλιμακωτή είσοδο των στοιχείων):

1. **Intro:** το avatar σου εμφανίζεται με «pop», έρχεται confetti, και γράφει «Το 2026 σου».
2. **Μηνύματα:**
   - Ο αριθμός μετράει προς τα πάνω μέχρι την τελική τιμή.
   - Δίπλα, ▲/▼ % σε σχέση με την ίδια περίοδο πέρσι. Κρύβεται αν πέρσι υπάρχουν λίγα δεδομένα.
   - Λέξεις, μέσος όρος ανά μέρα, ενεργές μέρες.
3. **Ρυθμός:** η πιο δραστήρια μέρα, το μεγαλύτερο σερί ημερών, και ένα mini heatmap της χρονιάς που γεμίζει σαν κύμα.
4. **Ρολόι:** ακτινωτό 24ωρο που «ζωγραφίζεται», μπάρες ανά μέρα της εβδομάδας, και αποκάλυψη της **persona**:
   - 🦉 Night Owl: ≥35% των μηνυμάτων 00–06
   - 🌅 Early Bird: ≥25% 05–10
   - 🎉 Weekend Warrior: ≥45% Σαββατοκύριακο
   - ⚡ Rapid-fire: ≥100 μηνύματα ανά ενεργή μέρα
   - 📚 Novelist: μέσο μήκος ≥80 χαρακτήρες
   - 🎙️ Voice Lover: λεπτά σε voice > αριθμός μηνυμάτων
   - 😂 Comedian: γέλια ≥10% των μηνυμάτων
   - 🔁 Σταθερός: όταν δεν ταιριάζει τίποτα από τα παραπάνω
   - Μπαίνουν και 2 δευτερεύοντα «traits» ως badges.
5. **Voice** (μόνο αν υπάρχουν δεδομένα): ώρες (και «= Χ μέρες»), αριθμός κλήσεων, η μεγαλύτερη κλήση, μπάρα μίλησες/άκουγες, ώρες σε Go Live.
6. **Sidekick:** κάρτα που γυρίζει σαν 3D flip, με avatar, μηνύματα και ώρες κλήσης μαζί του.
7. **Squad:** 3 κάρτες που εμφανίζονται κλιμακωτά, και από κάτω «Η παρέα σου» (το group DM με την περισσότερη κίνηση).
8. **Servers:** top 5 servers σε κινούμενες μπάρες με τα icons τους και ώρες voice ανά server. Επίσης «Το στέκι σου» (το voice κανάλι με τις περισσότερες ώρες).
9. **Emoji & λέξεις:** βάθρο για τα top 3 emoji (μαζί με τα custom), και οι top λέξεις να «πέφτουν» σαν chips.
10. **Παιχνίδια** (μόνο αν υπάρχουν): τα παιχνίδια που έπαιξες τη χρονιά, με icon. Οι ώρες έχουν ετικέτα «συνολικά».
11. **Fun facts:**
    - γέλια, ερωτήσεις, ΚΕΦΑΛΑΙΑ
    - links και το top site
    - συνημμένα
    - το μεγαλύτερο μήνυμα και το πρώτο μήνυμα της χρονιάς
    - reactions και ανοίγματα του app, αν υπάρχουν
12. **Σύνοψη:**
    - Κάρτα για μοίρασμα, 1080×1350, σχεδιασμένη σε canvas.
    - Κουμπιά: **Αποθήκευση PNG**, **Αντιγραφή εικόνας** (μόνο όπου το υποστηρίζει ο browser), **Απόκρυψη ονομάτων**, **Ξανά από την αρχή**.

**Popouts σε στυλ Discord:**
- Κλικ σε άτομο, server ή μέρα ανοίγει ένα μικρό popout δίπλα στο στοιχείο. Αν δεν χωράει, ανοίγει από την άλλη πλευρά.
- Περιέχει:
  - sparkline με τα μηνύματα ανά μήνα της χρονιάς
  - ημερομηνίες πρώτου και τελευταίου μηνύματος
  - ώρες κλήσης
  - κουμπί **«Άνοιγμα συνομιλίας»**, που κλείνει το Checkpoint και ανοίγει το κανάλι. Για μια μέρα, ανοίγει το κανάλι φιλτραρισμένο σε εκείνη τη μέρα.
- Η αυτόματη προώθηση σταματάει όσο είναι ανοιχτό ένα popout.

**Προσβασιμότητα:**
- `role="dialog"` και `aria-modal`.
- `#app.inert` όσο είναι ανοιχτό, και η εστίαση επιστρέφει εκεί που ήταν όταν κλείσει.
- `aria-live` με τον τίτλο κάθε slide.
- Με `prefers-reduced-motion`: απλά fades, χωρίς confetti και blur, οι αριθμοί εμφανίζονται κατευθείαν.
- Responsive `@media` για κινητό και μικρά παράθυρα.

### Αρχική σελίδα (νέα sections)

- **Heatmap χρονιάς** (τύπου GitHub):
  - Tabs για τις χρονιές και tooltip σε κάθε μέρα.
  - Κλικ σε μέρα ανοίγει popout με τα top 3 κανάλια εκείνης της μέρας. Κλικ σε κανάλι το ανοίγει φιλτραρισμένο σε εκείνη τη μέρα.
- **Σαν σήμερα:** για την ίδια μέρα σε παλιότερα χρόνια, πόσα μηνύματα έστειλες και ένα δείγμα (έως 100 χαρακτήρες). Κλικ ανοίγει το μήνυμα στη συνομιλία. Η 29η Φεβρουαρίου αντιμετωπίζεται χωριστά.
- **Ορόσημα** (κάθετο timeline με animation στο scroll):
  - δημιουργία λογαριασμού
  - πρώτο μήνυμα
  - 1.000ό, 10.000ό, 50.000ό, 100.000ό, 250.000ό, 500.000ό και 1.000.000ό μήνυμα (όσα ισχύουν)
  - πρώτο Nitro
  - Κλικ σε ορόσημο ανοίγει το συγκεκριμένο μήνυμα.
- **Top games** (με ονόματα και icons), **Συσκευές & συνδέσεις** (οι IP κρύβονται κατά τη δημιουργία, π.χ. `85.73.x.x`), **Poker**.

### Διορθώσεις που φαίνονται

- Όλες οι ώρες γίνονται **τοπική ώρα** (στη συνομιλία, στα γραφήματα και στο Checkpoint). Φαίνεται και η ζώνη ώρας που χρησιμοποιήθηκε.
- Τα group DMs εμφανίζονται στα DMs με δικό τους εικονίδιο.
- Τα servers αναγνωρίζονται από το ID τους, όχι από το όνομα.
- Τα γραφήματα δουλεύουν **χωρίς internet**.
- «Φέτος» αντί για «5τος έτος».
- Η γλώσσα που επιλέγεις θυμάται (localStorage).
- Chip «📅 12 Μαρτ 2024 ✕» όταν είναι ενεργό φίλτρο ημερομηνίας.
- Σωστά νούμερα στις κάρτες «Words» και «Servers».

---

## Πώς θα γίνει

### Αρχεία

| Αρχείο | Ρόλος |
|---|---|
| `generate_discord_viewer.py` | Συνδέει τα νέα κομμάτια και περιέχει τις διορθώσεις. |
| `checkpoint_data.py` (νέο) | Καθαρές συναρτήσεις Python, χωρίς import του main module. Παίρνει το `pkg_path` ως όρισμα. |
| `checkpoint_ui.py` (νέο) | Raw strings `CP_CSS`, `CP_HOME_HTML`, `CP_OVERLAY_HTML`, `CP_JS`, με το ίδιο μοτίβο που έχει το `MENTION_JS` στις 894-914. Δεν χρειάζονται διπλά άγκιστρα. |
| `vendor/chart.umd.min.js` (νέο) | Chart.js 4 (MIT, ~205 KB). Κατεβαίνει μία φορά από το jsdelivr. |
| `tests/make_fake_package.py`, `tests/test_*.py` (νέα) | Ψεύτικο package και τεστ με stdlib `unittest`, χωρίς νέα dependencies. |
| `python-creator/discord-data-creator.bat`, `.spec` | Προσθήκη `--add-data vendor\chart.umd.min.js;vendor` και `browser-icon.ico`. |
| `README.md` | Νέα features και ενημερωμένο Privacy (κλήση στο Discord για ονόματα παιχνιδιών, flag `--offline`). |

### Python: `checkpoint_data.py`

- **`localize_ts(ts, offset_fn=None)`**
  - Ανεκτικός parser: χειρίζεται ` `/`T`, κλάσματα δευτερολέπτου, `+00:00`/`Z`, κενό ή άκυρο κείμενο.
  - Cache του offset ανά ώρα UTC.
  - Επιστρέφει πάντα `YYYY-MM-DDTHH:MM:SS` σε τοπική ώρα.
  - Το `offset_fn` μπορεί να δοθεί από τα τεστ, για έλεγχο της αλλαγής ώρας (DST).
- **Tokenizer και emoji:**
  - Πριν το split αφαιρούνται URLs, `<@id>`, `<#id>` και custom emoji.
  - Τα emoji μετράνε ένα-ένα (με σωστό χειρισμό για ZWJ, skin tones, σημαίες), μαζί με τα custom `<a?:name:id>`.
- **`RecapAccumulator.add(ts_local, content, att, ch_id)`**: καλείται για κάθε μήνυμα μέσα στο υπάρχον πέρασμα του `load_messages`. Κρατάει:
  - μετρητές ανά (κανάλι, μήνα) και ανά (μέρα, κανάλι),
  - ανά χρονιά: ώρες[24], μέρες εβδομάδας[7], Counter λέξεων (με κλάδεμα), Counter emoji, χαρακτήρες, λέξεις, γέλια, ερωτήσεις, ΚΕΦΑΛΑΙΑ, links και domains, mentions, μεγαλύτερο μήνυμα, πρώτο μήνυμα,
  - για το «Σαν σήμερα»: ανά (MM-DD, χρονιά) το πλήθος και ένα δείγμα,
  - τα Tenor IDs, ώστε να μη χρειάζεται δεύτερο πέρασμα.
- **`streaks_and_peaks(daily, year)`**: μεγαλύτερο σερί (κομμένο στα όρια της χρονιάς) και πιο δραστήρια μέρα.
- **`find_milestones(daily, all_msgs, thresholds)`**: εντοπίζει τις μέρες από τα αθροιστικά πλήθη και μετά κάνει ένα ελαφρύ πέρασμα μόνο σε εκείνες τις μέρες, με ταξινόμηση κατά (ts, id). Τρέχει πριν το `generate_html`.
- **`parse_activity(pkg_path, localize)`**: αντικαθιστά το `load_activity`.
  - Διαβάζει όλους τους υποφακέλους του `Activity/` σε binary.
  - Φιλτράρει πρώτα με απλό έλεγχο σε bytes και κάνει `json.loads` μόνο στα events που χρειάζονται.
  - Διπλά events: με `event_id` μόνο για voice και stream. Για τα πλήθη κρατιέται το max ανά (event, χρονιά) ανάμεσα στους φακέλους. Έτσι δεν φτιάχνεται ένα τεράστιο set με όλα τα IDs.
  - Voice: από `voice_disconnect` (χωρίς `context=="stream"`) και `leave_voice_channel`. Ανά μήνα κρατιέται η μεγαλύτερη από τις δύο πηγές.
  - Μονάδες: `_ms` σε ms, `video_stream_ended` σε δευτερόλεπτα. Διάρκειες αρνητικές ή πάνω από 24h απορρίπτονται.
  - Επιστρέφει ανά χρονιά: ώρες ανά guild, κανάλι και κλήση DM, μεγαλύτερη κλήση, μίλησες/άκουγες, Go Live, πλήθη (`app_opened`, `add_reaction`, `join_call`, `message_edited`, `slash_command_used`, `notification_clicked`).
  - Επιστρέφει και τα παλιά συνολικά πλήθη, ώστε το `STATS.voice` να μείνει ίδιο.
- **`rank_people(year, ...)`**:
  - Βαθμός = μηνύματα σε DM + λεπτά κλήσης σε DM × 1.0.
  - Εξαιρούνται ο εαυτός σου και οι blocked. Οι ισοβαθμίες λύνονται με σταθερή σειρά.
  - Sidekick = 1ος, Squad = 2ος–4ος. Τα group DMs πάνε χωριστά στο «Η παρέα σου».
- **`build_checkpoint(...)`**:
  - Συμπαγές JSON ανά χρονιά, με κλειδιά τα IDs καναλιών και servers.
  - Περιλαμβάνει `range`/`partial` και `GEN_TZ`, καθώς και τη σύγκριση με την ίδια περίοδο πέρσι.
- **`resolve_games(app_ids)`**:
  - Ζητάει τα ονόματα από `https://discord.com/api/v10/applications/{id}/rpc` και κατεβάζει τα icons ως data URI.
  - 4 workers, user agent, όριο 15s συνολικά, και fallback όνομα αν αποτύχει.

### Python: αλλαγές στο `generate_discord_viewer.py`

- **`load_messages`:**
  - Guard για null label (`or ""`).
  - Διαβάζει το `channel.json` (`type`, `recipients`, `guild`) με ανεκτική αντιστοίχιση τύπων (int ή string).
  - Τα group DMs γίνονται `type:"DM", group:true`. Το όνομα βγαίνει από τους recipients μέσω του `user_map`.
  - Προστίθεται `gid` σε κάθε κανάλι.
  - `ts = localize_ts(ts)`.
  - Ταξινόμηση κατά snowflake id και σωστά `first_ts`/`last_ts`.
  - Καλεί το `acc.add(...)` για κάθε μήνυμα.
- **`run_generation`:**
  - Το `user_map` και τα blocked IDs (`load_friends` + IDs, μόνο στην Python) φτιάχνονται **πριν** το `load_messages`.
  - Ακολουθούν `parse_activity`, games/sessions/poker και milestones, όλα πριν το `generate_html`.
  - Νέα κλειδιά στο `extra` και νέα JS consts: `CHECKPOINT`, `HEATMAP`, `ON_THIS_DAY`, `MILESTONES`, `GAMES`, `SESSIONS`, `POKER`, `PEOPLE`, `AVATAR_SRC`, `GEN_TZ`.
- **CLI `--offline`** και `run_generation(..., offline=False)`: παραλείπει το Tenor και τα ονόματα παιχνιδιών.
- **`_STATUS_PATTERNS`:** νέα keywords που δεν συμπίπτουν με το «Fetching» (π.χ. «Activity…», «Checkpoint…», «Ονόματα παιχνιδιών…»), μπαίνουν πρώτα στη λίστα.
- **`_resource_path()`** με `sys._MEIPASS`. Το Chart.js μπαίνει μέσα στο HTML (`</script` → `<\/script`). Αν λείπει το αρχείο, μπαίνει το CDN και τυπώνεται προειδοποίηση. Guard `typeof Chart` στο `drawActivity`.
- **Μικροδιορθώσεις:**
  - Typo στη 3738.
  - Το `getMsgs` σταματάει να κρατάει κενά αποτελέσματα στην cache.
  - Ένα μόνο const για το Tenor cache (σήμερα γράφεται δύο φορές, 4702/4718).
  - Σωστά νούμερα στις κάρτες Words και Servers.

### Front-end

- **Πού μπαίνει ο κώδικας:**
  - `{CP_CSS}` στο τέλος του `<style>`.
  - `{CP_HOME_HTML}` μέσα στο `#home`, στο άδειο σημείο του TOP GAMES (~3581).
  - `{CP_OVERLAY_HTML}` ως άμεσο παιδί του `body`, πριν το settings modal (6663), με z-index ~9000. Το popout πάει στο ~9100. Το toast (9999) μένει από πάνω.
  - `<script>{CP_JS}</script>` **σε δικό του tag** μετά το κύριο script (6661), ως IIFE που εκθέτει μόνο `window.CP`. Έτσι ένα λάθος εκεί δεν ρίχνει όλο τον viewer.
- **Γλώσσα:** μία γραμμή στο τέλος του `applyI18n` στέλνει `dv:lang`, και το CP ξαναζωγραφίζει ό,τι είναι ανοιχτό. Οι μεταφράσεις πάνε στο `CP_I18N{el,en}` με helper `cpT(key, vars)` και attribute `data-cp-i18n`, όχι `data-gr`, γιατί αυτό σβήνει τα παιδιά του στοιχείου. Νούμερα με `toLocaleString` ανάλογα με τη γλώσσα.
- **Μετάβαση σε μέρα ή μήνυμα:**
  - `openCh(ch, {day, mid})`.
  - Στο `_buildAnnotatedFragment` (4791) προστίθεται `data-mid` σε κάθε μήνυμα.
  - Υπολογίζεται η σωστή σελίδα (`curPage`), μετά διπλό `requestAnimationFrame` και `scrollIntoView`, με ένα flash στο μήνυμα.
- **Animations** χωρίς βιβλιοθήκες:
  - CSS keyframes με καθυστερήσεις μέσω `--d`.
  - Count-up με rAF και easeOutExpo.
  - Δικό μας confetti σε canvas.
  - SVG `stroke-dashoffset` για το ρολόι.
  - 3D flip για το Sidekick.
  - Override του global `canvas{…!important}` (1646) με `#cp canvas.cp-fx`.
- **Share card:**
  - Πάνω στο canvas σχεδιάζονται μόνο εικόνες `data:`. Για CDN icons μπαίνουν αρχικά γράμματα, ώστε να μη «μολυνθεί» το canvas και να μπορεί να αποθηκευτεί.
  - Περιμένει το `document.fonts.load`. Χωρίς internet πέφτει σε system font.
  - Το preview είναι `<img src=blob:>`.
  - Η αντιγραφή γίνεται με `ClipboardItem` (feature detect), και το **Save PNG** υπάρχει πάντα, γιατί το δεξί κλικ είναι μπλοκαρισμένο σε όλη τη σελίδα.

---

## Σειρά υλοποίησης

Όλη η δουλειά γίνεται σε νέο branch `feature/checkpoint`, με ένα commit για κάθε βήμα και χωρίς push. Το design κρατιέται στο `docs/superpowers/specs/2026-12-09-checkpoint-design.md`. Το διαγραμμένο exe στο working tree δεν αγγίζεται.

1. **Test harness:** ψεύτικο package με:
   - 3 χρονιές και ώρες γύρω από την αλλαγή ώρας,
   - DMs, group DM, null label, `channel.json`,
   - Activity σε `reporting` + `tns` με διπλά events, streams και quoted timestamps,
   - blocked χρήστες, sessions, app stats, poker.

   Smoke test: τα JSON blocks του HTML κάνουν parse, κάθε script περνάει `node --check`, και κανένα block δεν περιέχει `</script`.
2. **Βασικές διορθώσεις:** `localize_ts`, ταξινόμηση, `first_ts`/`last_ts`, `getMsgs`, null label, tokenizer και emoji, typo, κάρτες Words/Servers.
3. **`channel.json`, group DMs, `gid`**, μαζί με τις αλλαγές στη JS (`makeChItem`, `openCh`, `renderFriendsChs`, `top_dms`).
4. **Chart.js offline**, `_resource_path`, .bat και spec.
5. **`parse_activity`**, με τα progress prints και τα patterns.
6. **`RecapAccumulator`**, milestones, `rank_people`, `build_checkpoint`. Τα consts γράφονται στο HTML χωρίς UI ακόμα, με έλεγχο μεγέθους.
7. **Games (ονόματα + icons), sessions (masked IP), poker, `--offline`.**
8. **Injection του `checkpoint_ui.py`**, το event `dv:lang`, και τα sections της αρχικής (heatmap + popout, Σαν σήμερα, ορόσημα, games/συσκευές/poker).
9. **Μετάβαση σε μέρα ή μήνυμα** και το chip φίλτρου ημερομηνίας.
10. **Μηχανή stories** με προσωρινά slides: timer, παύση, πλήκτρα, swipe, `visibilitychange`, `inert`, reduced motion, επιλογή χρονιάς, icon στο rail, banner.
11. **Τα πραγματικά slides και τα popouts**, ένα commit για κάθε slide.
12. **Share card.**
13. **Responsive, έλεγχος ότι κάθε μετάφραση υπάρχει και στα el και στα en, README, έλεγχος PyInstaller.**

## Verification

- **Unit tests** με `py -m unittest discover -s tests -t . -v`. Το `python` δεν είναι στο PATH, ενώ το `py` είναι Python 3.14. Καλύπτουν:
  - `localize_ts` (μορφές, `Z`, άκυρη είσοδος, DST με injected offset),
  - emoji και tokenizer,
  - streaks πάνω από την αλλαγή χρονιάς,
  - `parse_activity` (διπλά, stream, μονάδες, max ανά μήνα, χαλασμένες γραμμές, φάκελοι που λείπουν),
  - `rank_people` (blocked, self, κλήσεις DM, ισοβαθμίες),
  - milestones,
  - partial year,
  - ισοτιμία κλειδιών μετάφρασης el/en.
- **Headless δημιουργία** πάνω στο ψεύτικο package:

  ```
  py -c "import generate_discord_viewer as g; g.run_generation(r'<fake>', r'<out.html>', offline=True)"
  ```

  Τρέχει `node --check` σε κάθε script.
- **Έλεγχος στον browser:** σερβίρεται ο φάκελος εξόδου με `py -m http.server` (μέσω `.claude/launch.json`) και ανοίγει στο browser pane:
  - όλα τα slides με κλικ, πλήκτρα και παύση,
  - popouts και «Άνοιγμα συνομιλίας» σε μέρα και σε μήνυμα,
  - εναλλαγή γλώσσας ενώ είναι ανοιχτό,
  - mobile viewport,
  - reduced motion,
  - Save PNG,
  - κανένα error στην κονσόλα,
  - τα γραφήματα με το δίκτυο κομμένο.

  Τραβιούνται screenshots.
- **PyInstaller:** δεν είναι εγκατεστημένο. Ελέγχεται ότι τα .bat και spec περιλαμβάνουν το `vendor/` και ότι το `_resource_path` δουλεύει όταν είναι frozen (ελέγχεται με mock του `sys._MEIPASS`).
- **Τελικός έλεγχος από τον χρήστη:** τρέχει τον generator στο πραγματικό του package. Τα logs του GUI θα δείχνουν συνοπτικά τι βρέθηκε (π.χ. «Activity: 3 φάκελοι, 12.345 voice sessions 2019–2026, 41.002 διπλά αφαιρέθηκαν»), ώστε να φαίνεται αν τα πεδία ταιριάζουν, χωρίς να μοιραστεί κανένα μήνυμα.
