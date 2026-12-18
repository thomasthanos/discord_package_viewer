<div align="center">

<img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/banner.svg?v=231" alt="Discord Archive Viewer">

[![Python](https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/badge-python.svg?v=231)](#)
[![Proprietary License](https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/badge-license.svg?v=231)](#-license)

<br>

A Python tool that converts your Discord data package into a beautiful, fully offline HTML file you can open in any browser. Because scrolling through 4 years of DMs in Notepad is not a personality trait.

**[⬇️ Download the latest release](https://github.com/thomasthanos/discord_package_viewer/releases/latest)** &nbsp;·&nbsp; [🏁 Checkpoint](#-checkpoint--your-year-on-discord) &nbsp;·&nbsp; [🚀 Getting started](#-getting-started) &nbsp;·&nbsp; [🔒 Privacy](#-privacy)

<br>

<img src="docs/screenshots/home.webp" width="100%" alt="The viewer's Home screen: profile, Checkpoint banner, stats, top emoji, top servers and word cloud">

<sub>All screenshots use a generated demo package — no real account.</sub>

<br>

<img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/divider.svg?v=231" alt="Divider">

</div>

## <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/icon-chat.svg?v=231" width="24" align="middle"> What it does

When you request your data from Discord, you receive a ZIP file containing all your account information - messages, servers, activity, and more. This tool takes that ZIP and generates a single `discord_viewer.html` file that works completely offline, with no server, no installation, and no internet connection required after generation.

<br>

## 🏁 Checkpoint — your year on Discord

A full-screen, story-style recap for **every year** in your archive, inspired by Discord's own Checkpoint. Open it from the 🏁 icon or the banner on Home, pick a year, and tap, swipe or use the arrow keys. Numbers count up, cards flip, confetti flies — and every person, server and day opens a popout with more detail.

<table>
  <tr>
    <td align="center"><img src="docs/screenshots/cp-intro.webp" width="200" alt="Intro slide"><br><sub><b>Your year</b></sub></td>
    <td align="center"><img src="docs/screenshots/cp-msgs.webp" width="200" alt="Messages slide"><br><sub><b>Messages</b> vs last year</sub></td>
    <td align="center"><img src="docs/screenshots/cp-rhythm.webp" width="200" alt="Rhythm slide"><br><sub><b>Busiest day</b> & streak</sub></td>
    <td align="center"><img src="docs/screenshots/cp-clock.webp" width="200" alt="Clock and persona slide"><br><sub><b>Your hours</b> & persona</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/cp-voice.webp" width="200" alt="Voice slide"><br><sub><b>Hours in voice</b></sub></td>
    <td align="center"><img src="docs/screenshots/cp-sidekick.webp" width="200" alt="Sidekick slide"><br><sub>Your <b>Sidekick</b></sub></td>
    <td align="center"><img src="docs/screenshots/cp-squad.webp" width="200" alt="Squad slide"><br><sub>Your <b>Squad</b></sub></td>
    <td align="center"><img src="docs/screenshots/cp-servers.webp" width="200" alt="Servers slide"><br><sub><b>Servers</b> & voice hangout</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/cp-emoji.webp" width="200" alt="Emoji slide"><br><sub><b>Emoji</b> & top words</sub></td>
    <td align="center"><img src="docs/screenshots/cp-games.webp" width="200" alt="Games slide"><br><sub><b>Games</b></sub></td>
    <td align="center"><img src="docs/screenshots/cp-fun.webp" width="200" alt="Fun facts slide"><br><sub><b>Fun facts</b></sub></td>
    <td align="center"><img src="docs/screenshots/cp-summary.webp" width="200" alt="Summary slide with share card"><br><sub><b>Share card</b></sub></td>
  </tr>
</table>

<table>
  <tr>
    <td width="58%" align="center"><img src="docs/screenshots/cp-popout.webp" width="100%" alt="Discord-style popout for a Squad member with a monthly sparkline"><br><sub>Discord-style popouts with a monthly sparkline and <b>Open chat</b></sub></td>
    <td width="42%" align="center"><img src="docs/screenshots/share-card.webp" width="100%" alt="1080 by 1350 shareable summary card"><br><sub>The 1080×1350 card — <b>Save PNG</b>, <b>Copy</b>, <b>Hide names</b></sub></td>
  </tr>
</table>

> **About the recap numbers:** the data package only contains *your* messages, so the Sidekick and Squad are ranked by the messages you sent in DMs plus time in DM calls (blocked users are left out). Voice hours reflect the sessions recorded in the package's `Activity` folder. The year comparison uses matching calendar dates and shows a dash when a period has no recorded voice time. Game hours are all-time totals.

Open **Share** in Checkpoint (or press `S`) to export story cards, a poster, recap text or a ZIP. In browsers with WebM recording support, **Download video (WebM)** makes a silent vertical video from the story cards. Keep the tab visible until the export finishes. **Hide names** applies to the video. Video export is disabled while reduced motion is enabled.

<br>

## 📅 Home, chat & everything else

<img src="docs/screenshots/home-calendar.webp" width="100%" alt="Activity calendar heatmap, On this day cards and the milestones timeline">

<p align="center"><img src="docs/screenshots/calendar-popout.webp" width="100%" alt="Popout for a day in the activity calendar"><br><sub>Click a day → see where you wrote → open that chat filtered to the day</sub></p>

<p align="center"><img src="docs/screenshots/chat-menu.webp" width="100%" alt="Chat with the custom right-click menu"><br><sub>A right-click menu that knows what you clicked — copy text, IDs and Discord links, open in Discord, and more</sub></p>

<table>
  <tr>
    <td width="50%" align="center"><img src="docs/screenshots/unavailable.webp" width="100%" alt="Card for a GIF that no longer exists"><br><sub>Deleted GIFs and expired links get a friendly card, not a "404 Not Found"</sub></td>
    <td width="50%" align="center"><img src="docs/screenshots/tooltip.webp" width="100%" alt="Custom tooltip on the word cloud"><br><sub>Styled tooltips everywhere instead of the browser's</sub></td>
  </tr>
</table>

<table>
  <tr>
    <td width="30%" align="center"><img src="docs/screenshots/mobile-checkpoint.webp" width="100%" alt="Checkpoint on a phone"><br><sub>Works on phones too</sub></td>
    <td width="70%" align="center"><img src="docs/screenshots/cp-desktop.webp" width="100%" alt="Checkpoint over the blurred viewer on desktop"><br><sub>…and full-screen on desktop</sub></td>
  </tr>
</table>

### What's inside the viewer

- **Full message history** - every DM, group chat and server channel you've ever written in, with proper Discord markdown, spoilers, @mentions, custom emoji, and attachments
- **Smart message grouping** - consecutive messages from the same author are grouped together with mini profile pictures, exactly like Discord
- **Media playback** - image previews, a custom video player, audio player for voice messages, and Tenor GIFs
- **Statistics & interactive charts** - hourly, daily, monthly and all-time activity, top emoji, top servers and DMs
- **Word cloud** - a visual map of your most-used words (URLs and mentions filtered out)
- **Live search & filtering** - search through a chat with keyword highlighting, and date range filters with a visible filter chip
- **Rich account info** - account creation date, badges (HypeSquad, Active Developer, etc.), Nitro history, linked accounts, payment history, quests, support tickets and your ad profile
- **Checkpoint (yearly recap)** - see above
- **Activity calendar** - a GitHub-style heatmap per year; click a day to see where you wrote and open that chat filtered to the day
- **On this day & milestones** - what you wrote on today's date in past years, plus account creation, your 1st, 1,000th, 10,000th… message, biggest day and first Nitro, each one click away from the original message
- **Games, devices & poker** - top games by playtime (with names and icons), login sessions (IP addresses partly hidden) and Discord Poker Night stats
- **Local time everywhere** - Discord stores times in UTC; the viewer converts them to your time zone, so charts, streaks and the chat show the hours you actually lived
- **Custom right-click menu & tooltips** - copy a message, its ID or Discord link, open it in Discord, open/copy links and images, copy channel and server IDs, control the Checkpoint
- **Friendly "unavailable" cards** - deleted Tenor GIFs and expired Discord attachment links show a clear card with a retry link
- **Greek & English** - switch in ⚙️ Settings; your choice is remembered
- **Graphite & Paper** - choose your viewer theme in ⚙️ Settings under **Appearance**. The viewer remembers your choice.

<br>

<div align="center">
  <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/divider.svg?v=231" alt="Divider">
</div>

## 🚀 Getting started

1. **Request your data** in Discord: *User Settings → Data & Privacy → Request all of my data*. Tick **Messages** (and **Activity** if you want voice hours in the Checkpoint). Discord emails you a ZIP within a few days.
2. **Download** `generate_discord_viewer.exe` from the [latest release](https://github.com/thomasthanos/discord_package_viewer/releases/latest), double-click it and choose the ZIP. Select **Create viewer** and pick where to save the HTML. **Details** shows the generation log.
3. When the viewer is ready, select **Open viewer** to launch the standalone HTML in your browser, or **Open folder** to find the file.

<details>
<summary><b>Run from source instead (Windows, macOS, Linux)</b></summary>

```bash
pip install customtkinter pillow       # GUI + animated avatar support (both optional for the CLI)
python generate_discord_viewer.py                                  # GUI: pick the ZIP
python generate_discord_viewer.py package.zip [output.html]        # CLI
python generate_discord_viewer.py package.zip out.html --offline   # CLI, no network lookups at all
```

Keep the `ui/` and `vendor/` folders next to the script — they hold the Checkpoint interface and the bundled charts library.

</details>

### ⌨️ Shortcuts

| Key | Where | Action |
|---|---|---|
| `S` or `/` | in a chat | search the chat |
| `C` | anywhere | open the Checkpoint |
| `H` | anywhere | go Home |
| `←` `→` · `Space` · `Esc` | Checkpoint | previous / next · pause · close |
| Right-click | anywhere | context menu for what you clicked |

<br>

<div align="center">
  <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/divider.svg?v=231" alt="Divider">
</div>

## <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/icon-chat.svg?v=231" width="24" align="middle"> Expected ZIP structure

The viewer recognizes localized section folders by their layout and common folder names. The ZIP can contain a wrapper folder. The JSON files inside each section follow the standard Discord export layout shown below:

<div align="center">
  <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/tree.svg?v=324" width="100%" alt="Expected ZIP Structure">
</div>

The optional `Activity/` folder (reporting, modeling, tns or analytics) powers voice hours and call stats; `Messages/c<id>/channel.json` tells DMs, group chats and server channels apart.

<br>

<div align="center">
  <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/divider.svg?v=231" alt="Divider">
</div>

## 🔒 Privacy

Everything runs locally on your machine. Your messages, account info and personal data never leave your computer. The charts library is bundled, so the viewer works without internet; with a connection it can also show:
- **Google Fonts** - to render the UI fonts
- **Discord CDN** - custom server emoji, server icons and friends' avatars, by ID
- **Tenor** - GIF previews for GIF links

During generation the script makes two kinds of lookups: Tenor thumbnails for GIF links (which also tells it which GIFs were deleted), and game names and icons from Discord's public `applications/{id}/rpc` endpoint (only the game ids are sent). Run it with `--offline` to skip both. Login IP addresses are shortened (e.g. `85.73.x.x`) before they reach the HTML.

<br>

<div align="center">
  <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/divider.svg?v=231" alt="Divider">
</div>

## 🛠️ Development

| Path | What's there |
|---|---|
| `generate_discord_viewer.py` | loader, HTML generator and the GUI |
| `checkpoint_data.py` | local time, per-year recap, Activity parsing, rankings, milestones |
| `checkpoint_ui.py` · `ui/` | Checkpoint stories, Home sections, tooltips & context menu (CSS/JS) |
| `vendor/chart.umd.min.js` | bundled Chart.js (MIT) |
| `tests/` | unit + end-to-end tests on a generated fake package |
| `python-creator/` | PyInstaller build (`discord-data-creator.bat` or the `.spec`) |

```bash
python -m unittest discover -s tests -t . -v                     # tests (Node.js optional: syntax-checks the JS)
python tests/make_fake_package.py demo_package                    # a fake package to play with
pyinstaller --noconfirm --clean python-creator/generate_discord_viewer.spec   # build the exe
```

<br>

<div align="center">
  <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/divider.svg?v=231" alt="Divider">
</div>

## <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/icon-chat.svg?v=231" width="24" align="middle"> License

This project is proprietary and for personal use only. No part of this source code or its assets may be reproduced or distributed without explicit permission.

© 2026 **Thomas Thanos**. All rights reserved.

<br>

<div align="center">

[![Thomas Thanos](https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/footer-author.svg?v=231)](#)

</div>
