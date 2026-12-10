<div align="center">

<img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/banner.svg?v=231" alt="Discord Archive Viewer">

[![Python](https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/badge-python.svg?v=231)](#)
[![Proprietary License](https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/badge-license.svg?v=231)](#-license)

<br>

A Python tool that converts your Discord data package into a beautiful, fully offline HTML file you can open in any browser. Because scrolling through 4 years of DMs in Notepad is not a personality trait.

<br>

<img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/divider.svg?v=231" alt="Divider">

</div>

## <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/icon-chat.svg?v=231" width="24" align="middle"> What it does

When you request your data from Discord, you receive a ZIP file containing all your account information - messages, servers, activity, and more. This tool takes that ZIP and generates a single `discord_viewer.html` file that works completely offline, with no server, no installation, and no internet connection required after generation.

### What's inside the viewer

- **Full message history** - every DM and server channel you've ever written in, with proper Discord markdown, spoilers, @mentions, custom emoji, and attachments
- **Smart message grouping** - consecutive messages from the same author are grouped together with mini profile pictures, exactly like Discord
- **Media playback** - image previews, a custom video player, audio player for voice messages, and Tenor GIFs
- **Statistics & Interactive Charts** - dynamic graphs for hourly, daily, and all-time messaging activity, plus top emoji usage and active servers
- **Word cloud** - a visual map of your most-used words
- **Live search & Filtering** - search through all your messages instantly with keyword highlighting, and quick date range filters
- **Rich Account info** - view your account creation date, badges (HypeSquad, Active Developer, etc.), device info, Nitro history, linked accounts, and payment history
- **Fast Navigation** - floating jump-to-top/bottom buttons, instant "Load More" header controls, and a smooth loading progress bar
- **Checkpoint (yearly recap)** - full-screen, story-style slides for every year, inspired by Discord's own Checkpoint: messages vs the same period last year, busiest day and longest streak, when you're online and your persona, hours in voice, your **Sidekick** and **Squad**, top servers and your voice hangout, favourite emoji and words, games, fun facts, and a shareable card you can save as PNG (with a "hide names" switch)
- **Activity calendar** - a GitHub-style heatmap per year; click a day to see where you wrote and open that chat filtered to the day
- **On this day & milestones** - what you wrote on today's date in past years, plus your 1st, 1,000th, 10,000th… message, biggest day and Nitro start, each one click away from the original message
- **Games, devices & poker** - top games by playtime (with names and icons), login sessions (IP addresses partly hidden) and Discord Poker Night stats
- **Local time everywhere** - Discord stores times in UTC; the viewer converts them to your time zone, so charts, streaks and the chat show the hours you actually lived
- **Custom right-click menu & tooltips** - context-aware actions everywhere (copy a message, its ID or Discord link, open links and images, copy channel/server IDs, control the Checkpoint) and styled tooltips instead of the browser's
- **Friendly "unavailable" cards** - deleted Tenor GIFs and expired Discord attachment links show a clear card with a retry link instead of a broken image or a bare "404 Not Found"
- **Keyboard shortcuts** - `S` or `/` search the open chat, `C` opens the Checkpoint, `H` goes Home, `Esc` closes any dialog

> **About the recap numbers:** the data package only contains *your* messages, so the Sidekick and Squad are ranked by the messages you sent in DMs plus time in DM calls (blocked users are left out). Voice hours come from the package's `Activity` folder, if you requested it; who else was in a server voice channel isn't in the package. Game hours are all-time totals.

<br>

<div align="center">
  <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/divider.svg?v=231" alt="Divider">
</div>

## <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/icon-chat.svg?v=231" width="24" align="middle"> Expected ZIP structure

The tool expects the standard English Discord data package structure:

<div align="center">
  <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/tree.svg?v=324" width="100%" alt="Expected ZIP Structure">
</div>

<br>

<div align="center">
  <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/divider.svg?v=231" alt="Divider">
</div>

## <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/icon-chat.svg?v=231" width="24" align="middle"> Privacy

Everything runs locally on your machine. Your messages, account info and personal data never leave your computer. The charts library is bundled, so the viewer works without internet; with a connection it can also show:
- **Google Fonts** - to render the UI fonts
- **Discord CDN** - custom server emoji, server icons and friends' avatars, by ID
- **Tenor** - thumbnail previews for GIF links (pre-fetched during generation)

During generation the script makes two kinds of lookups: Tenor thumbnails for GIF links, and game names and icons from Discord's public `applications/{id}/rpc` endpoint (only the game ids are sent). Run it with `--offline` to skip both:

```
python generate_discord_viewer.py path/to/package.zip [output.html] --offline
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
