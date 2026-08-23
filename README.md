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

<br>

<div align="center">
  <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/divider.svg?v=231" alt="Divider">
</div>

## <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/icon-chat.svg?v=231" width="24" align="middle"> Expected ZIP structure

The tool expects the standard English Discord data package structure:

<details>
<summary><strong>Expected ZIP structure</strong> - click to expand</summary>

```
package.zip
 package/
     Account/
        user.json                    REQUIRED
        avatar.gif / .png
        applications/
        recent_avatars/
        user_data_exports/           Nitro/payments history
     Messages/
        index.json                   REQUIRED
        c<channel_id>/
            channel.json
            messages.json
     Servers/
        index.json
        <server_id>/
            guild.json
            audit-log.json
            channels.json
            emoji.json
            icon.jpeg / icon.gif
            .
     Activity/
        reporting/                   activity events (NDJSON)
     Activities/
     Ads/
     Support_Tickets/
```

> Only `Account/user.json` and `Messages/index.json` are required - everything else is optional and gracefully skipped if absent.

</details>

<br>

<div align="center">
  <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/divider.svg?v=231" alt="Divider">
</div>

## <img src="https://raw.githubusercontent.com/thomasthanos/discord_package_viewer/assets/.github/assets/icon-chat.svg?v=231" width="24" align="middle"> Privacy

Everything runs locally on your machine. The script never sends any data anywhere. The generated HTML file only makes external requests for:
- **Google Fonts** - to render the UI fonts
- **Discord CDN** - to load custom server emoji by ID
- **Tenor** - thumbnail previews for GIF links (pre-fetched during generation)

Your messages, account info, and personal data never leave your computer.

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
