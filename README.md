# Discord Archive Viewer

Turn your Discord data ZIP into a single HTML file you can open in your browser. Search the messages you sent, explore your activity, and replay your year with **Checkpoint**.

**[Download for Windows](https://github.com/thomasthanos/discord_package_viewer/releases/latest/download/generate_discord_viewer.exe)** · [Quick start](#quick-start) · [Checkpoint](#checkpoint) · [Run from source](#run-from-source)

![Discord Archive Viewer Home showing the Checkpoint banner and yearly activity](docs/screenshots/readme-home.png)

*Preview generated from a demo package.*

## Quick start

1. **Get your ZIP.** In Discord on desktop or in a browser, go to **User Settings → Data & Privacy → Request Data**. Include **Account** and **Messages**, plus **Activity** for voice stats. Discord emails you a download link. [Discord’s data request guide](https://support.discord.com/hc/en-us/articles/360004027692-Requesting-a-Copy-of-your-Data)
2. **Create your viewer.** Open `generate_discord_viewer.exe`, choose the ZIP, then click **Create viewer** and pick where to save the HTML. ZIPs with localized folder names are supported when they use Discord’s standard JSON layout.
3. **Open it.** Click **Open viewer** to launch the HTML in your browser, or **Open folder** to find the saved file. You can reopen that file anytime.

## What you can explore

- **Messages.** Browse your DMs, group chats, and server channels. Search within a chat, filter by date, and preview available attachments.
- **Activity.** See when you were most active, revisit past dates, and jump from the calendar or milestones to the relevant chat.
- **Account.** Review the profile, linked accounts, Nitro history, games, and other details included in your export.
- **Appearance.** Choose **Graphite** or **Paper** in Settings. The viewer is available in English and Greek.

## Checkpoint

Choose **Checkpoint** from Home or press `C`, then pick a year. See your message counts, active days, recorded voice hours, top servers, Sidekick, and Squad. When the data is available, the comparison uses matching calendar dates across years.

Open **Share** to save story images, a poster, recap text, or a ZIP. Supported browsers can also export a silent, vertical WebM. Turn on **Hide names** before exporting if you want to mask names.

<details>
<summary>Preview the year-over-year comparison</summary>

<img src="docs/screenshots/readme-checkpoint.png" width="360" alt="Checkpoint comparing 2025 and 2026 messages, active days, and recorded voice hours">

</details>

## Common questions

**Why do I only see my side of a conversation?** Discord’s export includes the messages you sent. [What Discord includes in your data package](https://support.discord.com/hc/en-us/articles/360004957991-Your-Discord-Data-Package)

**Why are voice hours missing?** Voice stats come from recorded sessions in the **Activity** section. A dash in the comparison indicates a period with no recorded voice time.

**Can I use it offline?** The generated HTML opens locally and the core viewer works offline. Fonts and charts are bundled. Some media, such as linked attachments and GIFs, may require a connection and can expire.

**Where does my data go?** The generator processes the ZIP on your computer. When online, it can look up media and app metadata from Discord’s CDN and API or Tenor. The generated HTML contains your archive data, so keep it private if you want to share only your recap.

<details>
<summary>Keyboard shortcuts</summary>

| Where | Key | Action |
| --- | --- | --- |
| Viewer | `H` | Go to Home |
| Viewer | `C` | Open Checkpoint |
| Chat | `S` or `/` | Search this chat |
| Checkpoint | `←` or `→` | Previous or next slide |
| Checkpoint | `Space` | Pause or resume |
| Checkpoint | `S` | Open Share |
| Checkpoint | `Esc` | Close |

</details>

## Run from source

Run these commands from the repository root. The command-line tool accepts a ZIP or an extracted package folder. `--offline` skips optional network lookups during generation.

```bash
python generate_discord_viewer.py package.zip discord_viewer.html --offline
```

For the desktop interface, install CustomTkinter and Pillow, then run the script without arguments.

```bash
python -m pip install customtkinter pillow
python generate_discord_viewer.py
```

<details>
<summary>Development and Windows build</summary>

```bash
python -m unittest
python -m tests.make_fake_package demo_package
python -m pip install pyinstaller customtkinter pillow
python -m PyInstaller --noconfirm --clean python-creator/generate_discord_viewer.spec
```

The build produces `dist/generate_discord_viewer.exe`. The [package reader](discord_package.py) detects export folders, the [launcher](viewer_gui.py) handles the Windows interface, and [Checkpoint data](checkpoint_data.py) computes the recap.

</details>

## License

Copyright © 2026 Thomas Thanos. Source-available for personal, non-commercial use under the [project license](LICENSE).
