const fs = require('fs');
const path = require('path');

const treeLines = [
  { text: 'package.zip', type: 'root', comment: '' },
  { text: '├── package/', type: 'folder', comment: '' },
  { text: '│   ├── Account/', type: 'folder', comment: '' },
  { text: '│   │   ├── user.json', type: 'file', comment: 'REQUIRED' },
  { text: '│   │   ├── avatar.gif / .png', type: 'file', comment: '' },
  { text: '│   │   ├── applications/', type: 'folder', comment: '' },
  { text: '│   │   ├── recent_avatars/', type: 'folder', comment: '' },
  { text: '│   │   └── user_data_exports/', type: 'folder', comment: 'Nitro/payments history' },
  { text: '│   ├── Messages/', type: 'folder', comment: '' },
  { text: '│   │   ├── index.json', type: 'file', comment: 'REQUIRED' },
  { text: '│   │   └── c<channel_id>/', type: 'folder', comment: '' },
  { text: '│   │       ├── channel.json', type: 'file', comment: '' },
  { text: '│   │       └── messages.json', type: 'file', comment: '' },
  { text: '│   ├── Servers/', type: 'folder', comment: '' },
  { text: '│   │   ├── index.json', type: 'file', comment: '' },
  { text: '│   │   └── <server_id>/', type: 'folder', comment: '' },
  { text: '│   │       ├── guild.json', type: 'file', comment: '' },
  { text: '│   │       ├── audit-log.json', type: 'file', comment: '' },
  { text: '│   │       ├── channels.json', type: 'file', comment: '' },
  { text: '│   │       ├── emoji.json', type: 'file', comment: '' },
  { text: '│   │       └── icon.jpeg / .gif', type: 'file', comment: '' },
  { text: '│   ├── Activity/', type: 'folder', comment: '' },
  { text: '│   │   └── reporting/', type: 'folder', comment: 'activity events (NDJSON)' },
  { text: '│   ├── Activities/', type: 'folder', comment: '' },
  { text: '│   ├── Ads/', type: 'folder', comment: '' },
  { text: '│   └── Support_Tickets/', type: 'folder', comment: '' },
];

let svgContent = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 680" width="100%">
  <rect width="700" height="680" rx="10" fill="#1e1f22" />
  
  <circle cx="20" cy="20" r="6" fill="#ff5f56" />
  <circle cx="40" cy="20" r="6" fill="#ffbd2e" />
  <circle cx="60" cy="20" r="6" fill="#27c93f" />
  
  <text x="350" y="24" font-family="-apple-system, sans-serif" font-size="12" fill="#8b949e" text-anchor="middle">Expected ZIP structure</text>
  <line x1="0" y1="40" x2="700" y2="40" stroke="#313338" stroke-width="2"/>

  <g font-family="Consolas, Monaco, 'Courier New', monospace" font-size="14">
`;

let y = 75;
for (const line of treeLines) {
  let text = line.text;
  let prefix = '';
  let name = '';
  
  const match = text.match(/^([│├─└\s]*)(.*)$/);
  if (match) {
    prefix = match[1];
    name = match[2];
  } else {
    name = text;
  }
  
  let nameColor = line.type === 'folder' || line.type === 'root' ? '#58a6ff' : '#c9d1d9';
  if (line.type === 'root') nameColor = '#ff7b72'; 
  
  svgContent += `    <text x="25" y="${y}" xml:space="preserve"><tspan fill="#484f58">${prefix}</tspan><tspan fill="${nameColor}" font-weight="${line.type === 'folder' ? 'bold' : 'normal'}">${name.replace(/</g, '&lt;').replace(/>/g, '&gt;')}</tspan></text>\n`;
  
  if (line.comment) {
    let commentColor = line.comment === 'REQUIRED' ? '#ff7b72' : '#8b949e';
    svgContent += `    <text x="400" y="${y}" fill="${commentColor}" font-style="${line.comment === 'REQUIRED' ? 'normal' : 'italic'}">${line.comment === 'REQUIRED' ? 'REQUIRED' : '// ' + line.comment}</text>\n`;
  }
  
  y += 22;
}

svgContent += `
  </g>
  <rect x="25" y="630" width="4" height="20" rx="2" fill="#8b949e" opacity="0.5" />
  <text x="40" y="645" font-family="-apple-system, sans-serif" font-size="13" fill="#8b949e">Only <tspan fill="#c9d1d9" font-family="monospace">Account/user.json</tspan> and <tspan fill="#c9d1d9" font-family="monospace">Messages/index.json</tspan> are required.</text>
</svg>`;

const outDir = path.join(__dirname, '..', '.github', 'assets');
if (!fs.existsSync(outDir)) { fs.mkdirSync(outDir, { recursive: true }); }
fs.writeFileSync(path.join(outDir, 'tree.svg'), svgContent);
console.log('tree.svg generated!');