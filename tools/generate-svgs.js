const fs = require('fs');
const path = require('path');

const outDir = path.join(__dirname, '..', '.github', 'assets');
if (!fs.existsSync(outDir)) {
    fs.mkdirSync(outDir, { recursive: true });
}

// Banner
const bannerSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 200" width="100%">
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#1e1f22" />
      <stop offset="50%" stop-color="#2b2d31" />
      <stop offset="100%" stop-color="#313338" />
    </linearGradient>
    <filter id="glow">
      <feGaussianBlur stdDeviation="3" result="coloredBlur"/>
      <feMerge>
        <feMergeNode in="coloredBlur"/>
        <feMergeNode in="SourceGraphic"/>
      </feMerge>
    </filter>
  </defs>
  <rect width="800" height="200" rx="15" fill="url(#bg)" />
  <g filter="url(#glow)">
    <text x="400" y="110" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif" font-size="56" font-weight="900" fill="#5865F2" text-anchor="middle" letter-spacing="2">DISCORD ARCHIVE VIEWER</text>
  </g>
  <text x="400" y="150" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif" font-size="18" font-weight="400" fill="#b5bac1" text-anchor="middle" letter-spacing="1">TURN YOUR DATA PACKAGE INTO A BEAUTIFUL OFFLINE WIKI</text>
</svg>`;

// Divider
const dividerSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 20" width="100%">
  <defs>
    <linearGradient id="grad" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#5865F2" stop-opacity="0" />
      <stop offset="50%" stop-color="#5865F2" stop-opacity="1" />
      <stop offset="100%" stop-color="#5865F2" stop-opacity="0" />
    </linearGradient>
  </defs>
  <rect x="0" y="9" width="800" height="2" fill="url(#grad)" rx="1" />
</svg>`;

// Badges
function createBadge(leftText, rightText, color) {
  const leftWidth = leftText.length * 7 + 20;
  const rightWidth = rightText.length * 7 + 20;
  const total = leftWidth + rightWidth;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${total}" height="24">
  <clipPath id="rc"><rect width="${total}" height="24" rx="4"/></clipPath>
  <g clip-path="url(#rc)">
    <rect width="${leftWidth}" height="24" fill="#313338"/>
    <rect x="${leftWidth}" width="${rightWidth}" height="24" fill="${color}"/>
  </g>
  <g fill="#fff" font-family="Verdana,sans-serif" font-size="11" font-weight="bold">
    <text x="${leftWidth/2}" y="16" text-anchor="middle">${leftText}</text>
    <text x="${leftWidth + rightWidth/2}" y="16" text-anchor="middle">${rightText}</text>
  </g>
</svg>`;
}

// Icon Chat
const iconChatSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24">
  <path d="M2 11c0-5.52 4.48-10 10-10s10 4.48 10 10-4.48 10-10 10c-1.31 0-2.56-.25-3.72-.7L3 22l1.6-4.2C3.12 16.12 2 13.68 2 11z" fill="#5865F2"/>
</svg>`;

// Footer
const footerSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 300 40" width="300">
  <text x="150" y="25" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif" font-size="14" font-weight="600" fill="#8b949e" text-anchor="middle">Made with ☕ by ThomasT &amp; Tony_Greek</text>
</svg>`;

fs.writeFileSync(path.join(outDir, 'banner.svg'), bannerSVG);
fs.writeFileSync(path.join(outDir, 'divider.svg'), dividerSVG);
fs.writeFileSync(path.join(outDir, 'icon-chat.svg'), iconChatSVG);
fs.writeFileSync(path.join(outDir, 'badge-python.svg'), createBadge('build', 'Python 3.13+', '#3776AB'));
fs.writeFileSync(path.join(outDir, 'badge-license.svg'), createBadge('license', 'Proprietary', '#d92626'));
fs.writeFileSync(path.join(outDir, 'footer-author.svg'), footerSVG);

console.log('SVGs generated successfully');