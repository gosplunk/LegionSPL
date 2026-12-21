// Render self-contained approved orb SVGs to transparent PNG/ICO and Splunk standard sizes.
// NODE_PATH may point at an existing Playwright installation; no CDN/fonts needed.
const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');
const root = path.resolve(__dirname, '..');
const brand = path.join(root, 'assets', 'legion');
const nativeStatic = path.join(root, 'splunk_app', 'agent_smith', 'static');
const nativeWeb = path.join(root, 'splunk_app', 'agent_smith', 'appserver', 'static');
async function main() {
  fs.mkdirSync(nativeStatic, { recursive: true });
  fs.mkdirSync(nativeWeb, { recursive: true });
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  async function render(source, destination, width, height) {
    const svg = fs.readFileSync(path.join(brand, source), 'utf8');
    await page.setViewportSize({ width, height });
    await page.setContent(`<style>html,body{margin:0;background:transparent}svg{display:block;width:${width}px;height:${height}px}</style>${svg}`);
    await page.evaluate(() => document.fonts.ready);
    return page.screenshot({ path: destination, omitBackground: true });
  }
  for (const [name, size, variant] of [
    ['appIcon.png', 36, 'mark-small.svg'], ['appIcon_2x.png', 72, 'mark-small.svg'],
    ['appIconAlt.png', 36, 'mark-small.svg'], ['appIconAlt_2x.png', 72, 'mark-small.svg']
  ]) await render(variant, path.join(nativeStatic, name), size, size);
  // Lettering is preserved in the supported 160x40 canvas without distortion.
  await page.setViewportSize({ width: 160, height: 40 });
  for (const [name, variant, size] of [['appLogo.png', 'wordmark.svg', 1], ['appLogo_2x.png', 'wordmark.svg', 2]]) {
    await page.setViewportSize({ width: 160 * size, height: 40 * size });
    await page.setContent(`<style>html,body{margin:0;background:transparent}svg{display:block;width:${140 * size}px;height:${40 * size}px}</style>${fs.readFileSync(path.join(brand, variant), 'utf8')}`);
    await page.evaluate(() => document.fonts.ready);
    await page.screenshot({ path: path.join(nativeStatic, name), omitBackground: true });
  }
  const frames = [];
  for (const size of [16, 32, 48, 64]) {
    frames.push(await render('favicon.svg', path.join(brand, `favicon-${size}.png`), size, size));
  }
  const header = Buffer.alloc(6 + frames.length * 16);
  header.writeUInt16LE(1, 2); header.writeUInt16LE(frames.length, 4);
  let offset = header.length;
  [16, 32, 48, 64].forEach((size, index) => {
    const position = 6 + index * 16;
    header[position] = size; header[position + 1] = size;
    header.writeUInt16LE(1, position + 4); header.writeUInt16LE(32, position + 6);
    header.writeUInt32LE(frames[index].length, position + 8);
    header.writeUInt32LE(offset, position + 12); offset += frames[index].length;
  });
  fs.writeFileSync(path.join(brand, 'favicon.ico'), Buffer.concat([header, ...frames]));
  // Some Splunk Web builds resolve app bar/launcher assets through appserver/static.
  for (const name of fs.readdirSync(nativeStatic)) {
    if (name.endsWith('.png')) fs.copyFileSync(path.join(nativeStatic, name), path.join(nativeWeb, name));
  }
  for (const name of ['mark.svg', 'mark-light.svg', 'mark-small.svg', 'mark-small-light.svg', 'mark-mono.svg', 'wordmark.svg', 'wordmark-light.svg', 'favicon.svg', 'favicon.ico']) {
    fs.copyFileSync(path.join(brand, name), path.join(nativeWeb, name));
  }
  await browser.close();
  console.log('Legion SVG-derived PNG/ICO and native app assets rendered.');
}
main().catch(error => { console.error(error.message); process.exit(1); });
