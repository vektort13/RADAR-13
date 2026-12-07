// Reproduce the installer's original vector artwork and small raster resources.
// Run: node installer/windows/artwork.mjs
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import puppeteer from "puppeteer-core";

const out = path.join(path.dirname(fileURLToPath(import.meta.url)), "assets");
await fs.mkdir(out, { recursive: true });

function scope(x, y, radius) {
  return `<g transform="translate(${x} ${y})">
    <circle r="${radius}" fill="#0e2234" stroke="#53829e" stroke-opacity=".5"/>
    ${[.28,.55,.8].map(n=>`<circle r="${radius*n}" fill="none" stroke="#81b7d0" stroke-opacity=".17"/>`).join("")}
    <circle r="${radius*.92}" fill="none" stroke="#81b7d0" stroke-opacity=".4" stroke-dasharray="1 5"/>
    <path d="M-${radius} 0H${radius}M0 -${radius}V${radius}" stroke="#81b7d0" stroke-opacity=".2"/>
    <path d="M0 0L${radius*.24} -${radius*.97}A${radius} ${radius} 0 0 1 ${radius*.8} -${radius*.6}Z" fill="url(#sweep)"/>
    <path d="M0 0L${radius*.8} -${radius*.6}" stroke="#a6dcf1" stroke-opacity=".65"/>
    <circle cx="${-radius*.5}" cy="${-radius*.53}" r="${radius*.035}" fill="#ff7386"/>
    <circle cx="${radius*.53}" cy="${radius*.42}" r="${radius*.025}" fill="#b6e3f5"/>
    <rect x="${-radius*.57}" y="${-radius*.3}" width="${radius*1.14}" height="${radius*.6}" rx="${radius*.1}" fill="#0a1724" stroke="#4e7b95" stroke-opacity=".55"/>
    <text x="${-radius*.02}" y="${radius*.19}" text-anchor="middle" fill="#e8f5ff" font-family="Segoe UI,Arial,sans-serif" font-weight="700" font-size="${radius*.55}" letter-spacing="-2">R<tspan fill="#ff7386">13</tspan></text>
  </g>`;
}
const defs = `<defs><linearGradient id="sky" x2="0" y2="1"><stop stop-color="#10283d"/><stop offset="1" stop-color="#070e19"/></linearGradient><linearGradient id="sweep"><stop stop-color="#93d7f1" stop-opacity="0"/><stop offset="1" stop-color="#93d7f1" stop-opacity=".24"/></linearGradient><pattern id="grid" width="16" height="16" patternUnits="userSpaceOnUse"><path d="M16 0H0V16" fill="none" stroke="#91c1d7" stroke-opacity=".055" stroke-width=".5"/></pattern></defs>`;
const panel = `<svg xmlns="http://www.w3.org/2000/svg" width="492" height="942" viewBox="0 0 164 314">${defs}<rect width="164" height="314" fill="url(#sky)"/><rect width="164" height="314" fill="url(#grid)"/><path d="M14 15h10M14 15v10M150 299h-10M150 299v-10" fill="none" stroke="#6a9db8" stroke-opacity=".45"/><g fill="#b4d8e9" opacity=".6"><circle cx="124" cy="48" r=".6"/><circle cx="34" cy="89" r=".5"/><circle cx="130" cy="243" r=".65"/><circle cx="21" cy="270" r=".5"/></g><rect x="20" y="31" width="2" height="8" rx="1" fill="#ff7386"/><text x="28" y="38" fill="#a9cadd" font-family="Segoe UI,Arial,sans-serif" font-size="7" font-weight="600" letter-spacing="1.4">VEKTOR T13</text>${scope(82,147,64)}<text x="82" y="242" fill="#e8f5ff" font-family="Segoe UI,Arial,sans-serif" font-size="15" font-weight="650" text-anchor="middle" letter-spacing=".3">RADAR<tspan fill="#ff7386">-13</tspan></text><path d="M32 257H132" stroke="#52809a" stroke-opacity=".5"/><text x="82" y="274" fill="#8cacc2" font-family="Segoe UI,Arial,sans-serif" font-size="6" text-anchor="middle" letter-spacing="1.6">LOCAL SECURITY MONITOR</text></svg>`;
const icon = `<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 164 164">${defs}<rect width="164" height="164" rx="34" fill="#091522"/>${scope(82,82,73)}</svg>`;
await fs.writeFile(path.join(out, "wizard.svg"), panel);
await fs.writeFile(path.join(out, "icon.svg"), icon);
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true, args: ["--disable-background-networking"] });
try {
  const page = await browser.newPage();
  const render = async (svg, width, height) => {
    await page.setViewport({ width, height, deviceScaleFactor: 1 });
    await page.setContent(`<html><style>html,body{margin:0;background:transparent}svg{display:block;width:100%;height:100%}</style>${svg}</html>`);
    return Buffer.from(await page.screenshot({ type: "png", omitBackground: true }));
  };
  await fs.writeFile(path.join(out, "wizard.png"), await render(panel, 492, 942));
  await fs.writeFile(path.join(out, "small.png"), await render(icon, 174, 174));
  const sizes = [16, 32, 48, 64, 256];
  const pngs = [];
  for (const size of sizes) pngs.push(await render(icon, size, size));
  const header = Buffer.alloc(6 + sizes.length * 16);
  header.writeUInt16LE(1, 2); header.writeUInt16LE(sizes.length, 4);
  let offset = header.length;
  pngs.forEach((png, index) => {
    const at = 6 + index * 16;
    header[at] = sizes[index] & 255; header[at + 1] = sizes[index] & 255;
    header.writeUInt16LE(1, at + 4); header.writeUInt16LE(32, at + 6);
    header.writeUInt32LE(png.length, at + 8); header.writeUInt32LE(offset, at + 12);
    offset += png.length;
  });
  await fs.writeFile(path.join(out, "radar13.ico"), Buffer.concat([header, ...pngs]));
} finally { await browser.close(); }
console.log("Installer artwork: wizard.png, small.png, radar13.ico");
