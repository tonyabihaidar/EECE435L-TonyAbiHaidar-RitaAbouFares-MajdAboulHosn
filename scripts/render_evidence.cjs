// Render actual execution records as clearly labelled evidence-viewer screenshots.
// These views are not imitations of a terminal or Postman's desktop interface.
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require(path.join(process.env.RUNTIME_NODE_MODULES,'playwright'));
const root = path.resolve(__dirname,'..');
const pages = JSON.parse(fs.readFileSync(path.join(root,'.local/evidence-pages.json'),'utf8'));
const output = path.join(root,'evidence/screenshots');
fs.mkdirSync(output,{recursive:true});
const escape = text => String(text).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');

(async()=>{
  const browser = await chromium.launch({channel:'chrome',headless:true});
  const page = await browser.newPage({viewport:{width:1240,height:960},deviceScaleFactor:1});
  for(const entry of pages) {
    const html = `<!doctype html><meta charset="utf-8"><style>
    *{box-sizing:border-box}body{margin:0;background:white;color:#151c25;font-family:Arial,sans-serif}
    main{width:1240px;padding:36px}h1{font-size:27px;line-height:1.3;margin:0 0 14px;font-weight:700}
    h2{font-size:24px;margin:28px 0 12px;color:#183d5c}h3{font-size:23px;margin:0 0 18px;font-weight:400}
    pre{font:22px/1.4 Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;margin:0;padding:0}
    footer{font-size:19px;line-height:1.4;color:#475463;border-top:1px solid #cfd7de;margin-top:30px;padding-top:14px}
    </style><main id="record"><h1>${escape(entry.title)}</h1><h3>${escape(entry.operation)}</h3>
    ${entry.blocks.map(block=>`<section><h2>${escape(block.label)}</h2><pre>${escape(block.text)}</pre></section>`).join('')}
    <footer>Execution record viewer. Excerpts use genuine captured outputs. Project paths may be abbreviated.
    ${entry.sources.map(s=>`<br>Source: ${escape(s.path)} | SHA-256 ${s.sha256.slice(0,16)}…`).join('')}</footer></main>`;
    fs.writeFileSync(path.join(output,entry.id+'.html'),html);
    await page.setContent(html,{waitUntil:'load'});
    await page.locator('#record').screenshot({path:path.join(output,entry.id+'.png')});
  }
  await browser.close();
  console.log(`Saved ${pages.length} evidence-viewer screenshots`);
})().catch(error=>{console.error(error);process.exitCode=1});
