// Execute the credential-free collection through Postman's Newman runtime.
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const newman = require(path.join(process.env.LOCALAPPDATA, 'Sprint2Tools/postman-cli/node_modules/newman'));
const root = path.resolve(__dirname, '..');
const raw = path.join(root, 'evidence/raw');
const tokens = JSON.parse(fs.readFileSync(path.join(root, '.local/demo-sessions.json'), 'utf8'));
const config = Object.fromEntries(fs.readFileSync(path.join(root, '.env.rita'), 'utf8').trim().split(/\r?\n/).map(line => {
  const n = line.indexOf('='); return [line.slice(0, n), line.slice(n + 1)];
}));
const environment = {name:'Rita local evidence',values:[
  {key:'admin_token',value:tokens.admin,enabled:true},
  {key:'regular_token',value:tokens.regular,enabled:true},
  {key:'demo_control',value:config.DEMO_CONTROL_TOKEN,enabled:true}
]};
// This private environment is ignored by Git and never uploaded.
fs.writeFileSync(path.join(root, '.local/Rita-Sprint2.postman_environment.json'), JSON.stringify(environment, null, 2));
const collection = JSON.parse(fs.readFileSync(path.join(root, 'postman/Rita-Sprint2.postman_collection.json'), 'utf8'));

function run(folders, name) {
  return new Promise((resolve, reject) => {
    newman.run({collection, environment, folder:folders, reporters:['cli'], color:'off'}, (error, summary) => {
      if(error) return reject(error);
      const records = summary.run.executions.map(entry => ({
        request_name:entry.item.name,
        method:entry.request.method,
        url:entry.request.url.toString(),
        headers:entry.request.headers.all().map(h => ({key:h.key,value:/authorization|x-demo-control/i.test(h.key)?'<local demonstration credential>':h.value})),
        request_body:entry.request.body?.raw || null,
        status:entry.response?.code,
        response:entry.response ? entry.response.stream.toString() : null,
        assertions:entry.assertions?.map(a=>({name:a.assertion,passed:!a.error})) || [],
        elapsed_ms:entry.response?.responseTime
      }));
      const result = {tool:'Postman Newman',version:require(path.join(process.env.LOCALAPPDATA,'Sprint2Tools/postman-cli/node_modules/newman/package.json')).version,
        collection:'postman/Rita-Sprint2.postman_collection.json',folders,stats:summary.run.stats,
        failures:summary.run.failures.map(f=>({source:f.source?.name,error:f.error?.message})),records};
      fs.writeFileSync(path.join(raw,name+'.json'),JSON.stringify(result,null,2));
      if(result.failures.length) return reject(new Error(JSON.stringify(result.failures)));
      resolve(result);
    });
  });
}

function compose(...args) {
  const result = spawnSync('docker',['compose','-f','compose.rita.yml','-f','compose.rita-evidence.yml',...args],{cwd:root,encoding:'utf8'});
  if(result.status) throw new Error(result.stderr);
  return result.stdout+result.stderr;
}

(async()=>{
  await run(['threats available','audit available','reports available'],'postman-available');
  const stop = compose('stop','identity');
  try { await run(['threats dependency outage','audit dependency outage','reports dependency outage'],'postman-outage'); }
  finally {
    const start = compose('start','identity');
    fs.writeFileSync(path.join(raw,'postman-dependency-lifecycle.txt'),stop+'\n'+start);
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
