const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {test} = require('node:test');
const source = fs.readFileSync(path.join(__dirname, '../pentest_web/rl-simulation.js'), 'utf8');
const tick = () => new Promise(resolve => setImmediate(resolve));

function view(status = 'RUNNING', revision = 0) {
  return {session_id:'rlsim-' + 'a'.repeat(40), status, revision, end_reason:status === 'COMPLETED' ? 'INTERACTION_BUDGET' : 'USER_STOP',
    config:{scenario_id:'adaptive', seed:7, interaction_budget:32, batch_size:16, prior_mode:'graph', online:true},
    summary:{transitions:0, updates:0, return:0, observation_cost:0}, policy:{policy_version:0}, steps:[], updates:[]};
}

function ui({stored = null, respond = () => ({session:view('COMPLETED', 1)})} = {}) {
  const elements = new Map(), calls = [], storage = new Map();
  if (stored) storage.set('apts-rl-simulation-session', stored.session_id);
  function node() {return {value:'', checked:true, disabled:false, textContent:'', children:[], handlers:{},
    addEventListener(name, fn) {this.handlers[name] = fn;},
    appendChild(child) {this.children.push(child);}, replaceChildren(...children) {this.children = children;}};}
  function element(id) {if (!elements.has(id)) elements.set(id, node()); return elements.get(id);}
  for (const [id, value] of Object.entries({'rl-scenario':'adaptive', 'rl-seed':7, 'rl-budget':32, 'rl-batch':16, 'rl-prior':'graph'})) element(id).value = value;
  const context = vm.createContext({document:{getElementById:element, createElement:node, createDocumentFragment:node},
    localStorage:{getItem:k => storage.get(k), setItem:(k,v) => storage.set(k,v)},
    setTimeout:fn => {setImmediate(fn); return 1;},
    fetch:async (url, options) => {
      const body = options?.body ? JSON.parse(options.body) : undefined;
      calls.push({url, body});
      let data;
      if (url.endsWith('/scenarios')) data = {scenarios:['adaptive', 'paired-a']};
      else if (url.includes('/session?')) data = {session:stored};
      else data = await respond(url, body);
      return {ok:true, json:async () => data};
    }});
  vm.runInContext(source, context);
  return {element, calls, storage, click:id => element(id).handlers.click()};
}

test('loading the panel never starts a simulation', async () => {
  const app = ui(); await tick();
  assert.deepEqual(app.calls.map(c => c.url), ['/api/pentest/ui/rl-simulation/scenarios']);
  assert.equal(app.element('rl-start').disabled, false);
  assert.equal(app.element('rl-resume').disabled, true);
});

test('explicit start advances a bounded chunk and renders simulator reward and policy version', async () => {
  const complete = view('COMPLETED', 1);
  complete.summary.transitions = 1;
  complete.steps.push({episode_id:0, step:1, action:'FIXTURE-OBSERVE', observation:{symbol:'UNKNOWN'},
    next_observation:{symbol:'A'}, reward:-0.2, reward_components:{risk_delta:0, step_cost:0.05, observation_cost:0.15}, policy_version:0});
  const app = ui({respond:url => ({session:url.endsWith('/start') ? view() : complete})});
  await tick(); await app.click('rl-start');
  const mutations = app.calls.filter(c => c.body);
  assert.equal(mutations.length, 2);
  assert.equal(mutations[0].body.seed, 7);
  assert.equal(mutations[1].body.count, 16);
  assert.equal(mutations[1].body.expected_revision, 0);
  assert.equal(app.storage.get('apts-rl-simulation-session'), complete.session_id);
  const row = app.element('rl-steps').children[0].children[0];
  assert.equal(row.children[2].textContent, 'FIXTURE-OBSERVE');
  assert.match(row.children[3].textContent, /UNKNOWN → A \(simulator\)/);
  assert.match(row.children[4].textContent, /fixture 0.150 = -0.200/);
  assert.equal(row.children[5].textContent, 'v0');
  assert.equal(app.element('rl-stop').disabled, true);
  assert.equal(app.element('rl-start').disabled, false);
});

test('restored sessions wait for Continue and can be stopped without an advance', async () => {
  const app = ui({stored:view(), respond:() => ({session:view('STOPPED', 1)})});
  await tick();
  assert.equal(app.calls.length, 2);
  assert.equal(app.element('rl-resume').disabled, false);
  assert.equal(app.element('rl-start').disabled, true);
  await app.click('rl-stop');
  assert.ok(app.calls.at(-1).url.endsWith('/stop'));
  assert.equal(app.calls.at(-1).body.expected_revision, 0);
  assert.equal(app.element('rl-resume').disabled, true);
});

test('Stop during an in-flight chunk waits for its revision and sends no further advance', async () => {
  let release;
  const deferred = new Promise(resolve => {release = resolve;});
  const app = ui({stored:view(), respond:async url => url.endsWith('/advance') ? deferred : {session:view('STOPPED', 2)}});
  await tick();
  const run = app.click('rl-resume');
  await tick(); await app.click('rl-stop');
  release({session:view('RUNNING', 1)});
  await run;
  assert.equal(app.calls.filter(c => c.url.endsWith('/advance')).length, 1);
  assert.equal(app.calls.at(-1).body.expected_revision, 1);
  assert.ok(app.calls.at(-1).url.endsWith('/stop'));
});
