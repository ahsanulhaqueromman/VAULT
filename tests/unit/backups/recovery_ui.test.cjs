// Offline VAULT controls. Run with node --test tests/unit/backups/recovery_ui.test.cjs
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const js = file => fs.readFileSync(path.join(__dirname, "../../../presentation/static/js", file), "utf8");

function controls() {
  const elements = {}, requests = [], prompts = [];
  const sandbox = {
    selected: new Set([7]), devRows: [{id:7, ip:"192.0.2.7",last_status:"FAILED"}], URLSearchParams,
    $o: id => elements[id] ??= {}, J: (method, body) => body,
    api: async (url, body) => {
      if (url.startsWith("/api/devices?")) return {ids:[7]};
      assert.equal(url, "/api/backup");
      requests.push(JSON.parse(JSON.stringify(body)));
      return {job:"testjob"};
    },
    confirmAction: async options => { prompts.push(options); return false; }
  };
  sandbox.$ = sandbox.$o;
  vm.runInNewContext(js("core/backup-jobs.js"), sandbox);
  sandbox.trackJob = () => {};
  return {sandbox, elements, requests, prompts};
}

test("ordinary inventory and retry actions send no reduction approval", async () => {
  const {elements, requests, prompts} = controls();
  await elements["#runAll"].onclick();
  await elements["#runSel"].onclick();
  await elements["#retryFailed"].onclick();
  assert.deepEqual(requests, [{ids:[]},{ids:[7]},{ids:[7]}]);
  assert.equal(prompts.length, 0);
});

test("admin action requires address confirmation and remains scoped to the selected device", async () => {
  const {elements, sandbox, prompts, requests} = controls();
  await elements["#approveSmaller"].onclick();
  assert.equal(requests.length, 0);
  assert.equal(prompts[0].typed, "192.0.2.7");
  sandbox.selected.add(8);
  await elements["#approveSmaller"].onclick();
  assert.equal(prompts.length, 1);
  sandbox.selected.delete(8);
  sandbox.confirmAction = async options => { await options.run(); return true; };
  await elements["#approveSmaller"].onclick();
  assert.deepEqual(requests, [{ids:[7],confirm_smaller_for:"192.0.2.7"}]);
});

test("smaller approval is only exposed for a single selected failed and enabled device", async () => {
  const {elements, sandbox, prompts} = controls();
  const visible = () => Boolean(sandbox.selectedSmallerDevice());
  assert.equal(visible(), true);
  for (const status of ["SUCCESS", "UNCHANGED", "", undefined]) {
    sandbox.devRows[0].last_status = status;
    assert.equal(visible(), false);
    await elements["#approveSmaller"].onclick();
  }
  assert.equal(prompts.length, 0);
  sandbox.devRows[0].last_status = "FAILED";
  sandbox.devRows[0].backup_enabled = false;
  assert.equal(visible(), false);
  sandbox.devRows[0].backup_enabled = true;
  sandbox.selected.add(8);
  assert.equal(visible(), false);
  sandbox.selected.clear();
  assert.equal(visible(), false);
  assert.match(js("pages/devices.js"), /approveSmaller"\)\.hidden=!selectedSmallerDevice\(\)/);
});

test("the dashboard cannot turn collection success into a verified snapshot", () => {
  const source = js("pages/dashboard.js");
  const code = (a,b) => {
    const start=source.indexOf(a), end=source.indexOf(b,start);
    assert.ok(start>=0 && end>start);
    return source.slice(start,end);
  };
  const context = {esc:String, fmtNum:String, fmtBdDateTime:String, noData:String, ofTotal:(n,t)=>n+"/"+t};
  vm.runInNewContext(code("const devRow=", "function rttHTML(") +
    code("const dashboardIcons=", "// The dashboard includes the first page."), context);
  const data = {total:1, vendors:[], status:{SUCCESS:1}, age:{}};
  assert.match(context.networkStats(data), /Verification unknown/);
  for (const state of ["missing","invalid","unknown","unverified","stale","verified"]) {
    const counts={missing:0,invalid:0,unknown:0,unverified:0,stale:0,verified:0,[state]:1};
    data.age.recovery={total:1,counts,issues:state==="verified"?[]:[{id:7,ip:"192.0.2.7",state}],
                       oldest_check:counts.verified?"2026-12-26":"",oldest_snapshot:"2026-12-25"};
    const tile=context.networkStats(data).split("network-stat backups")[1];
    assert.equal(tile.includes("healthy"),state==="verified");
    assert.match(context.recoveryHTML(data.age.recovery,1),state==="verified"?/Oldest passing check/:/192\.0\.2\.7/);
  }
});
