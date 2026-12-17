// Run against a freshly provisioned, disposable customer instance. The caller
// supplies Playwright and the tester's own browser. No control-plane session.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const [url, credentials, playwright] = process.argv.slice(2);
const origin = new URL(url);
assert.equal(origin.protocol, "https:");
assert.equal(origin.href, origin.origin + "/");
const { chromium } = await import(pathToFileURL(playwright).href);
const { operator, application } = JSON.parse(await readFile(credentials,"utf8"));
const browser = await chromium.launch({headless:true, executablePath:process.env.CHROME_PATH});
const local = ["127.0.0.1", "localhost"].includes(origin.hostname);
const contexts = [];
const faults = [];
async function portal() {
  const context = await browser.newContext({ignoreHTTPSErrors:local, viewport:{width:1080,height:800}});
  contexts.push(context);
  const page = await context.newPage();
  page.on("pageerror", () => faults.push("page error"));
  page.on("request", request => {
    if (new URL(request.url()).origin !== origin.origin || request.url().includes("?")) faults.push("unexpected request");
  });
  page.setDefaultTimeout(8000);
  await page.goto(url);
  return page;
}
const prefix = randomBytes(6).toString("hex");
const a = "a-" + prefix;
const b = "b-" + prefix;
const secret = randomBytes(24).toString("hex");
const subject = "employee";
const click = (page, selector) => page.locator(selector).click();
async function fill(page, selector, value) {
  try { await page.locator(selector).fill(value); }
  catch { throw new Error("Unable to fill " + selector); }
}
const message = (page, text) => page.locator("#message").filter({hasText:text}).waitFor();

try {
  const admin = await portal();
  const beta = await portal();
  const gamma = await portal();
  if (process.env.TENANCY_SCREENSHOT) await beta.screenshot({path:process.env.TENANCY_SCREENSHOT});
  await click(admin,"[data-tab=admin]");
  await fill(admin,"#admin [name=operator]",operator);
  admin.on("dialog", d => d.accept());
  const act = async (id, action, version) => {
    await fill(admin,"#admin [name=id]",id);
    await admin.selectOption("#admin select",action);
    if(action==="open") await fill(admin,"#admin [name=name]","同名企业");
    if(["invite","revoke"].includes(action)) await fill(admin,"#admin [name=subject]",subject);
    if(version) await fill(admin,"#admin [name=version]",String(version));
    await click(admin,"#admin button");
  };
  async function login(page,id){
    await fill(page,"#login [name=enterprise]",id);
    await fill(page,"#login [name=subject]",subject);
    await fill(page,"#login [name=password]",secret);
    await click(page,"#login button");
    await message(page,"验证通过");
    assert((await page.locator("#identity").textContent()).includes(id));
  }
  for(const [id,page] of [[a,beta],[b,gamma]]){
    await act(id,"open");
    await message(admin,"版本 1");
    await act(id,"invite");
    await message(admin,"邀请码");
    const invite = (await admin.locator("#message").textContent()).split("\n").at(-1);
    assert.equal(invite.length,43);
    await click(page,"[data-tab=join]");
    await fill(page,"#join [name=invitation]",invite);
    await fill(page,"#join [name=password]",secret);
    await click(page,"#join button");
    await message(page,"邀请已接受");
    await login(page,id);
  }
  const request=admin.request;
  const headers = key => ({Authorization:"Bearer "+key});
  const issued=await request.post(origin.origin+"/v1/login",{data:{enterprise:a,subject,password:secret}});
  assert.equal(issued.status(),200);
  const {token}=await issued.json();
  const inspect=key=>request.post(origin.origin+"/v1/introspect",{data:{token},headers:headers(key)});
  assert.equal((await inspect(operator)).status(),403);
  assert.equal((await (await inspect(application)).json()).enterprise,a);
  assert.equal((await request.get(origin.origin+"/v1/session",{headers:{...headers(token),"X-Tenant-ID":b}})).status(),400);
  assert.equal((await request.get(origin.origin+"/v1/enterprises/"+b,{headers:headers(token)})).status(),403);
  assert.equal((await request.post(origin.origin+"/v1/introspect",{data:{token,enterprise:b},headers:headers(application)})).status(),400);
  await act(a,"pause",1);
  await message(admin,"已暂停");
  assert.equal((await inspect(application)).status(),403);
  await click(beta,"#refresh");
  await message(beta,"无效");
  await act(a,"resume",2);
  await message(admin,"版本 3");
  assert.equal((await inspect(application)).status(),403);
  await login(beta,a);
  await act(a,"revoke");
  await message(admin,"已撤销");
  await click(beta,"#refresh");
  await message(beta,"无效");
  await act(a,"pause",3);
  await message(admin,"版本 4");
  await act(a,"exit",4);
  await message(admin,"保留中");
  await act(a,"purge",5);
  await message(admin,"冲突");
  await click(gamma,"#refresh");
  await message(gamma,"验证通过");
  await click(gamma,"#logout");
  await gamma.locator("#login").waitFor();
  if (process.env.CLOSE_DISPOSABLE_TENANCY) {
    const instance = process.env.CLOSE_DISPOSABLE_TENANCY;
    assert(local && instance.startsWith("acceptance-"),"only a disposable local deployment can be closed");
    const login = () => request.post(origin.origin+"/v1/login",{data:{enterprise:b,subject,password:secret}});
    const active = await login();
    assert.equal(active.status(),200);
    const session = (await active.json()).token;
    const verify = () => request.post(origin.origin+"/v1/introspect",{data:{token:session},headers:headers(application)});
    assert.equal((await (await verify()).json()).instance,instance);
    const close = () => request.post(origin.origin+"/v1/subscription/close",{
      data:{instance,confirmStop:true},headers:headers(operator)
    });
    const first = await close();
    assert.equal(first.status(),200);
    const retry = await close();
    assert.equal(retry.status(),200);
    assert.deepEqual(await first.json(),await retry.json());
    assert.equal((await verify()).status(),403);
    assert.equal((await login()).status(),403);
    console.log("PASS closure receipt replay and revocation of current and future access");
  }
  assert.deepEqual(faults,[]);
  for (const ctx of contexts) assert.equal((await ctx.cookies()).length,0);
  console.log("PASS standalone tenant console, two enterprises, trusted introspection, suspension, resumption, revocation, retention and logout");
} finally {
  await browser.close();
}
