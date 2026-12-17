// Run only against the disposable HTTPS instance created by the product test.
import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const [url, path, playwright] = process.argv.slice(2);
const origin = new URL(url);
assert.equal(origin.protocol, "https:");
assert.equal(origin.pathname, "/");
assert(["localhost", "127.0.0.1"].includes(origin.hostname));
const { chromium } = await import(pathToFileURL(playwright).href);
const credentials = JSON.parse(await readFile(path, "utf8"));
const browser = await chromium.launch({headless: true, executablePath: process.env.CHROME_PATH});
const faults = [];
async function open(token, width) {
  const page = await browser.newPage({ ignoreHTTPSErrors: true, viewport: {width, height: 870}, acceptDownloads: true });
  page.setDefaultTimeout(12000);
  page.on("pageerror", () => faults.push("page error"));
  page.on("request", req => {
    const actual = new URL(req.url());
    if (actual.protocol !== "blob:" && (actual.origin !== origin.origin || actual.search)) faults.push("unexpected destination");
    if (req.url().includes(token)) faults.push("token leaked");
  });
  await page.goto(url);
  await page.fill("#space", "beta");
  await page.fill("#source", "approval");
  await page.fill("#token", token);
  return page;
}
try {
  const reader = await open(credentials.reader, 1300);
  const approver = await open(credentials.approver, 390);
  await reader.click("#search [type=submit]");
  await reader.waitForSelector("#rows tr");
  assert.equal(await reader.locator("#rows tr").count(), 3);
  assert.equal(await reader.textContent("#verified"), "3");
  await reader.fill("#targetRef", "another");
  assert(await reader.isHidden("#results"));
  assert(await reader.isDisabled("#request"));
  await reader.fill("#targetRef", "");
  await reader.click("#search [type=submit]");
  await reader.click("#request");
  await reader.waitForSelector("#export[open]");
  const id = await reader.inputValue("#order");
  assert.equal(id.length, 48);
  await approver.click("#openExport");
  await approver.fill("#order", id);
  await approver.click("#preview");
  await approver.waitForSelector("#approve:enabled");
  assert((await approver.textContent("#detail")).includes("3 条"));
  await approver.click("#approve");
  await approver.waitForFunction(() => document.querySelector("#message").textContent.includes("已批准"));
  const [download] = await Promise.all([reader.waitForEvent("download"), reader.click("#download")]);
  const data = JSON.parse(await readFile(await download.path(),"utf8"));
  assert.equal(data.manifest.order.request.id,id);
  assert.equal(data.records.length,3);
  assert.equal(data.manifest.contentSHA256,createHash("sha256").update(JSON.stringify(data.records)).digest("hex"));
  const publicKey = createPublicKey({key: Buffer.concat([Buffer.from("302a300506032b6570032100","hex"), Buffer.from(credentials.publicKey,"hex")]),type:"spki",format:"der"});
  assert(verify(null,Buffer.from("matrix/audit/export/v1\0"+JSON.stringify(data.manifest)),publicKey,Buffer.from(data.signature,"base64")));
  await reader.click("#download");
  await reader.waitForSelector('#message[data-error="true"]');
  assert(await reader.isHidden("#results"));
  assert(await reader.evaluate(() => localStorage.length===0 && sessionStorage.length===0));
  for (const page of [reader,approver]) {
    await page.locator("#export form button").click();
    await page.click("#clear");
    assert.equal(await page.inputValue("#token"),"");
    assert(await page.evaluate(() => document.documentElement.scrollWidth<=window.innerWidth));
  }
  assert.deepEqual(faults,[]);
  console.log("Independent desktop and mobile sessions, approval, signature verification and one-time delivery passed");
} finally {
  await browser.close();
}
