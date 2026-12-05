const fs = require("fs");
const path = require("path");
const vm = require("vm");

const script = fs.readFileSync(path.join(__dirname, "phishing.js"), "utf8");
const context = { URL, console };
vm.createContext(context);
vm.runInContext(script, context);
const evaluate = context.evaluateCredentialUrl;
const rules = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "rules", "phishing-rules.json"), "utf8"));
const cases = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "rules", "phishing-cases.json"), "utf8"));
let failed = 0;
for (const item of cases) {
  const verdict = evaluate(item.url, JSON.parse(JSON.stringify(rules)));
  if (verdict.block !== item.block) {
    console.error("FAIL", item.url, "expected", item.block, verdict);
    failed++;
  }
}
if (failed) {
  console.error(failed + " phishing cases failed");
  process.exit(1);
}
console.log(cases.length + " phishing cases passed");
