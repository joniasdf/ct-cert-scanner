const fs = require("fs");
const path = require("path");

global.window = { CT_BASE_PATH: "" };
global.document = {
  getElementById() {
    return null;
  },
  querySelector() {
    return null;
  },
};
global.EventSource = function EventSource() {};

const source = fs.readFileSync(
  path.join(__dirname, "../src/ct_cert_scanner/web/static/app.js"),
  "utf8",
);
eval(source);

function assert(condition, message) {
  if (!condition) {
    console.error(message);
    process.exit(1);
  }
}

const dropped = streamRecovery("sse-error", null);
assert(dropped.action === "reconnect" && dropped.failed === false, "sse error must reconnect");

const pollBlip = streamRecovery("poll-error", { status: "done" });
assert(pollBlip.action === "reconnect" && pollBlip.failed === false, "a failed poll is not a failed scan");

const done = streamRecovery("poll-ok", { status: "done" });
assert(done.action === "report" && done.failed === false, "done loads the report");

const failed = streamRecovery("poll-ok", { status: "error", error: "lookup failed" });
assert(failed.action === "fail" && failed.message === "lookup failed", "backend error fails the page");

const running = streamRecovery("sse-eof", { status: "running" });
assert(running.action === "wait" && running.failed === false, "a running scan keeps waiting");

console.log("stream recovery ok");
