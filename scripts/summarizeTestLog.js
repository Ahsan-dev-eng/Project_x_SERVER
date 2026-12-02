/**
 * Extracts the pass/fail summary from a Jest log file.
 *
 * The terminal integration in this environment cannot capture the output of a
 * long running command, so the Jest suites are run detached with their output
 * redirected to a file. This script prints the interesting lines.
 *
 * Run with:  node scripts/summarizeTestLog.js [logFile]
 */
const fs = require('fs');
const path = require('path');

const logFile = process.argv[2] || path.join(__dirname, '..', 'jest_all.log');

if (!fs.existsSync(logFile)) {
    console.log(`No log file at ${logFile}`);
    process.exit(0);
}

const lines = fs.readFileSync(logFile, 'utf8').split(/\r?\n/);
const interesting = lines.filter((line) => (
    /Tests:\s/.test(line)
    || /Test Suites:\s/.test(line)
    || /Snapshots:\s/.test(line)
    || /Time:\s/.test(line)
    || /^\s*(PASS|FAIL)\s/.test(line)
    || /^\s*[✓✕×]\s/.test(line)
    || /^\s*●\s/.test(line)
    || /Expected:|Received:/.test(line)
    || /^\s+at\s.*tests\//.test(line)
));

console.log(interesting.join('\n'));
console.log('\n--- raw line count:', lines.length, '---');
