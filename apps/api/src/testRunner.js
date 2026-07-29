const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const SANDBOX_TIMEOUT_MS = 5000;
const SANDBOX_SOURCE_FILE = 'fixed.js';
const SANDBOX_TEST_FILE = 'generated.test.js';

function collect(stream, sink) {
  stream.on('data', (chunk) => sink.push(chunk));
}

async function runGeneratedTestInSandbox({ fixedSource, testCode, timeoutMs = SANDBOX_TIMEOUT_MS }) {
  const sandboxDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vibemend-sandbox-'));
  const sourcePath = path.join(sandboxDir, SANDBOX_SOURCE_FILE);
  const testPath = path.join(sandboxDir, SANDBOX_TEST_FILE);

  try {
    await fs.writeFile(sourcePath, fixedSource, 'utf8');
    await fs.writeFile(testPath, testCode, 'utf8');

    const outcome = await new Promise((resolve) => {
      const stdoutChunks = [];
      const stderrChunks = [];
      let settled = false;
      let timedOut = false;

      const child = spawn(process.execPath, [
        '--permission',
        '--allow-child-process',
        `--allow-fs-read=${sandboxDir}`,
        `--allow-fs-write=${sandboxDir}`,
        '--test',
        SANDBOX_TEST_FILE
      ], {
        cwd: sandboxDir,
        // Future hardening: this still is not a full network sandbox.
        // Container isolation should be used to block outbound calls reliably.
        env: { PATH: process.env.PATH || '' },
        stdio: ['ignore', 'pipe', 'pipe']
      });

      collect(child.stdout, stdoutChunks);
      collect(child.stderr, stderrChunks);

      const timeout = setTimeout(() => {
        timedOut = true;
        child.kill('SIGKILL');
      }, timeoutMs);

      const finish = (result) => {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        resolve({
          ...result,
          timedOut,
          stdout: Buffer.concat(stdoutChunks).toString('utf8'),
          stderr: Buffer.concat(stderrChunks).toString('utf8')
        });
      };

      child.once('error', (error) => finish({ status: 'execution_error', error: error.message, exitCode: null, signal: null }));
      child.once('close', (exitCode, signal) => {
        if (timedOut) {
          finish({ status: 'execution_error', error: `test execution exceeded ${timeoutMs}ms`, exitCode, signal });
          return;
        }
        if (exitCode === 0) {
          finish({ status: 'passed', error: null, exitCode, signal });
          return;
        }
        finish({ status: 'failed', error: null, exitCode, signal });
      });
    });

    return outcome;
  } finally {
    await fs.rm(sandboxDir, { recursive: true, force: true });
  }
}

module.exports = {
  SANDBOX_TIMEOUT_MS,
  SANDBOX_SOURCE_FILE,
  SANDBOX_TEST_FILE,
  runGeneratedTestInSandbox
};
