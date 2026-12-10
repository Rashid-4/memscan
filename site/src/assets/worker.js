// Runs the real memscan package inside Pyodide, off the main thread.
// Nothing here talks to the network except fetching the runtime and the scanner from this site.

import { loadPyodide } from "/pyodide/pyodide.mjs";

const SCAN = `
import contextlib, io, os, shutil
from memscan import cli

def run_scan(path, text):
    root = "/scan"
    shutil.rmtree(root, ignore_errors=True)
    full = os.path.join(root, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    os.chdir(root)
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        cli.main(["scan", "--format", "json", "--no-config", "--no-baseline", "--fail-on", "never", path])
    return out.getvalue()
`;

let ready = null;

async function boot(bundleUrl) {
  self.postMessage({ type: "progress", text: "Downloading the Python runtime" });
  const pyodide = await loadPyodide({ indexURL: "/pyodide/" });
  self.postMessage({ type: "progress", text: "Loading memscan" });
  const response = await fetch(bundleUrl);
  if (!response.ok) throw new Error(`could not load the scanner (${response.status})`);
  const bundle = await response.json();
  for (const [path, source] of Object.entries(bundle.files)) {
    const full = `/memscan_src/${path}`;
    pyodide.FS.mkdirTree(full.slice(0, full.lastIndexOf("/")));
    pyodide.FS.writeFile(full, source);
  }
  pyodide.runPython("import sys; sys.path.insert(0, '/memscan_src')");
  pyodide.runPython(SCAN);
  return pyodide.globals.get("run_scan");
}

self.onmessage = async (event) => {
  const { id, path, text, bundleUrl } = event.data;
  try {
    ready ??= boot(bundleUrl);
    const runScan = await ready;
    const started = performance.now();
    const report = JSON.parse(runScan(path, text));
    self.postMessage({ type: "result", id, report, ms: Math.round(performance.now() - started) });
  } catch (error) {
    ready = null;
    self.postMessage({ type: "error", id, message: String(error && error.message ? error.message : error) });
  }
};
