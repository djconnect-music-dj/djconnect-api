/** Compile fresh module bytes only. No package or authority is minted here. */
import {createHash} from "node:crypto";
import {readFile, mkdir, writeFile, realpath} from "node:fs/promises";
import {fileURLToPath} from "node:url";
import {dirname, isAbsolute, join, relative, resolve, sep} from "node:path";
import {build, version} from "esbuild";

const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const entries = {
  "relay-api.mjs": "src/index.ts",
  "watch-machine-broker.mjs": "src/watch-lifecycle/shared-watch-broker-reviewed.ts",
  "watch-machine-edge.mjs": "src/watch-lifecycle/shared-watch-edge-protected-mount.ts",
  "watch-machine-authority.mjs": "src/watch-lifecycle/shared-watch-machine-authority-entry.ts",
};

export async function compileClosed(root, source) {
  if (!/^[a-f0-9]{40}$/.test(source)) throw Error("exact_source_required");
  root = await realpath(root);
  const read = path => readFile(join(root, path));
  const lock = await read("package-lock.json"), release = await read("relay-release.json"), project = JSON.parse(release);
  if (version !== JSON.parse(lock).packages["node_modules/esbuild"].version ||
      Object.keys(project).join(",") !== "version" || !/^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/.test(project.version)) throw Error("locked_toolchain_drift");
  const metadata = {
    name: "exact-closed-release-metadata",
    setup(builder) {
      builder.onLoad({filter: /\/src\/releaseMetadata\.ts$/}, ({path}) => {
        if (path !== join(root, "src/releaseMetadata.ts")) throw Error("release_metadata_outside_source");
        return {contents: `export const RELEASE_VERSION=${JSON.stringify(project.version)}; export const RELEASE_SOURCE_SHA=${JSON.stringify(source)};`, loader: "ts"};
      });
    },
  };
  const builtin = [
    'import streamBuiltin from "node:stream";',
    'import bufferBuiltin from "node:buffer";',
    'const require = (name) => { if(name==="stream") return streamBuiltin; if(name==="buffer") return bufferBuiltin; throw Error("unreviewed_node_builtin"); };',
  ].join("\n");
  const externals = ["cloudflare:workers", "stream", "buffer", "node:stream", "node:buffer"];
  const modules = {}, inputs = {"relay-release.json":sha(release)};
  for (const [file, entry] of Object.entries(entries)) {
    const isEdge = file === "watch-machine-edge.mjs";
    // The edge implementation also exports utility constants. Workerd's first
    // module only exposes entrypoints/classes, so re-export default separately.
    const input = isEdge ? {stdin: {contents: `export {default} from "./${entry}";`, resolveDir: root}} :
      {entryPoints: [entry]};
    const output = await build({absWorkingDir: root, ...input, platform: "browser", format: "esm",
      bundle: true, preserveSymlinks: true, target: "es2024", external: externals, write: false, metafile: true,
      outfile: file, banner: {js: isEdge ? "" : builtin}, plugins: [metadata]});
    for (const detail of Object.values(output.metafile.outputs)) {
      if (detail.imports.some(row => isEdge || !externals.includes(row.path))) throw Error("unreviewed_dependency");
    }
    for (const path of Object.keys(output.metafile.inputs).sort()) {
      if (isEdge && path === "<stdin>") continue;
      if (isAbsolute(path) || path.split(/[\\/]/).includes("..")) throw Error("outside_compile_input");
      inputs[path] = sha(await read(path));
    }
    modules[file] = Buffer.from(output.outputFiles[0].contents);
  }
  return {modules, report: {schema_version: 1, kind: "untrusted_local_fresh_compile_measurement_v1",
    source_sha: source, package_lock_sha256: sha(lock), esbuild_version: version,
    input_sha256: inputs, module_sha256: Object.fromEntries(Object.entries(modules)
      .map(([name, bytes]) => [name, sha(bytes)]))}};
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [root, source, requested, extra] = process.argv.slice(2);
  if (!root || !requested || extra || !isAbsolute(requested)) throw Error("absolute_fresh_output_required");
  const output = resolve(requested), sourceRoot = await realpath(root);
  if (!relative(sourceRoot, output).startsWith(".."+sep) || await realpath(dirname(output)) !== dirname(output))
    throw Error("absolute_fresh_output_required");
  const {modules, report} = await compileClosed(sourceRoot, source);
  await mkdir(output, {mode: 0o700});
  for (const [name, bytes] of Object.entries(modules)) await writeFile(join(output, name), bytes, {mode: 0o600});
  await writeFile(join(output, "local-compile-measurement.json"), JSON.stringify(report)+"\n", {mode: 0o600});
}
