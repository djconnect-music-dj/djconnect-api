/** Run the actual catalog INSERT, replay and revocation against local workerd D1. */
import assert from "node:assert/strict";
import {createRequire} from "node:module";
import {readFile} from "node:fs/promises";
import {build} from "esbuild";
import {text} from "node:stream/consumers";

const require = createRequire(createRequire(import.meta.url).resolve("wrangler"));
const {Miniflare, convertV4MiniflareOptions, Log, LogLevel} = require("miniflare");
const {statement, params} = JSON.parse(await text(process.stdin));
const [batch, authority, count] = params;
const descriptors = JSON.parse(batch);
assert.ok(Number.isInteger(count) && count >= 1 && count <= 5 && descriptors.length === count);
const sorted = rows => rows.map(row => row.descriptor_digest).sort();
// Only the isolated Worker can read the disposable DB. Use the same
// membership decoder as normal enrollment and dispatch.
const workerModule = await build({stdin: {resolveDir: process.cwd(), contents: `
    import {readProjectReleaseMembership} from "./src/native-push/project-release-catalog.ts";
    export default {async fetch(request, env) {
        const {lookup, authority} = await request.json();
        try {
            const result = await readProjectReleaseMembership(env.DB, lookup, request.signal, authority);
            return Response.json(result);
        } catch (error) {
            if (error.status === 403) return new Response(null, {status: 403});
            throw error;
        }
    }};
`}, bundle: true, write: false, format: "esm", target: "es2024"});
let outbound = 0;
const runtime = new Miniflare({
    ...convertV4MiniflareOptions({workers: [{
        name: "catalog-canary", modules: true, script: workerModule.outputFiles[0].text,
        compatibilityDate: "2026-06-20", d1Databases: {DB: "disposable"},
        outboundService() { outbound++; return new Response(null, {status: 403}); },
    }], d1Persist: false, log: new Log(LogLevel.NONE)}),
    host: "127.0.0.1", port: 0, enableDevRegistry: false,
});
try {
    const db = await runtime.getD1Database("DB", "catalog-canary");
    const migration = await readFile(new URL("../../migrations/0040_apple_project_push_release_catalog.sql", import.meta.url), "utf8");
    for (const sql of createRequire(import.meta.url)("wrangler").unstable_splitSqlQuery(migration)) {
        await db.prepare(sql).run();
    }
    const write = () => db.prepare(statement).bind(...params).all();
    const first = await write();
    assert.deepEqual(sorted(first.results), sorted(descriptors));
    const retained = () => db.prepare("SELECT * FROM apple_project_push_releases ORDER BY family").all();
    const worker = await runtime.getWorker("catalog-canary");
    const lookup = (subject) => worker.fetch("https://fixture.invalid/membership", {
        method: "POST", body: JSON.stringify({lookup: subject, authority}),
    });
    const admitted = [];
    const before = (await retained()).results;
    assert.equal(before.length, count);
    for (const row of before) {
        const input = descriptors.find(item => item.family === row.family);
        assert.deepEqual(row, {...input, authority, retired: 0});
        const descriptor = JSON.parse(row.descriptor);
        for (const role of descriptor.roles) {
            const subject = {profile: row.profile, platform: row.platform, bundleId: row.bundle,
                signedBuild: row.build, role, apnsEnvironment: descriptor.apns_environment,
                appAttestEnvironment: descriptor.app_attest_environment};
            const response = await lookup(subject);
            assert.equal(response.status, 200);
            assert.equal((await response.json()).descriptorDigest, row.descriptor_digest);
            const otherRealm = subject.apnsEnvironment === "sandbox" ? "production" : "sandbox";
            assert.equal((await lookup({...subject, apnsEnvironment: otherRealm})).status, 403);
            admitted.push(subject);
        }
    }
    assert.deepEqual(sorted((await write()).results), sorted(descriptors));
    assert.deepEqual((await retained()).results, before);
    await db.prepare("INSERT INTO apple_project_push_release_revoked_authorities VALUES (?)").bind(authority).run();
    assert.deepEqual((await write()).results, []);
    for (const subject of admitted) assert.equal((await lookup(subject)).status, 403);
    assert.deepEqual((await retained()).results, before);
    assert.equal(outbound, 0);
    process.stdout.write(JSON.stringify({results: first.results}));
} finally {
    await runtime.dispose();
}
