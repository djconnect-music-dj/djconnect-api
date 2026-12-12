/** Test-only service binding. Generate one Core proof after Workerd starts. */
import {execFile} from "node:child_process";
import {readFile} from "node:fs/promises";
import {promisify} from "node:util";

const execute = promisify(execFile);
let consumed = false;

export async function captureActivity(request) {
    if (request.method !== "POST" || request.url !== "https://fixture.invalid/activity" || consumed) {
        return new Response(null, {status: 409});
    }
    consumed = true;
    await execute(process.env.DJC_CORE_PYTHON, [process.env.DJC_ACTIVITY_CAPTURE_SCRIPT], {
        timeout: 15000,
        env: {
            PATH: process.env.PATH,
            PYTHONPATH: process.env.PYTHONPATH,
            PYTHONDONTWRITEBYTECODE: "1",
            DJC_ACTIVITY_CAPTURE: process.env.DJC_ACTIVITY_CAPTURE,
            TMPDIR: process.env.TMPDIR,
        },
    });
    return new Response(await readFile(process.env.DJC_ACTIVITY_CAPTURE), {
        headers: {"content-type": "application/json"},
    });
}
