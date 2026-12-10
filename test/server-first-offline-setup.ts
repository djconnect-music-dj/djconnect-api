import {afterEach,expect} from "vitest";

// Outbound Fetch is denied by default for each suite. Existing positive
// controls explicitly replace it with a local synthetic provider or dependency
// and assert exact safe topic, realm and response. Restoring those mocks
// restores this denied fallback, never the network transport.
let unexpectedOutbound = 0;
globalThis.fetch = async () => {
    unexpectedOutbound++;
    throw Error("offline harness forbids outbound fetch");
};
afterEach(() => {
    const attempts = unexpectedOutbound;
    unexpectedOutbound = 0;
    expect(attempts, "unhandled outbound requests").toBe(0);
});
