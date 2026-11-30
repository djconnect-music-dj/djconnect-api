export { AppMomentCallbackSigner } from "./callback-signer";

// Keep signing entirely behind the named RPC entrypoint.
export default {
	fetch() {
		return new Response(null, { status: 404, headers: { "cache-control": "no-store" } });
	},
};
