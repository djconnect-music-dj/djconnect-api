export { AppMomentCoreAuthority } from "./core-authority";

// This Worker exposes the named RPC entrypoint only to its service binding.
export default {
	fetch() {
		return new Response(null, { status: 404, headers: { "cache-control": "no-store" } });
	},
};
