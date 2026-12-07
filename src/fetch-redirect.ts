/** Workers supports manual redirect handling. Never forward a signed push request. */
export function rejectRedirect(response: Response): void {
	if ([301, 302, 303, 307, 308].includes(response.status)) {
		void response.body?.cancel().catch(() => undefined);
		throw new TypeError("Push requests cannot follow redirects");
	}
}
