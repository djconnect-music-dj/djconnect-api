# Project WidgetKit / Smart Stack role renewal

An existing project-bound native first key can renew its scope, or move to a
higher signed build of the same WidgetKit/Smart Stack host and extension,
through the same private installation reauthorization endpoints. Apple's
actual signed App Attest assertion properties must prove the exact selected
build and the original app identity/key and production category. The trusted
release reader resolves both current descriptors in the same project authority.
Calls supplying neither project field keep their legacy signature ABI and can
never consume a project first key's assertion counter.

Project clients add `project_release_platform` and `project_release_build` to
**both** reauthorization stages. Append the strings
`"djc-project-widget-role/1", platform, signedBuild` to the pre-existing
canonical challenge and register arrays, not a nested array. A new exact Core
publication, fresh App Attest assertion and valid existing custody are still
required. The normal registration of the new exact Widget bearer occurs after
the acknowledged swap. A signed ordinary alert or Watch Moments receipt does
not qualify any Widget role.

Migration 0043 preserves original first-key/package attestation evidence and
legacy rows. In one D1 write batch, only the winning current challenge advances
the counter, binds the project role to the successor generation, and revokes the
old token's delegation. The terminal SQL assertion aborts the complete batch on
missing successor/old revocation or missing token scrub. Old tokens cannot
dispatch or register after the committed swap.

This does not add a hosted issuer, App Attest bypass, Mac WidgetKit profile, or
an expired-key recovery route. After the authenticated Apple key/status has
expired or been retired, fail closed and use the genuine first-key flow under a
new currently authorized pairing generation as required by the existing owner
protocol. Real package intake and a signed-device lifecycle remain separate
canary gates. No release, provider or database is contacted by the fixture
suite: the verification callback for the package catalog, the initial Apple
attestation response and provider response are the mocked boundaries; the
subsequent signed Apple-property assertions, SQL and Worker routes are real.
