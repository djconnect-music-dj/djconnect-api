/** First supported native-installation contract, with an Apple-signed build
 * floor. The persisted policy ID stays stable for current installation rows.
 * The Apple verifier still verifies the application, environment, category,
 * challenge, signed build and original receipt independently. Admission has no
 * shared calendar deadline. Each proof, challenge and grant retains its own expiry.
 */
export const installationNativePolicy = Object.freeze({
 id: "ios-native-push-development-40533/1",
 expiresAt: null,
 apple: Object.freeze({
  profile: "host_wake_apple_properties_attestation_v2" as const,
  app_identifier: "ZEML4LPXH4.dev.djconnect.ios",
  app_attest_environment: "development" as const,
  minimum_bundle_version: "40533",
  launch_validation_category_b64: "AwAAAA==",
 }),
});

export const macWidgetApplePolicy = Object.freeze({
 ...installationNativePolicy.apple,
 app_identifier: "ZEML4LPXH4.dev.djconnect.mac",
 minimum_bundle_version: "40550",
});

// This role is for the private Apple Development distribution. Apple signs
// category 3 for development executables. The qualified artifact, verifier
// evidence and each registration still carry their independent checks.
export const watchWidgetApplePolicy = Object.freeze({
 ...installationNativePolicy.apple,
 app_identifier: "ZEML4LPXH4.dev.djconnect.ios.watch",
 minimum_bundle_version: "40561",
});

const developmentWidgetPolicies = [installationNativePolicy.apple, macWidgetApplePolicy, watchWidgetApplePolicy];

function testFlightPolicy(development: typeof developmentWidgetPolicies[number]) {
 return {...development, app_attest_environment: "production" as const, launch_validation_category_b64: "AgAAAA=="};
}

export const widgetAppleAttestationPolicies = [
 ...developmentWidgetPolicies, ...developmentWidgetPolicies.map(testFlightPolicy),
];

export function widgetInstallationTarget(platform: string, apnsEnvironment: "sandbox" | "production" = "sandbox") {
 const policy = (development: typeof developmentWidgetPolicies[number]) =>
  apnsEnvironment === "production" ? testFlightPolicy(development) : development;
 if (platform === "watchos") return {
  apple: policy(watchWidgetApplePolicy),
  bundle: "dev.djconnect.ios.watch",
  extensionBundle: "dev.djconnect.ios.watch.complications",
  kind: "DJConnectComplication",
 };
 if (platform === "macos") return {
  apple: policy(macWidgetApplePolicy),
  bundle: "dev.djconnect.mac",
  extensionBundle: "dev.djconnect.mac.track-insight-widget",
  kind: "DJConnectSessionWidget",
 };
 if (platform === "ios") return {
  apple: policy(installationNativePolicy.apple),
  bundle: "dev.djconnect.ios",
  extensionBundle: "dev.djconnect.ios.track-insight-widget",
  kind: "DJConnectSessionWidget",
 };
 return undefined;
}
