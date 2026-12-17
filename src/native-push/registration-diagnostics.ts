import { NativeReceiptStatusUnavailable } from "../../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import { SurfaceError } from "../surface-push/wire";

type RegistrationLane = "paired_transport" | "widget_first_key";

function relayRay(request: Request) {
 const value = request.headers.get("cf-ray");
 // Cloudflare supplies a short, per-request trace reference.
 return value && /^[a-f0-9]{16,32}(?:-[A-Z]{3})?$/.test(value) ? {relayRay:value} : {};
}

export function logRegistrationCommitted(lane: RegistrationLane, request: Request) {
 console.info({event:"native_push_registration_committed", lane, ...relayRay(request)});
}

// Stages are assigned by the handlers. Exception messages and request data
// can contain private material and are never passed to the logger.
export function logRegistrationFailure(lane: RegistrationLane, phase: string, error: unknown, request: Request) {
 const status = error instanceof SurfaceError ? error.status : 503;
 const failure = error instanceof NativeReceiptStatusUnavailable ? "apple_certificate_status"
  : request.signal.aborted ? "request_aborted"
  : error instanceof SurfaceError ? "rejected" : "internal";
 console.warn({event:"native_push_registration_failed", lane, phase, failure, httpStatus:status, ...relayRay(request)});
}
