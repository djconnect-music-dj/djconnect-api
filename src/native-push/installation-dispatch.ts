import {createProjectMacWidgetRoleStatus,projectMacWidgetRoleStatusPath} from "./project-mac-widget-role-status";
import { createInstallationSurfaceEnrol, installationEnrolPath } from "./installation-surface-enrol";
import { createPairedTransportEnrollment, pairedTransportPrefix } from "./paired-transport";
import type { AppEnv } from "../types";
import { createInstallationPublisher, installationPrefix } from "./installation-publisher";
import { createInstallationFirstKey } from "./installation-first-key";
import { installationNativePolicy } from "./installation-policy";
import { isWidgetFirstKeyRoute } from "./first-key-service";
import { createInstallationReauthorization, reauthorizationPrefix } from "./installation-reauthorization";

import {projectReleaseAuthority,type ProjectReleaseRuntimeConfig} from "./project-release-runtime";

const origin = "https://api.djconnect.dev";
type NativeInstallationEnvironment = AppEnv & ProjectReleaseRuntimeConfig & { NATIVE_PAIRED_TRANSPORT_ENABLED?: string; ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED?: string };
/** Authenticated own-installation publication, with separate native first trust.
 * No request/config flag selects a principal, signing policy or native grant.
 */
export function dispatchNativeInstallationRequest(request: Request, env: unknown): Promise<Response> | undefined {
 const path = new URL(request.url).pathname;
 const installation = path === installationPrefix.slice(0, -1) || path.startsWith(installationPrefix);
 if (!installation && !isWidgetFirstKeyRoute(path) && path !== "/v1/push/native/key/retire") return undefined;
 const selected = env as NativeInstallationEnvironment;
 const db = selected.DB;
 const current = () => selected.DB === db;
 if (path === pairedTransportPrefix.slice(0, -1) || path.startsWith(pairedTransportPrefix)) {
  const macDevelopment = selected.ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED === "1";
  const authority=projectReleaseAuthority(selected);
  return createPairedTransportEnrollment(db, () => current() && selected.NATIVE_PAIRED_TRANSPORT_ENABLED === "1"
   && (selected.ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED === "1") === macDevelopment
   && projectReleaseAuthority(selected)===authority, macDevelopment,authority)(request);
 }
 if (path === projectMacWidgetRoleStatusPath) return createProjectMacWidgetRoleStatus(selected,current)(request);
 if (path === installationEnrolPath) return createInstallationSurfaceEnrol(selected, current)(request);
 if (path === reauthorizationPrefix+"challenge" || path === reauthorizationPrefix+"register")
  return createInstallationReauthorization(selected, current)(request);
 const projectAuthority=projectReleaseAuthority(selected);
 return installation ? createInstallationPublisher(db, origin, current)(request) :
  createInstallationFirstKey(db, origin, ()=>current()&&projectReleaseAuthority(selected)===projectAuthority,
   installationNativePolicy,projectAuthority)(request);
}
