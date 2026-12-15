import {canonical, SurfaceError} from "../surface-push/wire";
import {readFirstKeyBody} from "./first-key-service";
import {verifyProjectCatalogWriter} from "./project-release-writer-oidc";
import {executeProjectCatalogCommand} from "./project-release-writer-storage";

function reply(value: unknown, status: number) {
 return Response.json(value,{status,headers:{"cache-control":"no-store","x-content-type-options":"nosniff"}});
}

export function createProjectCatalogWriterHttp(
 db: D1Database, authority: string, endpoint: string, isEnabled: () => boolean,
 verify = verifyProjectCatalogWriter,
) {
 return async (request: Request): Promise<Response> => {
  if (!isEnabled() || !/^[a-f0-9]{64}$/.test(authority) || !endpoint.startsWith("https://") ||
      request.url !== endpoint || request.method !== "POST" ||
      request.headers.has("origin") || request.headers.has("cookie")) {
   return reply({error:"not_found"},404);
  }
  const header = request.headers.get("authorization");
  const token = header?.match(/^Bearer ([A-Za-z0-9_.-]{1,8192})$/)?.[1];
  if (!token) return reply({error:"project_catalog_writer_forbidden"},403);
  const signal = AbortSignal.any([request.signal,AbortSignal.timeout(10000)]);
  let authorized = false;
  try {
   const value = await readFirstKeyBody(request,24*1024,true);
   const grant = await verify(token,canonical(value),signal);
   if (!grant || !grant.current() || !isEnabled()) return reply({error:"project_catalog_writer_forbidden"},403);
   authorized = true;
   const rows = await executeProjectCatalogCommand(db,authority,value,() => grant.current() && isEnabled());
   return reply({results:rows},200);
  } catch (error) {
   if (authorized) {
    const status = error instanceof SurfaceError && error.status < 500 ? error.status : 503;
    return reply({error:status === 503 ? "project_catalog_outcome_unconfirmed" : "project_catalog_request_rejected"},status);
   }
   return reply({error:"project_catalog_writer_forbidden"},403);
  }
 };
}
