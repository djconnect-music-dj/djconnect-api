import copy
import unittest

import read_watch_cloudflare_metadata as subject
from consume_watch_machine_production import Denied,canonical,digest


def uid(n):
    return f"00000000-0000-0000-0000-{n:012d}"


class Response:
    def __init__(self,result,status=200,headers=None):
        self.body=canonical({"success":True,"result":result,"errors":[]})
        self.status=status
        self.headers=headers or {"Content-Type":"application/json","Content-Encoding":"identity"}
        self.read_count=0

    def getheader(self,key,default):
        return self.headers.get(key,default)

    def read(self,limit):
        self.read_count+=1
        return self.body[:limit]


class FixedProviderFixture(unittest.TestCase):
    def setUp(self):
        self.token="mock-read-only-injected-bearer"
        self.plan={"schema_version":1,"kind":"watch_machine_cloudflare_inventory_pins_v1","account_id":"a"*32,
                   "application":{"id":uid(1),"audience":"b"*64,"domain":"fixture.djconnect.dev/v1/watch/moments/machine"},
                   "policy_id":uid(2),"service_token_id":uid(3),"database":{"id":uid(4),"name":"djconnect_api"},
                   "workers":{tag:{"name":"fixture-"+tag,"version_id":uid(11+i)}
                              for i,tag in enumerate(["broker","edge","authority"])},
                   "owner_namespace":"e"*32,"broker_replay_namespace":"f"*32}
        p=self.plan
        self.resources={
          "access_application":p["application"] | {"aud":p["application"]["audience"],"type":"self_hosted",
                   "policies":[{"id":p["policy_id"]}],"destinations":[{"type":"public","uri":p["application"]["domain"]}]},
          "access_policy":{"id":p["policy_id"],"decision":"non_identity",
                           "include":[{"service_token":{"token_id":p["service_token_id"]}}],"require":[],"exclude":[]},
          "database":{"uuid":p["database"]["id"],"name":p["database"]["name"]},
          "edge":{"id":p["workers"]["edge"]["version_id"],"resources":{"bindings":[
                  {"name":"WATCH_MACHINE_AUTHORITY","type":"service","service":p["workers"]["authority"]["name"],
                   "entrypoint":"WatchMomentRpc"},
                  {"name":"ignored_sensitive_binding","type":"plain_text","text":"sensitive-fake-payload"}]}},
          "authority":{"id":p["workers"]["authority"]["version_id"],"resources":{"bindings":[
                  {"name":"DB","type":"d1","database_id":p["database"]["id"]},
                  {"name":"WATCH_MOMENTS_OWNER","type":"durable_object_namespace","class_name":"WatchMomentOwner",
                   "namespace_id":p["owner_namespace"]}]}},
          "broker":{"id":p["workers"]["broker"]["version_id"],"resources":{"bindings":[
                  {"name":"WATCH_MACHINE_BROKER_REPLAY","type":"durable_object_namespace",
                   "class_name":"WatchMachineBrokerReplayActor","namespace_id":p["broker_replay_namespace"]}]}},
        }
        self.paths=subject.exact_paths(p)
        self.calls=[]
        self.overrides={}

    def connection(self, host,timeout):
        fixture=self
        class MockConnection:
            def request(self,method,path,headers):
                fixture.assertEqual(host,"api.cloudflare.com")
                fixture.assertEqual(timeout,12)
                fixture.assertEqual(method,"GET")
                fixture.assertEqual(headers["Authorization"],"Bearer "+fixture.token)
                fixture.calls.append(path)
                reverse={subject.PREFIX+k:v for v,k in fixture.paths.items()}
                fixture.assertIn(path,reverse)
                self.tag=reverse[path]

            def getresponse(self):
                return fixture.overrides.get(self.tag) or Response(fixture.resources[self.tag])

            def close(self):
                pass
        return MockConnection()

    def inspect(self, mutate=None, **changes):
        p=copy.deepcopy(self.plan)
        if mutate:
            mutate(p)
        raw=canonical(p)
        params=dict(expected=digest(raw),accepted_inventory_sha256="7"*64,token=self.token,connection=self.connection)
        return subject.inventory(raw,**(params | changes))

    def test_exact_six_gets_and_only_fixed_redacted_output(self):
        result=self.inspect()
        self.assertEqual(len(self.calls),6)
        self.assertEqual(set(self.calls),{subject.PREFIX+x for x in self.paths.values()})
        self.assertFalse(any("service_tokens" in path or "query" in path for path in self.calls))
        self.assertFalse(result["activation_allowed"])
        self.assertFalse(result["service_credential_custody_verified"])
        self.assertFalse(result["route_activation_verified"])
        for sensitive in (self.token,"sensitive-fake-payload",self.plan["account_id"],
                          self.plan["service_token_id"],self.plan["application"]["domain"]):
            self.assertNotIn(sensitive.encode(),canonical(result))

    def test_wrong_digest_paths_or_provider_authority_never_open_connection(self):
        for changed in ({"expected":"3"*64},{"token":""},{"accepted_inventory_sha256":"not-a-digest"}):
            with self.assertRaises(Denied):
                self.inspect(**changed)
        for edit in (
            lambda p:p.update(account_id="your-id/wherever"),
            lambda p:p.update(secret_export=True),
            lambda p:p["application"].update(domain="watch-ha-dev.djconnect.dev/v1/watch/moments/machine"),
            lambda p:p["workers"]["edge"].update(name="../anything"),
        ):
            with self.assertRaises(Denied):
                self.inspect(mutate=edit)
        unknown=subject.FixedRead(self.token,self.paths.values(),connection=self.connection)
        with self.assertRaisesRegex(Denied,"CF_INVENTORY_PATH_NOT_ALLOWED"):
            unknown.get("/accounts/"+self.plan["account_id"]+"/access/service_tokens","unreachable")
        self.assertEqual(self.calls,[])

    def test_redirect_or_oversized_response_denied_no_retry_no_body_on_redirect(self):
        redirect=Response({"secret":"must-not-read"},status=302,headers={"Location":"https://evil.invalid"})
        self.overrides["access_application"]=redirect
        with self.assertRaisesRegex(Denied,"CF_INVENTORY_ACCESS_APPLICATION_UNAVAILABLE"):
            self.inspect()
        self.assertEqual(redirect.read_count,0)
        self.assertEqual(len(self.calls),1)
        self.calls.clear()
        self.overrides["access_application"]=Response({"padding":"x"*(subject.MAX_RESPONSE+1)})
        with self.assertRaisesRegex(Denied,"CF_INVENTORY_ACCESS_APPLICATION_UNAVAILABLE"):
            self.inspect()
        self.assertEqual(len(self.calls),1)

    def test_policy_worker_database_and_actor_drift_fail(self):
        changes=[
            ("access_application","policies",[]),
            ("access_application","destinations",[{"type":"public","uri":self.plan["application"]["domain"],"overrides":[{"behavior":"public"}]}]),
            ("access_policy","include",[{"any_valid_service_token":{}}]),
            ("database","uuid",uid(100)),
            ("edge","id",uid(100)),
            ("authority","resources",{"bindings":[{"name":"DB","type":"d1","database_id":uid(100)}]}),
            ("broker","resources",{"bindings":[{"name":"WATCH_MACHINE_BROKER_REPLAY","type":"durable_object_namespace",
                                              "class_name":"WatchMachineBrokerReplayActor","namespace_id":"0"*32}]}),
        ]
        for tag,key,value in changes:
            original=self.resources[tag][key]
            self.resources[tag][key]=value
            with self.subTest(tag=tag,key=key),self.assertRaises(Denied):
                self.inspect()
            self.resources[tag][key]=original
