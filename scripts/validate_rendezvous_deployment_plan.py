#!/usr/bin/env python3
"""Offline preparation consistency only. Never grants or performs deployment."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SUPPLYING_SHA = '896ccdc69447c231d04da3a6af4f27ea1f763697'

DELTA_PATH = 'docs/rendezvous/closed-enrollment-service-source-delta-v2.json'
DELTA_SHA256 = '8353b2c06755d12ea08c304d6ddb4b691863ee0a774fc314bd95a938d85407e5'
DELTA_PROOFS = (('docs/rendezvous/compatible-runtime-shared-observations-v4.json',
  '5bee972aa2bc3a02fe44b8f92543a90d7f1d42791e4aed59490fc7ac855153e0',
  'source_sha256',
  66,
  'LOCAL_SHARED_APP_KEY_API_NOT_NATIVE_EDGE_OR_RELEASE_GO'),
 ('docs/rendezvous/closed-enrollment-service-product-observations-v2.json',
  '82b0084e162f8ba73669b8a634884bd4a26e2d9ba1263191e1af26b5c9433c15',
  'source_hashes',
  116,
  'ACTUAL_PRODUCT_BUILD_PRIVATE_RPC_ONLY'),
 ('docs/rendezvous/compatible-runtime-module-observations-v4.json',
  '5389556e1ee2ee1e1f1d90af1ac17f3346157121f21df4e031ed23011c9f69b6',
  'source_sha256',
  19,
  'INTERNAL_PRODUCT_MODULE_WITH_REAL_PRIVATE_DO_NOT_ROOT_HTTP_OR_EDGE_PROVENANCE'))
DELTA_SOURCES = frozenset(('package-lock.json', 'package.json', 'qualification/rendezvous/allocation-budget.ts', 'qualification/rendezvous/assertion-key-state.check.mjs', 'qualification/rendezvous/enrollment-evidence-candidate.mjs', 'qualification/rendezvous/enrollment-evidence.check.mjs', 'qualification/rendezvous/enrollment-key-state.check.mjs', 'qualification/rendezvous/provider-unavailable.check.mjs', 'qualification/rendezvous/request-admission.check.mjs', 'qualification/rendezvous/request-admission.ts', 'qualification/rendezvous/run_challenge_budget_workerd.mjs', 'qualification/rendezvous/run_shared_key_workerd.mjs', 'rendezvous-build-inputs.json', 'scripts/qualify_rendezvous_product_build.mjs', 'src/index.ts', 'src/rendezvous/composition.ts'))
DELTA_ADDITIONS = frozenset(('qualification/rendezvous/compatible-runtime-dependency-provenance-v3.json', 'src/surface-push/apns.ts', 'src/surface-push/composition.ts', 'src/surface-push/crypto.ts', 'src/surface-push/dispatch.ts', 'src/surface-push/enrollment-wire.ts', 'src/surface-push/enrollment.ts', 'src/surface-push/handler.ts', 'src/surface-push/issuer-wire.ts', 'src/surface-push/issuer.ts', 'src/surface-push/provider.ts', 'src/surface-push/store.ts', 'src/surface-push/wire.ts'))
REFERENCE_DELTA = {'THIRD_PARTY_NOTICES.md': {'before': '6d6319ca3c47afc56d3d90a36533c97954c4f0e2f8234a15f179309b65be564e', 'after': '9809ddd902af8e05a2fe651476437aac6f2f54534774a4cc98e4afe798422c6f'}, 'docs/rendezvous/THIRD_PARTY_LICENSES_V1.md': {'before': 'd01864598df3730714db3065143f08cb6d21765f3323f0c8db20c7f5f9e60442', 'after': 'c1475aaa3964043219feb95d430bb53a7b8151e230e88c569cd3e72e07f36f0e'}}
INSTALLED_DEPENDENCY_DELTA = {'node_modules/@noble/hashes/_md.js': {'before': None, 'after': '60cf3010fda89e3e4d3f0e7ff1ce249e9c467f34b4fd41b6fd6101d9f69be763'}, 'node_modules/@noble/hashes/_u64.js': {'before': None, 'after': 'b09da8c07fe8187c07649494cdb7cd0bcf13df90b506a9473d19e4d5f8c2e102'}, 'node_modules/@noble/hashes/esm/_md.js': {'before': 'cefb1557e7715cb2117c83f82ef3e3175c7e0391c80bd5795b2d4effc45fc582', 'after': None}, 'node_modules/@noble/hashes/esm/_u64.js': {'before': 'e48c0cfc10810439a4807b46db136ce603a3fa09b62584f513ef2f3ca496af54', 'after': None}, 'node_modules/@noble/hashes/esm/crypto.js': {'before': '9211d026c5d21e60e0126dd6f01150d87da5ba7261b8f468215c1264372ff5a5', 'after': None}, 'node_modules/@noble/hashes/esm/legacy.js': {'before': '4906186a82438392443e3ac2a59d0acbbec2bee2595d048c8d8c0dd6584d4bdb', 'after': None}, 'node_modules/@noble/hashes/esm/sha1.js': {'before': 'cd708647a4aad36d820253fc75e3a821efe842652b2c9134903c5aec33a2926a', 'after': None}, 'node_modules/@noble/hashes/esm/sha2.js': {'before': 'e729088b82e5450bff54c3a0013582aa42e1fe8f58dd31f5967f6ebe34c52299', 'after': None}, 'node_modules/@noble/hashes/esm/utils.js': {'before': '4cf4c1e05affedcb4fd584a43d76ae1a3711e34a36e2251b90c27e33ecc74fad', 'after': None}, 'node_modules/@noble/hashes/legacy.js': {'before': None, 'after': '690553a41af2fdd1e32ff6b534ba8508e95f1861c09c2d62fe762b6b501e09be'}, 'node_modules/@noble/hashes/sha2.js': {'before': None, 'after': '471746bba6ec4c6238ca41358d1d3b40b6ff31cf3363f0b4d550c649c1a8e83b'}, 'node_modules/@noble/hashes/utils.js': {'before': None, 'after': '037ad49adb78168b6b699598fd33f85f7877456b1d28b4d032e2a1a16807947c'}, 'node_modules/@peculiar/utils/build/_virtual/_rolldown/runtime.js': {'before': None, 'after': '1b10431e13b4eb349c329aba7d2beb6e6c224de569eac52966731c8239a941c9'}, 'node_modules/@peculiar/utils/build/bytes.js': {'before': None, 'after': '3257233f9027e4bd4db558cbe9dd29a1bece8395f5c699eabf04169e38b02779'}, 'node_modules/@peculiar/utils/build/bytes/buffer-source.js': {'before': None, 'after': 'd3a77cab2b8426ce297e8429b9d2ba03dbdbe97865b8173c51da0c92226b0f49'}, 'node_modules/@peculiar/utils/build/bytes/concat.js': {'before': None, 'after': '0d7017fef27635bed4dfed715736209bdf8e6959953549be15fc79cb103f8ea9'}, 'node_modules/@peculiar/utils/build/bytes/equal.js': {'before': None, 'after': '535bd6636af131a226dc59dd3642c4edb787611b71d78b94693b16523c5bd950'}, 'node_modules/@peculiar/utils/build/bytes/sequence.js': {'before': None, 'after': '771d13453aa579693ff8f1538ee754a8a21921bd910fe97bb571bddea572a4e1'}, 'node_modules/@peculiar/utils/build/converters/convert.js': {'before': None, 'after': '86c63126f664051c739c52945ce076a4aeb1171da95ddf78dba7d95886b80a8c'}, 'node_modules/@peculiar/utils/build/converters/defaults.js': {'before': None, 'after': '1781d65e5ebe30b2340b023bbcfff40fb9cee2e70918ce7e7f0c84999bd2fd7e'}, 'node_modules/@peculiar/utils/build/converters/registry.js': {'before': None, 'after': '162d1ba3bdbc3d014a9c48bd8c5aa325f5eb8a958104c7fe03d7ea8ef1319b40'}, 'node_modules/@peculiar/utils/build/encoding/base64.js': {'before': None, 'after': '98b0130b60565fcadfed4aa50b8854de6eafe9c224dbd2c5c994c673a50066c4'}, 'node_modules/@peculiar/utils/build/encoding/base64url.js': {'before': None, 'after': 'a2131390bb30cce0d6ab42ff32e056f7d665552449cb1829787a3001fae9add1'}, 'node_modules/@peculiar/utils/build/encoding/binary.js': {'before': None, 'after': '92727e40c10bb92f0bcf9b8841590ef11df1764b3027be3041e44f04edf56794'}, 'node_modules/@peculiar/utils/build/encoding/hex.js': {'before': None, 'after': 'a7066c019c44348f1d1fa6bb1972bf368a304af41b04e2dff3e4805a5cef81e0'}, 'node_modules/@peculiar/utils/build/encoding/utf16.js': {'before': None, 'after': '20ce0b98604a618599e5831158f94a032f94aa0a50c0e280dea776656a7f166c'}, 'node_modules/@peculiar/utils/build/encoding/utf8.js': {'before': None, 'after': 'd0e538af363ad2c92b6578f62902d6a374e94b34c7e90a9f5261743642c7c8a5'}, 'node_modules/@peculiar/utils/build/index.js': {'before': None, 'after': '249fb0a4cf5b6dd1cbc12f2c109d9ad5afa55fc34f6696db8a971b09efc6ad36'}, 'node_modules/@peculiar/utils/build/integer/int.js': {'before': None, 'after': '0b2523f5a56762ebc749a77ecd9f8ad1914d1240300efffd7ac87926b27c31b5'}, 'node_modules/@peculiar/utils/build/integer/uint.js': {'before': None, 'after': '53609f035e2e0513d1321147b5dbb8cf8ce483cd0fa3023e61a70dd1e0f85bab'}, 'node_modules/@peculiar/utils/build/legacy/buffer-source-converter.js': {'before': None, 'after': '61261697f592eefdda6393751447b22db37708d8cef7b42ecb79e69c366c2a67'}, 'node_modules/@peculiar/utils/build/legacy/convert.js': {'before': None, 'after': 'd604e5ffd876889bb177cf9ec2ebef468bc165ac7ffe28d2ab87736cc4263a6f'}, 'node_modules/@peculiar/utils/build/legacy/functions.js': {'before': None, 'after': 'be5e4255b7b45de3415b35f136656f3e44a413577740622a90ecea8b32e02b5f'}, 'node_modules/@peculiar/utils/build/pem/pem.js': {'before': None, 'after': '4204fe9f301df4cb96ed08ededb41934ec33e784d3aab1a31af3b9867184520b'}, 'node_modules/asn1js/build/index.es.js': {'before': 'ee1dbac2b2f8bc0edd15f56932d847f5a8565b20d0b2b22d6c978360279899e4', 'after': None}, 'node_modules/asn1js/build/index.js': {'before': None, 'after': '4a3cfe45a598edb62cbfcf89426f6a2556dd505bf3838935c106829fbfe32024'}, 'node_modules/bytestreamjs/build/bit.js': {'before': None, 'after': 'a3b2c1f5f923a1ed39b55745a4e501b2b6092b081c380acc73a542456e6687f9'}, 'node_modules/bytestreamjs/build/bit_stream.js': {'before': None, 'after': '220bc62673ddcbd43073d2f1f056c3da3ed6a4f44dc183af569b2e7a876ecca4'}, 'node_modules/bytestreamjs/build/byte_stream.js': {'before': None, 'after': '1dec0f7089d75334e9b58ae9b4690879dd88043cd3f377e9af4b20f9f0ff1b39'}, 'node_modules/bytestreamjs/build/helpers.js': {'before': None, 'after': '0e8003c7739767109d5a4931dde4c3aedec18100b5a3e3bc327d560cb6ef606c'}, 'node_modules/bytestreamjs/build/index.js': {'before': None, 'after': '4794bc465f13842696ec8c1ad027de9c198ad55c3c482059fe1694204833ebc2'}, 'node_modules/bytestreamjs/build/mjs/bit.js': {'before': '948aa3449ba484a4b33b8d251714a655ec67544e991902cd1773cab0c8cc1bfe', 'after': None}, 'node_modules/bytestreamjs/build/mjs/bit_stream.js': {'before': '109291e1cfc9e95db75748154cffd39163145d66fd85a6240d28eb5d8335c2f8', 'after': None}, 'node_modules/bytestreamjs/build/mjs/byte_stream.js': {'before': 'd265091e6b5209c1839b2c3f4d91df681a37bb1d3e3834891619d422277b634c', 'after': None}, 'node_modules/bytestreamjs/build/mjs/helpers.js': {'before': '9fe919254ac3db6db045e008cce021c5223146d8d9fbb2b3c5aa45a9ec1b2abf', 'after': None}, 'node_modules/bytestreamjs/build/mjs/index.js': {'before': '3139b1bdc36c99c155d14ff24e46ae5f3ecf78900f56de49bd466da2ed022de1', 'after': None}, 'node_modules/bytestreamjs/build/mjs/seq_bit_stream.js': {'before': '01b075ad7bc1c49fa2854cbe3c82407c29f12d01a926e0e77c68fe266159e5f8', 'after': None}, 'node_modules/bytestreamjs/build/mjs/seq_stream.js': {'before': 'bfa20e5092a8b5387091c9b00133a0fcaedf8bff090840cbb3872045346c1dc4', 'after': None}, 'node_modules/bytestreamjs/build/seq_bit_stream.js': {'before': None, 'after': '656eb46b51688d11ca3eb6b673e5d9f7c837727378676447da564b9a9416518e'}, 'node_modules/bytestreamjs/build/seq_stream.js': {'before': None, 'after': '6d5446062668db78d3ca06dbf75f5a76544347a93781af69c458f6448b17a6b4'}, 'node_modules/pkijs/build/index.es.js': {'before': '5f5c08540929f01ee75373b9f317753aeb6a7239241658473bb37826e2f85a50', 'after': None}, 'node_modules/pkijs/build/index.js': {'before': None, 'after': '81323b7ffbe635d9fbfeef6cb6db6166c8c1a9ff6e4b1158a4c09515ab8c1685'}, 'node_modules/pvtsutils/build/index.js': {'before': '8cf4300225298c7811fd72840f84ebd12dda5359f29fffdba09cb67a63a5943f', 'after': None}, 'node_modules/pvutils/build/utils.es.js': {'before': 'e1a942c322462a4a2b1a2311b2b40bd9ab1779273d98fca085e074532f96db98', 'after': None}}
SOURCE_PROVENANCE = {'baseline_sha': '896ccdc69447c231d04da3a6af4f27ea1f763697', 'delta_sha256': '8353b2c06755d12ea08c304d6ddb4b691863ee0a774fc314bd95a938d85407e5', 'effective_source_map_sha256': 'e2d0a139879729c728ab89f85534987bbc28f95e47de9c05389f801a8028e239', 'kind': 'BASELINE_PLUS_PINNED_DELTA', 'closed_receiving_root_delta_sha256': 'c1aacd517175cd5a4a6ea976029af294b6fbc73fbe6013098d3c272aebb12628', 'closed_receiving_root_product_sha256': '1ae2f21996bf74c606ddfb80072dbe8f1c7bc87aa0f703821c35189e87ebff0a', 'closed_receiving_root_source_map_sha256': '5ca0758d825063e9dafcb519eef238d707d52d52fbc35d270d37af38c5c146fd', 'qualification_workflow_delta_sha256': '5af37a24c9dfe7ead48425ce3597f0d9eb6288c20bc8ca5e415b5f977a96d3f1', 'qualified_source_map_sha256': 'd75bef5d8a7ddcff4723639817f6f0e2c85967d528e9be3c2bbb0dc4fe1f5109'}

WORKFLOW_DELTA_PATH = 'docs/rendezvous/qualification-workflow-delta-v1.json'
WORKFLOW_DELTA_SHA256 = '5af37a24c9dfe7ead48425ce3597f0d9eb6288c20bc8ca5e415b5f977a96d3f1'
WORKFLOW_DELTA_SOURCE = '.github/workflows/ci-cd.yml'
SOURCE_PROVENANCE.update(qualification_workflow_delta_sha256=WORKFLOW_DELTA_SHA256,
    qualified_source_map_sha256='d75bef5d8a7ddcff4723639817f6f0e2c85967d528e9be3c2bbb0dc4fe1f5109')

PROOFS = (('docs/rendezvous/assertion-crypto-shared-observations-v1.json',
  'd1b5d6bdc6a2009c31ba96ce2af1833c69b3794420fa6d0096103f2911701a4b',
  'source_sha256',
  66,
  'LOCAL_SHARED_APP_KEY_API_NOT_NATIVE_EDGE_OR_RELEASE_GO'),
 ('docs/rendezvous/sharp-0355-composition-observations-v1.json',
  'd0ef8018d7b494e27667ef9915c68a9849754b36d944f2cddf3ae910092ed531',
  'source_sha256',
  19,
  'INTERNAL_PRODUCT_MODULE_WITH_REAL_PRIVATE_DO_NOT_ROOT_HTTP_OR_EDGE_PROVENANCE'),
 ('docs/rendezvous/sharp-0355-build-observations-v1.json',
  'cd0c1df612e1218edc1483c9f04d6166d40680652ff463105f84446de99a5089',
  'source_hashes',
  85,
  'ACTUAL_PRODUCT_BUILD_PRIVATE_RPC_ONLY'))

REFERENCES = ('wrangler.jsonc', '.github/workflows/deploy-api-worker.yml',
              '.github/workflows/api-release-artifact.yml',
              'docs/rendezvous/implementation-contract-release-v1.json',
              'LICENSE', 'THIRD_PARTY_NOTICES.md',
              'docs/rendezvous/THIRD_PARTY_LICENSES_V1.md',
              *(proof[0] for proof in PROOFS))
PROPOSED_CONFIGURATION = {
    'COMPOSED_POLICY_ENABLED': 'djc-http-composition-qualification/1',
    'REQUEST_POLICY_ENABLED': 'djc-request-admission-qualification/2',
    'ALLOCATION_POLICY_ENABLED': 'djc-allocation-qualification/1',
    'INDEX_POLICY_ENABLED': 'djc-index-qualification/1',
    'ASSERTION_POLICY_ENABLED': 'ios-dev-qualification/1',
    'ASSERTION_POLICY_EXPIRES_AT': None,
    'ENROLLMENT_POLICY_REVISION': None,
    'RENDEZVOUS_EDGE_POLICY': 'djc-direct-edge-identity/1-candidate',
}
BINDINGS = {
    'REQUEST_ADMISSION': 'RequestAdmission',
    'ADMISSION_STATE': 'AllocationBudget',
    'ALLOCATION_INDEX': 'AllocationIndex',
    'ENROLLMENT_COORDINATOR': 'EnrollmentCoordinator',
    'COMPOSED_TRANSACTIONS': 'BudgetedTransactionCoordinator',
}
GATES = ('joint_contract_freeze', 'independent_full_protocol_security',
         'public_entrypoint_and_all_gated_paths', 'trusted_cf_ip_provenance',
         'edge_waf_rejected_traffic_spend', 'account_plan_and_shared_usage',
         'namespace_and_migration_collision', 'provider_status_and_error_taxonomy',
         'genuine_supported_signed_ios', 'ha_external_route_and_display_admission',
         'physical_iphone_ha_tv', 'load_latency_cpu_sql_duration',
         'approved_spend_and_capacity', 'platform_logs_retention_backups_dpa',
         'secret_presence_and_rotation', 'cleanup_alerts_and_physical_retention',
         'immutable_product_artifact', 'protected_main_and_separate_finalization',
         'applicable_central_manifest', 'exact_deployment_authorization',
         'compatible_rollback_readback', 'authorized_live_smoke')
SUCCESS = 'PREPARATION_CONSISTENT_BLOCKED_NOT_AUTHORIZED'


def require(value):
    if not value:
        raise ValueError('invalid_preparation')


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result)
        result[key] = value
    return result


def decode(raw):
    require(len(raw) <= 1024 * 1024)
    return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid_json')))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def blob(name):
    # Paths are pinned constants or come from the independently pinned proof.
    safe_path(name)
    environment = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    environment.update(GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0',
                       GIT_OPTIONAL_LOCKS='0', GIT_NO_REPLACE_OBJECTS='1')
    result = subprocess.run(['git', 'cat-file', 'blob', SUPPLYING_SHA + ':' + name],
                            cwd=ROOT, capture_output=True, timeout=10, check=True,
                            env=environment)
    require(len(result.stdout) <= 2 * 1024 * 1024)
    return result.stdout


def safe_path(name):
    require(isinstance(name, str) and name and '\\' not in name)
    parts = name.split('/')
    require(all(part not in ('', '.', '..') for part in parts))
    current = ROOT
    for part in parts:
        current = current / part
        require(not current.is_symlink())
    require(current.resolve().is_relative_to(ROOT))
    return current


def merge_sources(shared, module, root, *, with_closed_issuer=False):
    """Only immutable proof maps define inputs; never discover mutable Git state."""
    sources = {}
    excluded = set()
    for index, recorded in enumerate((shared, module, root)):
        require(isinstance(recorded, dict) and len(recorded) == (66, 19, 116 if with_closed_issuer else 85)[index])
        for name, expected in recorded.items():
            require(isinstance(name, str) and isinstance(expected, str)
                    and len(expected) == 64 and all(c in '0123456789abcdef' for c in expected))
            path = (name if name.startswith(('docs/', 'src/'))
                    else 'qualification/rendezvous/' + name) if index == 0 else name
            if index == 2 and path.startswith('node_modules/'):
                require('\\' not in path and all(p not in ('', '.', '..') for p in path.split('/')))
                excluded.add(path)
                continue  # Installed package bytes are not immutable Git blobs.
            safe_path(path)
            require(path not in sources or sources[path] == expected)
            sources[path] = expected
    require(len(excluded) == (50 if with_closed_issuer else 32) and len(sources) == (119 if with_closed_issuer else 106))
    return sources


def immutable_baseline():
    maps = []
    for name, pin, field, count, scope in PROOFS:
        raw = blob(name)
        require(digest(raw) == pin)
        proof = decode(raw)
        require(proof['scope'] == scope and isinstance(proof[field], dict) and len(proof[field]) == count)
        maps.append(proof[field])
    sources = merge_sources(*maps)
    for path, expected in sources.items():
        require(digest(blob(path)) == expected)
    return sources, {name: digest(blob(name)) for name in REFERENCES}


def source_map_digest(sources):
    return digest(json.dumps(sources, sort_keys=True, separators=(',', ':')).encode('utf-8'))


def pinned_working_proof(name, pin):
    path = safe_path(name)
    require(path.is_file())
    raw = path.read_bytes()
    require(digest(raw) == pin)
    return decode(raw)


def qualification_workflow_delta(sources, references):
    # Retain all immutable runtime proofs. Only this exact, separately pinned
    # qualification-workflow input may differ from their historical source map.
    delta = pinned_working_proof(WORKFLOW_DELTA_PATH, WORKFLOW_DELTA_SHA256)
    require(isinstance(delta, dict) and set(delta) == {'schema_version', 'scope', 'changes'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
        and delta['scope'] == 'EXACT_QUALIFICATION_WORKFLOW_DELTA_NOT_RUNTIME_OR_ACTIVATION')
    changes = delta['changes']
    require(isinstance(changes, dict) and set(changes) == {WORKFLOW_DELTA_SOURCE})
    change = changes[WORKFLOW_DELTA_SOURCE]
    require(isinstance(change, dict) and set(change) == {'before', 'after'}
        and change['before'] == sources[WORKFLOW_DELTA_SOURCE]
        and change['after'] != change['before']
        and isinstance(change['after'], str) and len(change['after']) == 64
        and all(c in '0123456789abcdef' for c in change['after']))
    effective, refs = dict(sources), dict(references)
    effective[WORKFLOW_DELTA_SOURCE] = change['after']
    require(source_map_digest(effective) == SOURCE_PROVENANCE['qualified_source_map_sha256'])
    refs[WORKFLOW_DELTA_PATH] = WORKFLOW_DELTA_SHA256
    return effective, refs


CLOSED_RECEIVING_DELTA_PATH = 'docs/rendezvous/host-wake-closed-root-source-delta-v1.json'
CLOSED_RECEIVING_DELTA_SHA256 = 'c1aacd517175cd5a4a6ea976029af294b6fbc73fbe6013098d3c272aebb12628'
CLOSED_RECEIVING_PRODUCT_PATH = 'docs/rendezvous/host-wake-closed-root-product-observations-v1.json'
CLOSED_RECEIVING_PRODUCT_SHA256 = '1ae2f21996bf74c606ddfb80072dbe8f1c7bc87aa0f703821c35189e87ebff0a'
CLOSED_RECEIVING_MAP_CHANGES = frozenset(('coordinator/host-app-wake-receiving/authorization-resolve.ts', 'coordinator/host-app-wake-receiving/guard-schema.ts', 'coordinator/host-app-wake-receiving/native-apple-evidence.mjs', 'coordinator/host-app-wake-receiving/native-assertion.ts', 'coordinator/host-app-wake-receiving/native-attestation.ts', 'coordinator/host-app-wake-receiving/native-policy-store.ts', 'coordinator/host-app-wake-receiving/native-policy.ts', 'coordinator/host-app-wake-receiving/native-state.ts', 'coordinator/host-app-wake-receiving/operator-auth.ts', 'coordinator/host-app-wake-receiving/principal.ts', 'coordinator/host-app-wake-receiving/private-intake.ts', 'coordinator/host-app-wake-receiving/receiving-store.ts', 'coordinator/host-app-wake-receiving/request-window.ts', 'coordinator/host-app-wake-receiving/server-reply.ts', 'coordinator/host-app-wake-receiving/server-wire.ts', 'coordinator/host-app-wake-receiving/service.ts', 'coordinator/host-app-wake-receiving/source-backend.ts', 'coordinator/host-app-wake-receiving/target-transport.ts', 'coordinator/host-app-wake-receiving/wire.ts', 'coordinator/host-app-wake/service.ts', 'coordinator/host-app-wake/store.ts', 'coordinator/host-app-wake/wire.ts', 'scripts/qualify_rendezvous_product_build.mjs', 'src/host-wake-receiving/dispatch.ts', 'src/index.ts'))


def closed_receiving_root_delta(sources, references):
    # Preserve every historical source/proof. Only this new exact additive
    # closed-root import closure may differ; it is no activation approval.
    delta = pinned_working_proof(CLOSED_RECEIVING_DELTA_PATH, CLOSED_RECEIVING_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'protected_source_parent', 'baseline_source_map_sha256', 'effective_source_map_sha256', 'changes', 'product_proof', 'map_additions_are_newly_compiled_inputs_not_claimed_git_additions', 'public_activation_allowed'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1 and delta['scope'] == 'EXACT_CLOSED_RECEIVING_ROOT_SOURCE_DELTA_NOT_ACTIVATION')
    require(delta['public_activation_allowed'] is False and delta['map_additions_are_newly_compiled_inputs_not_claimed_git_additions'] is True)
    require(delta['protected_source_parent'] == '2f56dbf6d58f882c2dd586dadb87734e044e95f3')
    require(delta['baseline_source_map_sha256'] == source_map_digest(sources))
    require(set(delta['changes']) == CLOSED_RECEIVING_MAP_CHANGES)
    effective, refs = dict(sources), dict(references)
    for name, change in delta['changes'].items():
        safe_path(name)
        require(set(change) == {'before', 'after'} and change['before'] == sources.get(name)
                and change['after'] != change['before'] and isinstance(change['after'], str)
                and len(change['after']) == 64 and all(c in '0123456789abcdef' for c in change['after']))
        effective[name] = change['after']
    require(delta['effective_source_map_sha256'] == source_map_digest(effective)
            == SOURCE_PROVENANCE['closed_receiving_root_source_map_sha256'])
    product = pinned_working_proof(CLOSED_RECEIVING_PRODUCT_PATH, CLOSED_RECEIVING_PRODUCT_SHA256)
    require(product['scope'] == 'ACTUAL_PRODUCT_BUILD_PRIVATE_RPC_ONLY' and product['result'] == 'PASS'
            and product['checks'] == 128 and product['closed_receiving_prefix_checks'] == 64
            and product['outbound_calls'] == 0 and product['native_positive_accepted'] is False
            and product['service_activated'] is False and product['cloudflare_mutations'] is False)
    require(delta['product_proof'] == {'path': CLOSED_RECEIVING_PRODUCT_PATH,
        'sha256': CLOSED_RECEIVING_PRODUCT_SHA256, 'legacy_checks': 128,
        'closed_receiving_prefix_checks': 64, 'installed_dependency_inputs_unchanged': 50})
    old_product = pinned_working_proof(DELTA_PROOFS[1][0], DELTA_PROOFS[1][1])
    installed = lambda p: {k: v for k, v in p['source_hashes'].items() if k.startswith('node_modules/')}
    require(installed(product) == installed(old_product) and len(installed(product)) == 50)
    for name, expected in product['source_hashes'].items():
        # Offline preparation validates installed bytes through both immutable
        # original build maps; it never needs or treats an installation as authority.
        if name.startswith('node_modules/'):
            continue
        require(effective.get(name) == expected)
        # Only exact pinned source-delta layers may supersede historical bytes.
        # validate() checks EVERY effective input after applying those layers.
        if name not in CATEGORY_SOURCES | MOUNT_SOURCES | DEPENDENCY_SOURCES | WATCH_SOURCES | RECEIPT_SOURCES | RELEASE_RETENTION_SOURCES | TOOLCHAIN_REFRESH_SOURCES | API_MAINTENANCE_SOURCES | STABLE_RELEASE_SOURCES | PUSH_ERASURE_SOURCES | SHARED_KEY_ADDRESS_SOURCES | TESTFLIGHT_PROFILE_SOURCES | PUBLIC_TRIAL_SOURCES | ALWAYS_ON_SOURCES:
            require(digest(native_before_bytes(name)) == expected)
    refs[CLOSED_RECEIVING_DELTA_PATH] = CLOSED_RECEIVING_DELTA_SHA256
    refs[CLOSED_RECEIVING_PRODUCT_PATH] = CLOSED_RECEIVING_PRODUCT_SHA256
    return effective, refs


def baseline_before_receiving_root():
    # Original protected history remains authoritative, even after squash deletes PR refs.
    original, references = immutable_baseline()
    delta = pinned_working_proof(DELTA_PATH, DELTA_SHA256)
    require(isinstance(delta, dict) and set(delta) == {'schema_version', 'scope',
        'baseline_source_sha', 'baseline_source_map_sha256',
        'effective_source_map_sha256', 'changes', 'proofs'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
        and delta['scope'] == 'EXACT_SOURCE_DELTA_NOT_DEPLOYMENT_AUTHORIZATION'
        and delta['baseline_source_sha'] == SUPPLYING_SHA
        and delta['baseline_source_map_sha256'] == source_map_digest(original))
    changes = delta['changes']
    require(isinstance(changes, dict) and set(changes) == DELTA_SOURCES | DELTA_ADDITIONS)
    effective = dict(original)
    for name, change in changes.items():
        safe_path(name)
        require(isinstance(change, dict) and set(change) == {'before', 'after'}
            and ((name in DELTA_ADDITIONS and name not in original and change['before'] is None)
                 or (name in DELTA_SOURCES and change['before'] == original[name]))
            and change['after'] != change['before']
            and isinstance(change['after'], str) and len(change['after']) == 64
            and all(c in '0123456789abcdef' for c in change['after']))
        effective[name] = change['after']
    require(delta['effective_source_map_sha256'] == source_map_digest(effective)
        == SOURCE_PROVENANCE['effective_source_map_sha256'])
    require(delta['proofs'] == {key: {'path': record[0], 'sha256': record[1]}
        for key, record in zip(('shared', 'root', 'module'), DELTA_PROOFS)})
    fresh = []
    for name, pin, field, count, scope in DELTA_PROOFS:
        proof = pinned_working_proof(name, pin)
        require(proof['scope'] == scope and isinstance(proof[field], dict)
            and len(proof[field]) == count)
        fresh.append(proof[field])
        references[name] = pin
    old_root = decode(blob(PROOFS[2][0]))[PROOFS[2][2]]
    installed = lambda values: {key: value for key, value in values.items()
                              if key.startswith('node_modules/')}
    expected_installed = dict(installed(old_root))
    # Explicit reviewed v4 add/remove/change paths; immutable original32 remain checked.
    require(set(INSTALLED_DEPENDENCY_DELTA) == {'node_modules/@noble/hashes/esm/legacy.js', 'node_modules/@peculiar/utils/build/encoding/base64.js', 'node_modules/@peculiar/utils/build/legacy/convert.js', 'node_modules/asn1js/build/index.js', 'node_modules/bytestreamjs/build/bit.js', 'node_modules/@noble/hashes/esm/utils.js', 'node_modules/@peculiar/utils/build/bytes.js', 'node_modules/pkijs/build/index.js', 'node_modules/bytestreamjs/build/index.js', 'node_modules/@noble/hashes/esm/_md.js', 'node_modules/@peculiar/utils/build/converters/registry.js', 'node_modules/@peculiar/utils/build/integer/uint.js', 'node_modules/bytestreamjs/build/mjs/bit.js', 'node_modules/@noble/hashes/utils.js', 'node_modules/@peculiar/utils/build/bytes/equal.js', 'node_modules/bytestreamjs/build/mjs/index.js', 'node_modules/bytestreamjs/build/bit_stream.js', 'node_modules/@noble/hashes/_u64.js', 'node_modules/@peculiar/utils/build/integer/int.js', 'node_modules/@peculiar/utils/build/encoding/base64url.js', 'node_modules/pkijs/build/index.es.js', 'node_modules/bytestreamjs/build/byte_stream.js', 'node_modules/@peculiar/utils/build/legacy/buffer-source-converter.js', 'node_modules/@noble/hashes/esm/sha2.js', 'node_modules/bytestreamjs/build/mjs/bit_stream.js', 'node_modules/bytestreamjs/build/mjs/byte_stream.js', 'node_modules/bytestreamjs/build/mjs/helpers.js', 'node_modules/@peculiar/utils/build/encoding/utf8.js', 'node_modules/asn1js/build/index.es.js', 'node_modules/@peculiar/utils/build/index.js', 'node_modules/@noble/hashes/sha2.js', 'node_modules/@peculiar/utils/build/bytes/concat.js', 'node_modules/@peculiar/utils/build/converters/defaults.js', 'node_modules/@peculiar/utils/build/encoding/utf16.js', 'node_modules/@noble/hashes/_md.js', 'node_modules/@peculiar/utils/build/pem/pem.js', 'node_modules/bytestreamjs/build/mjs/seq_stream.js', 'node_modules/bytestreamjs/build/seq_bit_stream.js', 'node_modules/pvutils/build/utils.es.js', 'node_modules/@peculiar/utils/build/bytes/sequence.js', 'node_modules/@noble/hashes/esm/_u64.js', 'node_modules/bytestreamjs/build/seq_stream.js', 'node_modules/@noble/hashes/esm/crypto.js', 'node_modules/@peculiar/utils/build/bytes/buffer-source.js', 'node_modules/bytestreamjs/build/mjs/seq_bit_stream.js', 'node_modules/@noble/hashes/legacy.js', 'node_modules/bytestreamjs/build/helpers.js', 'node_modules/@noble/hashes/esm/sha1.js', 'node_modules/@peculiar/utils/build/encoding/binary.js', 'node_modules/pvtsutils/build/index.js', 'node_modules/@peculiar/utils/build/encoding/hex.js', 'node_modules/@peculiar/utils/build/converters/convert.js', 'node_modules/@peculiar/utils/build/legacy/functions.js', 'node_modules/@peculiar/utils/build/_virtual/_rolldown/runtime.js'})
    for name, change in INSTALLED_DEPENDENCY_DELTA.items():
        require(set(change) == {'before', 'after'}
            and expected_installed.get(name) == change['before']
            and (name in expected_installed) == (change['before'] is not None)
            and change['before'] != change['after'])
        for value in change.values():
            require(value is None or isinstance(value, str) and len(value) == 64
                and all(c in '0123456789abcdef' for c in value))
        if change['after'] is None:
            require(name in expected_installed)
            del expected_installed[name]
        else:
            expected_installed[name] = change['after']
    require(installed(fresh[1]) == expected_installed)
    require(merge_sources(fresh[0], fresh[2], fresh[1], with_closed_issuer=True) == effective)
    # Version-label updates retain the unchanged license texts, with exact supplier fences.
    require(set(REFERENCE_DELTA) == {'THIRD_PARTY_NOTICES.md', 'docs/rendezvous/THIRD_PARTY_LICENSES_V1.md'})
    for name, change in REFERENCE_DELTA.items():
        require(set(change) == {'before', 'after'} and references.get(name) == change['before']
            and change['before'] != change['after'] and isinstance(change['after'], str)
            and len(change['after']) == 64 and all(c in '0123456789abcdef' for c in change['after']))
        references[name] = change['after']
    references[DELTA_PATH] = DELTA_SHA256
    return qualification_workflow_delta(effective, references)


def baseline_before_ci_retention():
    return closed_receiving_root_delta(*baseline_before_receiving_root())


RETENTION_DELTA_PATH = 'docs/rendezvous/active-ci-retention-source-delta-v1.json'
RETENTION_DELTA_SHA256 = 'a474ec1ca6579b0892348be55c06ab0122105615d379f7727357b4a401ce56db'
RETENTION_SOURCE_MAP_SHA256 = '7afaaefbee37a68f003badc1a2426fd9e02fe90ff3fe4a7e4ddff2198e035bfa'
RETENTION_SOURCES = frozenset(('.github/workflows/ci-cd.yml', 'scripts/cleanup_workflow_runs.py', 'scripts/test_cleanup_workflow_runs.py'))
SOURCE_PROVENANCE.update(active_ci_retention_delta_sha256=RETENTION_DELTA_SHA256,
                         active_ci_retention_source_map_sha256=RETENTION_SOURCE_MAP_SHA256)


def baseline_before_native_category():
    sources, refs = baseline_before_ci_retention()
    delta = pinned_working_proof(RETENTION_DELTA_PATH, RETENTION_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source',
            'baseline_source_map_sha256', 'effective_source_map_sha256',
            'changes', 'public_activation_allowed'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ACTIVE_CI_RETENTION_SOURCE_ONLY_NOT_RUNTIME'
            and delta['base_source'] == 'b28a32e8fe80d612009c35a82961dba9c993e986'
            and delta['public_activation_allowed'] is False)
    require(delta['baseline_source_map_sha256'] == source_map_digest(sources)
            and set(delta['changes']) == RETENTION_SOURCES)
    effective = dict(sources)
    for name, change in delta['changes'].items():
        require(set(change) == {'before', 'after'} and change['before'] == sources.get(name)
                and change['before'] != change['after'] and isinstance(change['after'], str)
                and len(change['after']) == 64 and all(c in '0123456789abcdef' for c in change['after']))
        effective[name] = change['after']
    require(delta['effective_source_map_sha256'] == source_map_digest(effective)
            == RETENTION_SOURCE_MAP_SHA256)
    references = dict(refs)
    references[RETENTION_DELTA_PATH] = RETENTION_DELTA_SHA256
    return effective, references


CATEGORY_DELTA_PATH = 'docs/rendezvous/native-first-category-source-delta-v1.json'
CATEGORY_DELTA_SHA256 = '6c0a6e47f00057881fd4ecdab64c626c91a583617fe5ae6376c62cafbf06960e'
CATEGORY_SOURCE_MAP_SHA256 = '04dfade9e9e2573c27b1640f14a309a1f9f6feee0ea69d97f5b95c27713b6096'
CATEGORY_SOURCES = frozenset(('coordinator/host-app-wake-receiving/guard-schema.ts', 'coordinator/host-app-wake-receiving/native-apple-evidence.mjs', 'coordinator/host-app-wake-receiving/native-attestation.ts', 'coordinator/host-app-wake-receiving/native-policy.ts', 'coordinator/host-app-wake-receiving/native-state.ts'))
SOURCE_PROVENANCE.update(native_first_category_delta_sha256=CATEGORY_DELTA_SHA256,
                         native_first_category_source_map_sha256=CATEGORY_SOURCE_MAP_SHA256)


def baseline_before_private_mount():
    sources, refs = baseline_before_native_category()
    delta = pinned_working_proof(CATEGORY_DELTA_PATH, CATEGORY_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'public_activation_allowed'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_PRIVATE_FIRST_CATEGORY_SOURCE_NOT_ACTIVATION'
            and delta['base_source'] == '41549dadff8efb2da5fa0ab23ff7abeff86e19df'
            and delta['public_activation_allowed'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources)
            and set(delta['changes']) == CATEGORY_SOURCES)
    effective = dict(sources)
    for name, change in delta['changes'].items():
        require(set(change) == {'before', 'after'} and change['before'] == sources[name]
                and change['after'] != change['before'] and isinstance(change['after'], str)
                and len(change['after']) == 64 and all(c in '0123456789abcdef' for c in change['after']))
        effective[name] = change['after']
    require(delta['effective_source_map_sha256'] == source_map_digest(effective)
            == CATEGORY_SOURCE_MAP_SHA256)
    refs = dict(refs)
    refs[CATEGORY_DELTA_PATH] = CATEGORY_DELTA_SHA256
    return effective, refs


MOUNT_DELTA_PATH = 'docs/rendezvous/private-receiving-mount-source-delta-v1.json'
MOUNT_DELTA_SHA256 = '8d4c6f7343c37bea54ac53709dd49d1c01e28a2d2ebe19a0102448cc7fccc960'
MOUNT_SOURCE_MAP_SHA256 = 'b734d7cdb32ef1785d40f3be6c2b6779b5203adf909c8fb4de48c78e12ac7b43'
MOUNT_SOURCES = frozenset(('coordinator/host-app-wake-receiving/operator-auth.ts', 'coordinator/host-app-wake-receiving/service.ts', 'scripts/qualify_rendezvous_product_build.mjs', 'src/host-wake-receiving/dispatch.ts'))
SOURCE_PROVENANCE.update(private_receiving_mount_delta_sha256=MOUNT_DELTA_SHA256,
                         private_receiving_mount_source_map_sha256=MOUNT_SOURCE_MAP_SHA256)


def baseline_before_dependency_refresh():
    sources, refs = baseline_before_private_mount()
    delta = pinned_working_proof(MOUNT_DELTA_PATH, MOUNT_DELTA_SHA256)
    require(set(delta) == {'schema_version','scope','base_source','baseline_source_map_sha256',
            'effective_source_map_sha256','changes','private_http_mount_selected','production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_PRIVATE_RECEIVING_MOUNT_NOT_EFFECT_AUTHORIZATION'
            and delta['base_source'] == '067a214b8f59524481ec1309d07cfa8270abb20f'
            and delta['private_http_mount_selected'] is True and delta['production_effect_authorized'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources)
            and set(delta['changes']) == MOUNT_SOURCES)
    effective = dict(sources)
    for name, change in delta['changes'].items():
        require(set(change) == {'before','after'} and change['before'] == sources[name]
                and change['after'] != change['before'] and isinstance(change['after'], str)
                and len(change['after']) == 64 and all(c in '0123456789abcdef' for c in change['after']))
        effective[name] = change['after']
    require(delta['effective_source_map_sha256'] == source_map_digest(effective) == MOUNT_SOURCE_MAP_SHA256)
    refs = dict(refs)
    refs[MOUNT_DELTA_PATH] = MOUNT_DELTA_SHA256
    return effective, refs



DEPENDENCY_DELTA_PATH = 'docs/rendezvous/pkijs-wrangler-dependency-refresh-source-delta-v1.json'
DEPENDENCY_DELTA_SHA256 = 'd72223211a34f4556515499ffa4ea6e77ba931cba5b6febf9121d3748f6aeca2'
DEPENDENCY_SOURCE_MAP_SHA256 = '272aeb7fb48586102d9e5dc6bab70724857539a022e7b2446c4e24ac9e40c1db'
DEPENDENCY_SOURCES = frozenset(('package-lock.json', 'package.json', 'qualification/rendezvous/run_challenge_budget_workerd.mjs', 'qualification/rendezvous/run_shared_key_workerd.mjs', 'rendezvous-build-inputs.json', 'scripts/qualify_rendezvous_product_build.mjs'))
DEPENDENCY_ADDITIONS = frozenset(('qualification/rendezvous/compatible-runtime-dependency-provenance-v4.json',))
DEPENDENCY_REFERENCE_CHANGES = frozenset(('THIRD_PARTY_NOTICES.md', 'docs/rendezvous/THIRD_PARTY_LICENSES_V1.md'))
DEPENDENCY_REFERENCE_ADDITIONS = frozenset(('coordinator/host-app-wake-receiving/runtime/source-inputs.json', 'coordinator/host-app-wake/source-manifest.json', 'coordinator/installation-principal/source-manifest.json', 'coordinator/principal-possession/source-manifest.json', 'coordinator/rich-delivery/source-manifest.json', 'coordinator/rich-session/source-manifest.json', 'coordinator/worker-do/source-manifest.json'))
DEPENDENCY_INSTALLED_CHANGE = {'node_modules/pkijs/build/index.js': {'before': '81323b7ffbe635d9fbfeef6cb6db6166c8c1a9ff6e4b1158a4c09515ab8c1685', 'after': 'fcd402426e202ea647e51e0a1150cee1e66e41e1e18c2e7ef8cea013c92488c4'}}
SOURCE_PROVENANCE.update(dependency_refresh_delta_sha256=DEPENDENCY_DELTA_SHA256,
                         dependency_refresh_source_map_sha256=DEPENDENCY_SOURCE_MAP_SHA256)


def baseline_before_watch_topic():
    sources, refs = baseline_before_dependency_refresh()
    delta = pinned_working_proof(DEPENDENCY_DELTA_PATH, DEPENDENCY_DELTA_SHA256)
    require(set(delta) == {'schema_version','scope','base_source','baseline_source_map_sha256',
            'effective_source_map_sha256','source_changes','source_additions','reference_changes',
            'reference_additions','installed_changes','public_activation_allowed','production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_PKIJS_WRANGLER_DEPENDENCY_REFRESH_NOT_ACTIVATION'
            and delta['base_source'] == 'f156c3049a6320bc16d084b4b17b526090ccb7a7'
            and delta['public_activation_allowed'] is False and delta['production_effect_authorized'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources)
            and set(delta['source_changes']) == DEPENDENCY_SOURCES
            and set(delta['source_additions']) == DEPENDENCY_ADDITIONS
            and set(delta['reference_changes']) == DEPENDENCY_REFERENCE_CHANGES
            and set(delta['reference_additions']) == DEPENDENCY_REFERENCE_ADDITIONS
            and delta['installed_changes'] == DEPENDENCY_INSTALLED_CHANGE)
    valid_hash = lambda h: isinstance(h, str) and len(h) == 64 and all(c in '0123456789abcdef' for c in h)
    effective, refs = dict(sources), dict(refs)
    for name, change in delta['source_changes'].items():
        require(set(change) == {'before','after'} and change['before'] == sources[name]
                and change['after'] != change['before'] and valid_hash(change['after']))
        effective[name] = change['after']
    for name, pin in delta['source_additions'].items():
        require(name not in effective and valid_hash(pin))
        effective[name] = pin
    require(source_map_digest(effective) == delta['effective_source_map_sha256'] == DEPENDENCY_SOURCE_MAP_SHA256)
    for name, change in delta['reference_changes'].items():
        require(set(change) == {'before','after'} and change['before'] == refs[name]
                and change['after'] != change['before'] and valid_hash(change['after']))
        refs[name] = change['after']
    for name, pin in delta['reference_additions'].items():
        require(name not in refs and valid_hash(pin))
        refs[name] = pin
    previous = pinned_working_proof(CLOSED_RECEIVING_PRODUCT_PATH, CLOSED_RECEIVING_PRODUCT_SHA256)
    installed = {k: h for k, h in previous['source_hashes'].items() if k.startswith('node_modules/')}
    for name, change in DEPENDENCY_INSTALLED_CHANGE.items():
        require(installed[name] == change['before'] and valid_hash(change['after']))
        installed[name] = change['after']
    provenance = pinned_working_proof('qualification/rendezvous/compatible-runtime-dependency-provenance-v4.json', effective['qualification/rendezvous/compatible-runtime-dependency-provenance-v4.json'])
    require(provenance['installed_inputs_sha256'] == installed and len(installed) == 50
            and provenance['installed_changes'] == DEPENDENCY_INSTALLED_CHANGE
            and provenance['unchanged_installed_inputs'] == 49
            and provenance['real_native_or_production_effect'] is False)
    refs[DEPENDENCY_DELTA_PATH] = DEPENDENCY_DELTA_SHA256
    return effective, refs


WATCH_DELTA_PATH = 'docs/rendezvous/watch-topic-source-delta-v1.json'
WATCH_DELTA_SHA256 = 'ea503efa3a57c86df670cfe2ab4ca5d02cee1d44e9ffef1446f06b6f177a85af'
WATCH_SOURCE_MAP_SHA256 = 'e2d62207b25cb2435be51dfcbe5a4ef8a7254b8e4e920b6451ae944b060fec85'
WATCH_SOURCES = frozenset(('wrangler.jsonc', 'rendezvous-build-inputs.json'))
WATCH_REFERENCES = frozenset(('wrangler.jsonc', 'coordinator/host-app-wake/source-manifest.json', 'coordinator/installation-principal/source-manifest.json', 'coordinator/principal-possession/source-manifest.json', 'coordinator/rich-session/source-manifest.json'))
SOURCE_PROVENANCE.update(watch_topic_delta_sha256=WATCH_DELTA_SHA256,
                         watch_topic_source_map_sha256=WATCH_SOURCE_MAP_SHA256)


def baseline_before_watch_registration_receipt():
    sources, refs = baseline_before_watch_topic()
    delta = pinned_working_proof(WATCH_DELTA_PATH, WATCH_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source',
            'baseline_source_map_sha256', 'effective_source_map_sha256',
            'source_changes', 'reference_changes', 'public_activation_allowed',
            'production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_WATCH_TOPIC_ALIGNMENT_NOT_ACTIVATION'
            and delta['base_source'] == '7ac9ad160e1a8b0109262ea61d79c00bc94d659a'
            and delta['public_activation_allowed'] is False
            and delta['production_effect_authorized'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources)
            and set(delta['source_changes']) == WATCH_SOURCES
            and set(delta['reference_changes']) == WATCH_REFERENCES)
    effective, references = dict(sources), dict(refs)
    for changes, original, result in ((delta['source_changes'], sources, effective),
                                      (delta['reference_changes'], refs, references)):
        for name, change in changes.items():
            require(set(change) == {'before', 'after'}
                    and change['before'] == original[name]
                    and change['after'] != change['before']
                    and isinstance(change['after'], str) and len(change['after']) == 64
                    and all(c in '0123456789abcdef' for c in change['after']))
            result[name] = change['after']
    require(source_map_digest(effective) == delta['effective_source_map_sha256']
            == WATCH_SOURCE_MAP_SHA256)
    require(delta['reference_changes']['wrangler.jsonc'] == delta['source_changes']['wrangler.jsonc'])
    references[WATCH_DELTA_PATH] = WATCH_DELTA_SHA256
    return effective, references


RECEIPT_DELTA_PATH = 'docs/rendezvous/watch-registration-receipt-source-delta-v1.json'
RECEIPT_DELTA_SHA256 = '77dc038adb870e61263e2fafba22994815dc5c191fd00ae94dd8719c6b3ff13c'
RECEIPT_SOURCE_MAP_SHA256 = 'f4e44f5a4221a0dbf4f1042fafb8c5c4ce8c927a6317da09b43e35c85010a938'
RECEIPT_SOURCES = frozenset(('src/repositories/registrations.ts',))
RECEIPT_REFERENCES = frozenset(('coordinator/host-app-wake-receiving/runtime/source-inputs.json',))
SOURCE_PROVENANCE.update(watch_registration_receipt_delta_sha256=RECEIPT_DELTA_SHA256,
                         watch_registration_receipt_source_map_sha256=RECEIPT_SOURCE_MAP_SHA256)


def baseline_before_release_retention():
    sources, refs = baseline_before_watch_registration_receipt()
    delta = pinned_working_proof(RECEIPT_DELTA_PATH, RECEIPT_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source',
            'baseline_source_map_sha256', 'effective_source_map_sha256',
            'source_changes', 'reference_changes', 'public_activation_allowed',
            'production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_WATCH_REGISTRATION_RECEIPT_NOT_ACTIVATION'
            and delta['base_source'] == '176d71afe111a70028fef0d7ed2c28f41f66aaab'
            and delta['public_activation_allowed'] is False
            and delta['production_effect_authorized'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources)
            and set(delta['source_changes']) == RECEIPT_SOURCES
            and set(delta['reference_changes']) == RECEIPT_REFERENCES)
    for changes, current in ((delta['source_changes'], sources), (delta['reference_changes'], refs)):
        for name, change in changes.items():
            require(set(change) == {'before', 'after'} and change['before'] == current[name]
                    and change['after'] != change['before']
                    and isinstance(change['after'], str) and len(change['after']) == 64
                    and all(c in '0123456789abcdef' for c in change['after']))
            current[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256'] == RECEIPT_SOURCE_MAP_SHA256)
    refs[RECEIPT_DELTA_PATH] = RECEIPT_DELTA_SHA256
    return sources, refs


RELEASE_RETENTION_DELTA_PATH = 'docs/rendezvous/release-ci-retention-source-delta-v1.json'
RELEASE_RETENTION_DELTA_SHA256 = 'e57853f7ca1a0e7cab741fc6adbf2784bd86779605e9882a32098691345f2e0b'
RELEASE_RETENTION_SOURCE_MAP_SHA256 = '95ed9d508a33a905d807bc422c525a3b8a6fc5ee3920e8e0020f174c6a23cfc5'
RELEASE_RETENTION_SOURCES = frozenset(('.github/workflows/ci-cd.yml',))
SOURCE_PROVENANCE.update(release_ci_retention_delta_sha256=RELEASE_RETENTION_DELTA_SHA256,
                         release_ci_retention_source_map_sha256=RELEASE_RETENTION_SOURCE_MAP_SHA256)


def baseline_before_closed_production_bindings():
    sources, refs = baseline_before_release_retention()
    delta = pinned_working_proof(RELEASE_RETENTION_DELTA_PATH, RELEASE_RETENTION_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source',
            'baseline_source_map_sha256', 'effective_source_map_sha256',
            'changes', 'public_activation_allowed'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_RELEASE_CI_RETENTION_SOURCE_ONLY_NOT_RUNTIME'
            and delta['base_source'] == '664f68f9d7798188513c8b59aa46424a158c4630'
            and delta['public_activation_allowed'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources)
            and set(delta['changes']) == RELEASE_RETENTION_SOURCES)
    for name, change in delta['changes'].items():
        require(set(change) == {'before', 'after'} and change['before'] == sources[name]
                and change['after'] != change['before']
                and isinstance(change['after'], str) and len(change['after']) == 64
                and all(c in '0123456789abcdef' for c in change['after']))
        sources[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256']
            == RELEASE_RETENTION_SOURCE_MAP_SHA256)
    refs[RELEASE_RETENTION_DELTA_PATH] = RELEASE_RETENTION_DELTA_SHA256
    return sources, refs


CLOSED_PRODUCTION_BINDINGS_DELTA_PATH = 'docs/rendezvous/closed-production-bindings-source-delta-v1.json'
CLOSED_PRODUCTION_BINDINGS_DELTA_SHA256 = 'd08c9ebdde24f4e14e9004c96ca17f43663adac0b58e4ed69fb7d5c9c25eca0d'
CLOSED_PRODUCTION_BINDINGS_SOURCE_MAP_SHA256 = '2ea924a5e904eb1e675f328be9a24ed5453cd62c2b040b7a5f90a31a3f10b950'
CLOSED_PRODUCTION_BINDINGS_SOURCES = frozenset(('wrangler.jsonc', 'rendezvous-build-inputs.json'))
SOURCE_PROVENANCE.update(closed_production_bindings_delta_sha256=CLOSED_PRODUCTION_BINDINGS_DELTA_SHA256,
                         closed_production_bindings_source_map_sha256=CLOSED_PRODUCTION_BINDINGS_SOURCE_MAP_SHA256)


def baseline_before_toolchain_refresh():
    sources, refs = baseline_before_closed_production_bindings()
    delta = pinned_working_proof(CLOSED_PRODUCTION_BINDINGS_DELTA_PATH,
                                 CLOSED_PRODUCTION_BINDINGS_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'public_activation_allowed',
                           'production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_CLOSED_PRODUCTION_BINDINGS_SOURCE_ONLY'
            and delta['base_source'] == 'd0827f5f84d765d87f6d29f61add7a4d9570c9e2'
            and delta['public_activation_allowed'] is False
            and delta['production_effect_authorized'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources)
            and set(delta['changes']) == CLOSED_PRODUCTION_BINDINGS_SOURCES)
    for name, change in delta['changes'].items():
        require(set(change) == {'before', 'after'} and change['before'] == sources[name]
                and isinstance(change['after'], str) and len(change['after']) == 64
                and change['after'] != change['before'])
        sources[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256']
            == CLOSED_PRODUCTION_BINDINGS_SOURCE_MAP_SHA256)
    refs['wrangler.jsonc'] = sources['wrangler.jsonc']
    refs[CLOSED_PRODUCTION_BINDINGS_DELTA_PATH] = CLOSED_PRODUCTION_BINDINGS_DELTA_SHA256
    return sources, refs


TOOLCHAIN_REFRESH_DELTA_PATH = 'docs/rendezvous/toolchain-development-dependency-refresh-v1.json'
TOOLCHAIN_REFRESH_DELTA_SHA256 = 'be5be570e953b72f87707d9feea4d6747fdfc2d3dca50cae3ca626953dc92142'
TOOLCHAIN_REFRESH_SOURCE_MAP_SHA256 = '2205d9fcf236b9e179b376cad0a1739725bdcdb09bd1721366508f5ed411056b'
TOOLCHAIN_REFRESH_SOURCES = frozenset(('package-lock.json', 'package.json', 'scripts/qualify_rendezvous_product_build.mjs'))
TOOLCHAIN_REFRESH_REFERENCES = frozenset(('coordinator/host-app-wake-receiving/runtime/source-inputs.json', 'coordinator/host-app-wake/source-manifest.json', 'coordinator/installation-principal/source-manifest.json', 'coordinator/principal-possession/source-manifest.json', 'coordinator/rich-delivery/source-manifest.json', 'coordinator/rich-session/source-manifest.json', 'coordinator/worker-do/source-manifest.json'))
TOOLCHAIN_REFRESH_ADDITIONS = frozenset(('coordinator/installation-registry/source-manifest.json', 'qualification/watch-moment/source-manifest.json', 'qualification/rendezvous/compatible-runtime-dependency-provenance-v5.json'))
SOURCE_PROVENANCE.update(toolchain_refresh_delta_sha256=TOOLCHAIN_REFRESH_DELTA_SHA256,
                         toolchain_refresh_source_map_sha256=TOOLCHAIN_REFRESH_SOURCE_MAP_SHA256)


def baseline_before_api_maintenance():
    sources, refs = baseline_before_toolchain_refresh()
    delta = pinned_working_proof(TOOLCHAIN_REFRESH_DELTA_PATH, TOOLCHAIN_REFRESH_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes',
                           'reference_additions', 'public_activation_allowed'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_TOOLCHAIN_AND_DEVELOPMENT_DEPENDENCY_REFRESH_NOT_ACTIVATION'
            and delta['base_source'] == '1b75d268d9023740c10f89616761232c9e3b9357'
            and delta['public_activation_allowed'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources)
            and set(delta['changes']) == TOOLCHAIN_REFRESH_SOURCES
            and set(delta['reference_changes']) == TOOLCHAIN_REFRESH_REFERENCES
            and set(delta['reference_additions']) == TOOLCHAIN_REFRESH_ADDITIONS)
    valid_hash = lambda h: isinstance(h, str) and len(h) == 64 and all(c in '0123456789abcdef' for c in h)
    for mapping, changes in ((sources, delta['changes']), (refs, delta['reference_changes'])):
        for name, change in changes.items():
            require(set(change) == {'before', 'after'} and change['before'] == mapping[name]
                    and change['before'] != change['after'] and valid_hash(change['after']))
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256']
            == TOOLCHAIN_REFRESH_SOURCE_MAP_SHA256)
    for name, digest in delta['reference_additions'].items():
        require(name not in refs and valid_hash(digest))
        refs[name] = digest
    old_path = 'qualification/rendezvous/compatible-runtime-dependency-provenance-v4.json'
    new_path = 'qualification/rendezvous/compatible-runtime-dependency-provenance-v5.json'
    previous = pinned_working_proof(old_path, sources[old_path])
    current = pinned_working_proof(new_path, refs[new_path])
    require(current['previous_provenance_sha256'] == sources[old_path]
            and current['previous_lock_sha256'] == previous['dependency_lock_sha256']
            and current['dependency_lock_sha256'] == sources['package-lock.json']
            and current['installed_inputs_sha256'] == previous['installed_inputs_sha256']
            and current['installed_changes'] == {} and current['unchanged_installed_inputs'] == 50
            and current['real_native_or_production_effect'] is False)
    refs[TOOLCHAIN_REFRESH_DELTA_PATH] = TOOLCHAIN_REFRESH_DELTA_SHA256
    return sources, refs


API_MAINTENANCE_DELTA_PATH = 'docs/rendezvous/api-maintenance-source-delta-v1.json'
API_MAINTENANCE_DELTA_SHA256 = 'cd9128297a6aa9332e71bf3c2a3ce25dcd7cd4499cb68d79dd5d3905f63dc0be'
API_MAINTENANCE_SOURCE_MAP_SHA256 = 'dee84f1d4f8208c3d1e5444a6cbe7c89f6df707413e6c325d01d550cf1aa0387'
API_MAINTENANCE_SOURCES = frozenset((
    'src/auth.ts', 'src/handlers/install.ts', 'src/messages.ts',
    'src/repositories/installTokens.ts', 'src/repositories/registrations.ts',
))
SOURCE_PROVENANCE.update(api_maintenance_delta_sha256=API_MAINTENANCE_DELTA_SHA256,
                         api_maintenance_source_map_sha256=API_MAINTENANCE_SOURCE_MAP_SHA256)


def baseline_before_stable_release():
    sources, refs = baseline_before_api_maintenance()
    delta = pinned_working_proof(API_MAINTENANCE_DELTA_PATH, API_MAINTENANCE_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes',
                           'public_activation_allowed'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_API_MAINTENANCE_SOURCE_ONLY_NOT_ACTIVATION'
            and delta['base_source'] == '663318ad6405d41de88ff7495113cbdc63e077ca'
            and delta['public_activation_allowed'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources)
            and set(delta['changes']) == API_MAINTENANCE_SOURCES)
    for name, change in delta['changes'].items():
        require(set(change) == {'before', 'after'} and change['before'] == sources[name]
                and change['after'] != change['before']
                and isinstance(change['after'], str) and len(change['after']) == 64
                and all(c in '0123456789abcdef' for c in change['after']))
        sources[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256']
            == API_MAINTENANCE_SOURCE_MAP_SHA256)
    require(set(delta['reference_changes']) == {'coordinator/host-app-wake-receiving/runtime/source-inputs.json',
                                                    'qualification/watch-moment/source-manifest.json'})
    for name, change in delta['reference_changes'].items():
        require(set(change) == {'before', 'after'} and change['before'] == refs[name]
                and change['before'] != change['after']
                and isinstance(change['after'], str) and len(change['after']) == 64
                and all(c in '0123456789abcdef' for c in change['after']))
        refs[name] = change['after']
    refs[API_MAINTENANCE_DELTA_PATH] = API_MAINTENANCE_DELTA_SHA256
    return sources, refs


STABLE_RELEASE_DELTA_PATH = 'docs/rendezvous/stable-api-release-source-delta-v1.json'
STABLE_RELEASE_DELTA_SHA256 = 'accd67d7b485632be51264120fe63cb2c8fd889e26ca1be77ad45bcdd5140d41'
STABLE_RELEASE_SOURCE_MAP_SHA256 = '6bd122979c515ed8baca9f9404f2599da49e96512d7178f3fe9f9eaa5df72e70'
STABLE_RELEASE_SOURCES = frozenset(('package.json', 'package-lock.json', 'src/releaseMetadata.ts', 'scripts/qualify_rendezvous_product_build.mjs'))
STABLE_RELEASE_REFERENCES = frozenset(('coordinator/host-app-wake-receiving/runtime/source-inputs.json', 'coordinator/installation-principal/source-manifest.json', 'coordinator/host-app-wake/source-manifest.json', 'coordinator/principal-possession/source-manifest.json', 'coordinator/rich-delivery/source-manifest.json', 'coordinator/rich-session/source-manifest.json', 'coordinator/worker-do/source-manifest.json', 'coordinator/installation-registry/source-manifest.json', 'qualification/watch-moment/source-manifest.json'))
SOURCE_PROVENANCE.update(stable_release_delta_sha256=STABLE_RELEASE_DELTA_SHA256,
                         stable_release_source_map_sha256=STABLE_RELEASE_SOURCE_MAP_SHA256)


def baseline_before_push_erasure():
    sources, refs = baseline_before_stable_release()
    delta = pinned_working_proof(STABLE_RELEASE_DELTA_PATH, STABLE_RELEASE_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes',
                           'public_activation_allowed'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_STABLE_API_RELEASE_METADATA_NOT_ACTIVATION'
            and delta['base_source'] == 'a52e3d31664b3ad6d7921d22779d5716fb636ed2'
            and delta['public_activation_allowed'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources)
            and set(delta['changes']) == STABLE_RELEASE_SOURCES)
    for name, change in delta['changes'].items():
        require(set(change) == {'before', 'after'} and change['before'] == sources[name]
                and change['after'] != change['before']
                and isinstance(change['after'], str) and len(change['after']) == 64
                and all(c in '0123456789abcdef' for c in change['after']))
        sources[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256']
            == STABLE_RELEASE_SOURCE_MAP_SHA256)
    require(set(delta['reference_changes']) == STABLE_RELEASE_REFERENCES)
    for name, change in delta['reference_changes'].items():
        require(set(change) == {'before', 'after'} and change['before'] == refs[name]
                and change['before'] != change['after']
                and isinstance(change['after'], str) and len(change['after']) == 64
                and all(c in '0123456789abcdef' for c in change['after']))
        refs[name] = change['after']
    refs[STABLE_RELEASE_DELTA_PATH] = STABLE_RELEASE_DELTA_SHA256
    return sources, refs


PUSH_ERASURE_DELTA_PATH = 'docs/rendezvous/push-erasure-source-delta-v1.json'
PUSH_ERASURE_DELTA_SHA256 = '61f5b3cb80baf70921ea0e1397d4b6cfb4f5f0065f2aea8e1e3cd9a1f017fcf9'
PUSH_ERASURE_SOURCE_MAP_SHA256 = '95313d7f7afd6165ff590bc51759d049f478f8a3c1e982b3442104bde93b4002'
PUSH_ERASURE_SOURCES = frozenset(('rendezvous-build-inputs.json', 'src/index.ts', 'src/messages.ts',
    'src/repositories/auditEvents.ts', 'src/repositories/registrations.ts',
    'src/services/pushDelivery.ts', 'src/validation.ts', 'wrangler.jsonc'))
PUSH_ERASURE_REFERENCES = frozenset(('coordinator/host-app-wake-receiving/runtime/source-inputs.json',
    'qualification/watch-moment/source-manifest.json', 'wrangler.jsonc'))
PUSH_ERASURE_ADDITIONS = frozenset(('migrations/0013_push_registration_erasure.sql',))
SOURCE_PROVENANCE.update(push_erasure_delta_sha256=PUSH_ERASURE_DELTA_SHA256,
                         push_erasure_source_map_sha256=PUSH_ERASURE_SOURCE_MAP_SHA256)


def baseline_before_production_d1_guard():
    sources, refs = baseline_before_push_erasure()
    delta = pinned_working_proof(PUSH_ERASURE_DELTA_PATH, PUSH_ERASURE_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes',
                           'reference_additions', 'public_activation_allowed'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_PUSH_ERASURE_SOURCE_NOT_RENDEZVOUS_ACTIVATION'
            and delta['base_source'] == '6fdac58addde449bd78c0fed05aaaa3319e7aead'
            and delta['public_activation_allowed'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources))
    for changes, allowed, mapping in ((delta['changes'], PUSH_ERASURE_SOURCES, sources),
                                      (delta['reference_changes'], PUSH_ERASURE_REFERENCES, refs)):
        require(set(changes) == allowed)
        for name, change in changes.items():
            require(set(change) == {'before', 'after'} and change['before'] == mapping[name]
                    and change['after'] != change['before']
                    and isinstance(change['after'], str) and len(change['after']) == 64
                    and all(c in '0123456789abcdef' for c in change['after']))
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256']
            == PUSH_ERASURE_SOURCE_MAP_SHA256)
    require(set(delta['reference_additions']) == PUSH_ERASURE_ADDITIONS
            and not PUSH_ERASURE_ADDITIONS.intersection(refs))
    refs.update(delta['reference_additions'])
    refs[PUSH_ERASURE_DELTA_PATH] = PUSH_ERASURE_DELTA_SHA256
    return sources, refs


PRODUCTION_D1_GUARD_PATH = 'docs/rendezvous/production-d1-migration-guard-delta-v1.json'
PRODUCTION_D1_GUARD_SHA256 = '3ecc560b779e3368d16826fe3d08383267d6eea78eb793c9423d007dc2edd877'
PRODUCTION_D1_GUARD_REFERENCE = '.github/workflows/deploy-api-worker.yml'
PRODUCTION_D1_GUARD_ADDITIONS = frozenset((
    '.github/workflows/reusable-workflow-guard.yml',
    'scripts/check_production_d1_migrations.py', 'scripts/test_production_d1_migrations.py'))
SOURCE_PROVENANCE['production_d1_guard_delta_sha256'] = PRODUCTION_D1_GUARD_SHA256


def baseline_before_repository_namespace():
    sources, refs = baseline_before_production_d1_guard()
    delta = pinned_working_proof(PRODUCTION_D1_GUARD_PATH, PRODUCTION_D1_GUARD_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'reference_changes',
                           'reference_additions', 'public_activation_allowed'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_PRODUCTION_D1_MIGRATION_GUARD_NOT_ACTIVATION'
            and delta['public_activation_allowed'] is False)
    require(set(delta['reference_changes']) == {PRODUCTION_D1_GUARD_REFERENCE})
    change = delta['reference_changes'][PRODUCTION_D1_GUARD_REFERENCE]
    require(set(change) == {'before', 'after'} and change['before'] == refs[PRODUCTION_D1_GUARD_REFERENCE]
            and change['after'] != change['before'])
    require(set(delta['reference_additions']) == PRODUCTION_D1_GUARD_ADDITIONS
            and not PRODUCTION_D1_GUARD_ADDITIONS.intersection(refs))
    refs[PRODUCTION_D1_GUARD_REFERENCE] = change['after']
    refs.update(delta['reference_additions'])
    refs[PRODUCTION_D1_GUARD_PATH] = PRODUCTION_D1_GUARD_SHA256
    return sources, refs



REPOSITORY_NAMESPACE_DELTA_PATH = 'docs/rendezvous/repository-namespace-release-delta-v1.json'
REPOSITORY_NAMESPACE_DELTA_SHA256 = '263cc35ff6096eee31ffbc84ef4c82813ddc182407fe26cbde5d3dca826d6504'
REPOSITORY_NAMESPACE_SMOKE_REFERENCE = '.github/workflows/api-worker-post-deployment-smoke.yml'
SOURCE_PROVENANCE['repository_namespace_delta_sha256'] = REPOSITORY_NAMESPACE_DELTA_SHA256


def baseline_before_shared_key_address():
    sources, refs = baseline_before_repository_namespace()
    delta = pinned_working_proof(REPOSITORY_NAMESPACE_DELTA_PATH, REPOSITORY_NAMESPACE_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'reference_changes',
                           'reference_additions', 'public_activation_allowed'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_RELEASE_REPOSITORY_NAMESPACE_DELTA_NOT_ACTIVATION'
            and delta['public_activation_allowed'] is False)
    require(set(delta['reference_changes']) == {PRODUCTION_D1_GUARD_REFERENCE})
    change = delta['reference_changes'][PRODUCTION_D1_GUARD_REFERENCE]
    require(set(change) == {'before', 'after'} and change['before'] == refs[PRODUCTION_D1_GUARD_REFERENCE]
            and change['after'] != change['before'])
    require(set(delta['reference_additions']) == {REPOSITORY_NAMESPACE_SMOKE_REFERENCE}
            and REPOSITORY_NAMESPACE_SMOKE_REFERENCE not in refs)
    refs[PRODUCTION_D1_GUARD_REFERENCE] = change['after']
    refs.update(delta['reference_additions'])
    refs[REPOSITORY_NAMESPACE_DELTA_PATH] = REPOSITORY_NAMESPACE_DELTA_SHA256
    return sources, refs


SHARED_KEY_ADDRESS_PATH = 'docs/rendezvous/shared-key-address-delta-v1.json'
SHARED_KEY_ADDRESS_SHA256 = '4b54f394d75cd2fde180c0abb0fff5faf06abd61060d8ec62fe678f7f37ee824'
SHARED_KEY_ADDRESS_SOURCE_MAP_SHA256 = 'b66af67e7cbd6b89c0bdd74473c615f068042b9baac6216706d71ac70bf797c5'
SHARED_KEY_ADDRESS_SOURCES = frozenset((
    'qualification/rendezvous/assertion-key-state.ts',
    'qualification/rendezvous/enrollment-key-state.ts',
    'qualification/rendezvous/key-routing.ts',
    'qualification/rendezvous/transaction-state.ts',
    'qualification/rendezvous/product-composition.check.ts'))
SHARED_KEY_ADDRESS_ADDITION = 'qualification/rendezvous/key-address.ts'
SOURCE_PROVENANCE.update(shared_key_address_delta_sha256=SHARED_KEY_ADDRESS_SHA256,
                         shared_key_address_source_map_sha256=SHARED_KEY_ADDRESS_SOURCE_MAP_SHA256)


def baseline_before_testflight_profile():
    sources, refs = baseline_before_shared_key_address()
    delta = pinned_working_proof(SHARED_KEY_ADDRESS_PATH, SHARED_KEY_ADDRESS_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'source_additions',
                           'public_activation_allowed'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_SHARED_KEY_ADDRESS_DERIVATION_NOT_ACTIVATION'
            and delta['public_activation_allowed'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources))
    require(set(delta['changes']) == SHARED_KEY_ADDRESS_SOURCES)
    for name, change in delta['changes'].items():
        require(set(change) == {'before', 'after'} and change['before'] == sources[name]
                and change['before'] != change['after'])
        sources[name] = change['after']
    require(set(delta['source_additions']) == {SHARED_KEY_ADDRESS_ADDITION}
            and SHARED_KEY_ADDRESS_ADDITION not in sources)
    sources.update(delta['source_additions'])
    require(source_map_digest(sources) == delta['effective_source_map_sha256']
            == SHARED_KEY_ADDRESS_SOURCE_MAP_SHA256)
    refs[SHARED_KEY_ADDRESS_PATH] = SHARED_KEY_ADDRESS_SHA256
    return sources, refs


TESTFLIGHT_PROFILE_PATH = 'docs/rendezvous/testflight-release-source-delta-v1.json'
TESTFLIGHT_PROFILE_SHA256 = 'c9970d27238b62fcce60a041dacfe0dcb4cc9ddc25d17ee28ace399729f98f80'
TESTFLIGHT_PROFILE_MAP_SHA256 = '89808747e3ca777c38c3c5ce127eaa8b3019925e3688ca4ebfbb88bb0aca801f'
TESTFLIGHT_PROFILE_SOURCES = frozenset((
    'qualification/rendezvous/app-attest-core-candidate.mjs',
    'qualification/rendezvous/assertion-key-state.check.mjs',
    'qualification/rendezvous/assertion-key-state.ts',
    'qualification/rendezvous/assertion-verifier.d.ts',
    'qualification/rendezvous/composed-http.ts',
    'qualification/rendezvous/enrollment-evidence-candidate.d.mts',
    'qualification/rendezvous/enrollment-evidence-candidate.mjs',
    'qualification/rendezvous/enrollment-key-state.ts',
    'qualification/rendezvous/key-routing.ts',
    'qualification/rendezvous/product-composition.check.ts',
    'qualification/rendezvous/receipt-cms-candidate.mjs',
    'qualification/rendezvous/receipt-key-store.ts',
    'qualification/rendezvous/run_challenge_budget_workerd.mjs',
    'qualification/rendezvous/run_composed_http_workerd.mjs',
    'qualification/rendezvous/run_index_workerd.mjs',
    'qualification/rendezvous/run_key_routing_workerd.mjs',
    'qualification/rendezvous/run_provider_unavailable_workerd.mjs',
    'qualification/rendezvous/run_registration_workerd.mjs',
    'qualification/rendezvous/run_request_admission_workerd.mjs',
    'qualification/rendezvous/run_retry_hint_workerd.mjs',
    'qualification/rendezvous/run_shared_key_workerd.mjs',
    'qualification/rendezvous/run_transaction_workerd.mjs',
    'qualification/rendezvous/transaction-state.ts',
    'src/rendezvous/composition.ts',
))
TESTFLIGHT_PROFILE_ADDITIONS = frozenset((
    'qualification/rendezvous/testflight-release.mjs',
    'qualification/rendezvous/testflight-release.d.mts',
))
TESTFLIGHT_PROFILE_REFERENCES = frozenset()
TESTFLIGHT_PROFILE_REFERENCE_ADDITIONS = frozenset((
    'qualification/rendezvous/private-profile-40381.check.mjs',
    'docs/rendezvous/TESTFLIGHT_RELEASE_POLICY_V1.md',
    'qualification/rendezvous/qa-build-profile.json',
    'qualification/rendezvous/run_assertion_state_workerd.mjs',
    'qualification/rendezvous/run_capacity_workerd.mjs',
    'qualification/rendezvous/run_create_recovery_workerd.mjs',
    'qualification/rendezvous/run_enrollment_workerd.mjs',
    'qualification/rendezvous/run_partition_capacity_workerd.mjs',
    'qualification/rendezvous/run_receipt_workerd.mjs',
    'qualification/rendezvous/run_store_workerd.mjs',
    'scripts/build_rendezvous_qa.mjs',
    'src/rendezvous/qa-entry.ts',
))
SOURCE_PROVENANCE.update(testflight_profile_delta_sha256=TESTFLIGHT_PROFILE_SHA256,
                         testflight_profile_source_map_sha256=TESTFLIGHT_PROFILE_MAP_SHA256)


def baseline_before_public_trial():
    sources, refs = baseline_before_testflight_profile()
    delta = pinned_working_proof(TESTFLIGHT_PROFILE_PATH, TESTFLIGHT_PROFILE_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'source_additions',
                           'reference_changes', 'reference_additions', 'public_activation_allowed'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_TESTFLIGHT_RELEASE_PROFILE_NOT_ACTIVATION'
            and delta['public_activation_allowed'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources))
    for mapping, changes, allowed in ((sources, delta['changes'], TESTFLIGHT_PROFILE_SOURCES),
                                      (refs, delta['reference_changes'], TESTFLIGHT_PROFILE_REFERENCES)):
        require(set(changes) == allowed)
        for name, change in changes.items():
            require(set(change) == {'before', 'after'} and change['before'] == mapping[name]
                    and change['before'] != change['after'])
            mapping[name] = change['after']
    for mapping, additions, allowed in ((sources, delta['source_additions'], TESTFLIGHT_PROFILE_ADDITIONS),
                                         (refs, delta['reference_additions'], TESTFLIGHT_PROFILE_REFERENCE_ADDITIONS)):
        require(set(additions) == allowed and not allowed.intersection(mapping))
        mapping.update(additions)
    require(source_map_digest(sources) == delta['effective_source_map_sha256']
            == TESTFLIGHT_PROFILE_MAP_SHA256)
    refs[TESTFLIGHT_PROFILE_PATH] = TESTFLIGHT_PROFILE_SHA256
    return sources, refs



PUBLIC_TRIAL_DELTA_PATH = 'docs/rendezvous/public-testflight-trial-source-delta-v1.json'
PUBLIC_TRIAL_DELTA_SHA256 = '08bc849f8c4f5463d4e23f2a50f76b24df07cf28708a9757a4b32acb7b6a8ada'
PUBLIC_TRIAL_MAP_SHA256 = '5701251f20432ea063643f0308dc41c8133dbb8f02db346bfc15fc36b8e47334'
PUBLIC_TRIAL_SOURCES = frozenset(('qualification/rendezvous/allocation-index.ts', 'qualification/rendezvous/product-composition.check.ts', 'qualification/rendezvous/request-admission.ts', 'qualification/rendezvous/testflight-release.d.mts', 'qualification/rendezvous/testflight-release.mjs', 'qualification/rendezvous/transaction-state.ts', 'rendezvous-build-inputs.json', 'src/rendezvous/composition.ts', 'src/rendezvous/dispatch.ts', 'wrangler.jsonc'))
SOURCE_PROVENANCE.update(public_trial_delta_sha256=PUBLIC_TRIAL_DELTA_SHA256,
                         public_trial_source_map_sha256=PUBLIC_TRIAL_MAP_SHA256)


def baseline_before_always_on():
    sources, refs = baseline_before_public_trial()
    delta = pinned_working_proof(PUBLIC_TRIAL_DELTA_PATH, PUBLIC_TRIAL_DELTA_SHA256)
    require(delta['schema_version'] == 1
            and delta['scope'] == 'PUBLIC_TESTFLIGHT_TRIAL_CONFIGURED_NOT_DEPLOYED'
            and delta['baseline_source_map_sha256'] == source_map_digest(sources))
    for mapping, changes, allowed in (
        (sources, delta['source_changes'], PUBLIC_TRIAL_SOURCES),
        (refs, delta['reference_changes'], {
            'coordinator/host-app-wake/source-manifest.json',
            'coordinator/installation-principal/source-manifest.json',
            'coordinator/installation-registry/source-manifest.json',
            'coordinator/principal-possession/source-manifest.json',
            'coordinator/rich-session/source-manifest.json',
            'qualification/rendezvous/qa-build-profile.json',
            'qualification/watch-moment/source-manifest.json',
            'wrangler.jsonc',
        }),
    ):
        require(set(changes) == allowed)
        for name, change in changes.items():
            require(change['before'] == mapping[name] and change['before'] != change['after'])
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256'] == PUBLIC_TRIAL_MAP_SHA256)
    require(set(delta['reference_additions']) == {'docs/rendezvous/PUBLIC_TESTFLIGHT_TRIAL_V1.md'})
    refs.update(delta['reference_additions'])
    refs[PUBLIC_TRIAL_DELTA_PATH] = PUBLIC_TRIAL_DELTA_SHA256
    return sources, refs



ALWAYS_ON_DELTA_PATH = 'docs/rendezvous/always-on-testflight-source-delta-v1.json'
ALWAYS_ON_DELTA_SHA256 = '57e84804cc8d697eb6236fdfaa952a6319aae9892feb95ccbf6292698dd45532'
ALWAYS_ON_MAP_SHA256 = '89e6c6cab440cbcbc709ee9093d2b6e0ac8f92496532e51b4d1ca942b41f9dc8'
ALWAYS_ON_SOURCES = frozenset(('qualification/rendezvous/assertion-key-state.ts', 'qualification/rendezvous/enrollment-key-state.ts', 'qualification/rendezvous/product-composition.check.ts', 'qualification/rendezvous/testflight-release.d.mts', 'qualification/rendezvous/testflight-release.mjs', 'rendezvous-build-inputs.json', 'src/rendezvous/composition.ts', 'src/rendezvous/dispatch.ts', 'wrangler.jsonc'))
ALWAYS_ON_REFERENCES = frozenset(('coordinator/host-app-wake/source-manifest.json', 'coordinator/installation-principal/source-manifest.json', 'coordinator/installation-registry/source-manifest.json', 'coordinator/principal-possession/source-manifest.json', 'coordinator/rich-session/source-manifest.json', 'qualification/rendezvous/qa-build-profile.json', 'qualification/watch-moment/source-manifest.json', 'wrangler.jsonc'))
SOURCE_PROVENANCE.update(always_on_testflight_delta_sha256=ALWAYS_ON_DELTA_SHA256,
                         always_on_testflight_source_map_sha256=ALWAYS_ON_MAP_SHA256)


def baseline_before_org_operational_manifest_path():
    sources, refs = baseline_before_always_on()
    delta = pinned_working_proof(ALWAYS_ON_DELTA_PATH, ALWAYS_ON_DELTA_SHA256)
    require(delta['schema_version'] == 1
            and delta['scope'] == 'PUBLIC_TESTFLIGHT_ALWAYS_ON_SOURCE_NOT_DEPLOYED'
            and delta['baseline_source_map_sha256'] == source_map_digest(sources))
    for mapping, changes, allowed in (
        (sources, delta['source_changes'], ALWAYS_ON_SOURCES),
        (refs, delta['reference_changes'], ALWAYS_ON_REFERENCES),
    ):
        require(set(changes) == allowed)
        for name, change in changes.items():
            require(set(change) == {'before', 'after'} and change['before'] == mapping[name]
                    and change['before'] != change['after'])
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256'] == ALWAYS_ON_MAP_SHA256)
    refs[ALWAYS_ON_DELTA_PATH] = ALWAYS_ON_DELTA_SHA256
    return sources, refs


ORG_OPERATIONAL_MANIFEST_PATH_DELTA = 'docs/rendezvous/org-operational-manifest-path-delta-v1.json'
ORG_OPERATIONAL_MANIFEST_PATH_SHA256 = '0005e3efafd7732f156ff53ef0eab53d7d7bf1145035ee8f9c9bdbe1b6547605'
SOURCE_PROVENANCE['org_operational_manifest_path_delta_sha256'] = ORG_OPERATIONAL_MANIFEST_PATH_SHA256


def baseline_before_wrangler_4160():
    sources, refs = baseline_before_org_operational_manifest_path()
    delta = pinned_working_proof(ORG_OPERATIONAL_MANIFEST_PATH_DELTA, ORG_OPERATIONAL_MANIFEST_PATH_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'reference_changes', 'public_activation_allowed'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORG_OPERATIONAL_MANIFEST_PATH_NOT_ACTIVATION'
            and delta['public_activation_allowed'] is False)
    changes = delta['reference_changes']
    require(set(changes) == {PRODUCTION_D1_GUARD_REFERENCE, REPOSITORY_NAMESPACE_SMOKE_REFERENCE})
    for name, change in changes.items():
        require(set(change) == {'before', 'after'} and change['before'] == refs[name]
                and change['after'] != change['before'])
        refs[name] = change['after']
    refs[ORG_OPERATIONAL_MANIFEST_PATH_DELTA] = ORG_OPERATIONAL_MANIFEST_PATH_SHA256
    return sources, refs


WRANGLER_4160_DELTA_PATH = 'docs/rendezvous/wrangler-4160-toolchain-source-delta-v1.json'
WRANGLER_4160_DELTA_SHA256 = 'abede1a68b5eb3336bc91ce838eed2a977e5a41ac915bcf82861ebeb3b0dd0be'
WRANGLER_4160_SOURCE_MAP_SHA256 = '1a549cc6a6585cead234d4edac427fab3d7ab00538b88d12e90d527144a2dbcf'
WRANGLER_4160_SOURCES = frozenset(('package-lock.json', 'package.json', 'scripts/qualify_rendezvous_product_build.mjs'))
WRANGLER_4160_REFERENCES = STABLE_RELEASE_REFERENCES
WRANGLER_4160_PROVENANCE = 'qualification/rendezvous/compatible-runtime-dependency-provenance-v6.json'
SOURCE_PROVENANCE.update(wrangler_4160_delta_sha256=WRANGLER_4160_DELTA_SHA256,
                         wrangler_4160_source_map_sha256=WRANGLER_4160_SOURCE_MAP_SHA256)


def baseline_before_org_governance():
    sources, refs = baseline_before_wrangler_4160()
    delta = pinned_working_proof(WRANGLER_4160_DELTA_PATH, WRANGLER_4160_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes',
                           'reference_additions', 'public_activation_allowed'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_WRANGLER_4160_TOOLCHAIN_REFRESH_NOT_ACTIVATION'
            and delta['base_source'] == 'a6dfec8c67c8c8f05224bca9de984df30ab5bddb'
            and delta['public_activation_allowed'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources))
    for mapping, changes, allowed in (
        (sources, delta['changes'], WRANGLER_4160_SOURCES),
        (refs, delta['reference_changes'], WRANGLER_4160_REFERENCES),
    ):
        require(set(changes) == allowed)
        for name, change in changes.items():
            require(set(change) == {'before', 'after'} and change['before'] == mapping[name]
                    and change['after'] != change['before']
                    and isinstance(change['after'], str) and len(change['after']) == 64
                    and all(c in '0123456789abcdef' for c in change['after']))
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256']
            == WRANGLER_4160_SOURCE_MAP_SHA256)
    require(set(delta['reference_additions']) == {WRANGLER_4160_PROVENANCE}
            and WRANGLER_4160_PROVENANCE not in refs)
    refs.update(delta['reference_additions'])
    refs[WRANGLER_4160_DELTA_PATH] = WRANGLER_4160_DELTA_SHA256
    return sources, refs


ORG_GOVERNANCE_DELTA_PATH = 'docs/rendezvous/org-governance-source-delta-v1.json'
ORG_GOVERNANCE_DELTA_SHA256 = 'e5c736b6f5bf3d1e7528504d8fc791fa29bc103c88faf5a490f24ed1ba1fbb85'
ORG_GOVERNANCE_SOURCE_MAP_SHA256 = '74558e3841d3fe579079a5af7c58b66bd6ff58982bedd99ee03346eaf291ad57'
ORG_GOVERNANCE_SOURCES = frozenset(('.github/workflows/ci-cd.yml',))
ORG_GOVERNANCE_REFERENCES = frozenset(('coordinator/host-app-wake-receiving/runtime/source-inputs.json', 'coordinator/installation-principal/source-manifest.json', 'coordinator/host-app-wake/source-manifest.json', 'coordinator/principal-possession/source-manifest.json', 'coordinator/rich-delivery/source-manifest.json', 'coordinator/rich-session/source-manifest.json', 'coordinator/worker-do/source-manifest.json', 'coordinator/installation-registry/source-manifest.json', 'qualification/watch-moment/source-manifest.json', '.github/workflows/reusable-workflow-guard.yml'))
SOURCE_PROVENANCE.update(org_governance_delta_sha256=ORG_GOVERNANCE_DELTA_SHA256,
                         org_governance_source_map_sha256=ORG_GOVERNANCE_SOURCE_MAP_SHA256)


def baseline_before_core_governance_transition():
    sources, refs = baseline_before_org_governance()
    delta = pinned_working_proof(ORG_GOVERNANCE_DELTA_PATH, ORG_GOVERNANCE_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'source_changes', 'reference_changes',
                           'public_activation_allowed', 'production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORGANIZATION_GOVERNANCE_SOURCE_ONLY_NOT_ACTIVATION'
            and delta['public_activation_allowed'] is False and delta['production_effect_authorized'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources))
    for mapping, changes, allowed in ((sources, delta['source_changes'], ORG_GOVERNANCE_SOURCES),
                                      (refs, delta['reference_changes'], ORG_GOVERNANCE_REFERENCES)):
        require(set(changes) == allowed)
        for name, change in changes.items():
            require(set(change) == {'before', 'after'} and change['before'] == mapping[name]
                    and change['after'] != change['before'] and isinstance(change['after'], str)
                    and len(change['after']) == 64 and all(c in '0123456789abcdef' for c in change['after']))
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256'] == ORG_GOVERNANCE_SOURCE_MAP_SHA256)
    refs[ORG_GOVERNANCE_DELTA_PATH] = ORG_GOVERNANCE_DELTA_SHA256
    return sources, refs


CORE_GOVERNANCE_TRANSITION_PATH = 'docs/rendezvous/core-governance-transition-source-delta-v1.json'
CORE_GOVERNANCE_TRANSITION_SHA256 = 'aac6ae192990a26c8c65cb4cab1fd7e080c4a06398c4b61cb72a288784dd4a23'
CORE_GOVERNANCE_TRANSITION_MAP_SHA256 = '3cb7dabebff8c23d69772f17593fed2192da0aeceb1890e1a3d8a44b52410177'
CORE_GOVERNANCE_WORKFLOWS = frozenset(('.github/workflows/ci-cd.yml', '.github/workflows/host-app-wake-receiving.yml', '.github/workflows/host-app-wake-source.yml', '.github/workflows/installation-principal-data.yml', '.github/workflows/installation-registry-transactions.yml', '.github/workflows/native-proof-data-journal.yml', '.github/workflows/native-proof-transcript.yml', '.github/workflows/principal-possession-data.yml', '.github/workflows/push-coordinator-source.yml', '.github/workflows/reusable-workflow-guard.yml', '.github/workflows/rich-delivery-adapter.yml', '.github/workflows/rich-session-data-profile.yml', '.github/workflows/surface-enrollment-source.yml', '.github/workflows/watch-moment-alert-source.yml', '.github/workflows/worker-do-registry-source.yml'))
CORE_GOVERNANCE_REFERENCES = frozenset(('coordinator/host-app-wake-receiving/runtime/source-inputs.json', 'coordinator/host-app-wake/source-manifest.json', 'coordinator/installation-principal/source-manifest.json', 'coordinator/installation-registry/source-manifest.json', 'coordinator/principal-possession/source-manifest.json', 'coordinator/rich-delivery/source-manifest.json', 'coordinator/rich-session/source-manifest.json', 'coordinator/worker-do/source-manifest.json', 'qualification/watch-moment/source-manifest.json', '.github/workflows/reusable-workflow-guard.yml'))
CORE_GOVERNANCE_AUXILIARY = frozenset(('coordinator/source-manifest.json',))
SOURCE_PROVENANCE.update(core_governance_transition_delta_sha256=CORE_GOVERNANCE_TRANSITION_SHA256,
                         core_governance_transition_source_map_sha256=CORE_GOVERNANCE_TRANSITION_MAP_SHA256)


def baseline_before_api_core_identity():
    sources, refs = baseline_before_core_governance_transition()
    delta = pinned_working_proof(CORE_GOVERNANCE_TRANSITION_PATH, CORE_GOVERNANCE_TRANSITION_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'workflow_changes', 'source_changes',
                           'reference_changes', 'auxiliary_changes', 'public_activation_allowed',
                           'production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_CORE_GOVERNANCE_WORKFLOW_TRANSITION_NOT_ACTIVATION'
            and delta['public_activation_allowed'] is False and delta['production_effect_authorized'] is False
            and delta['baseline_source_map_sha256'] == source_map_digest(sources))
    require(set(delta['workflow_changes']) == CORE_GOVERNANCE_WORKFLOWS)
    old_pin = b'software-assurance-governance.yml@dd02d6470f061e6e755e6fb47ae5331c34f89875'
    new_pin = b'software-assurance-governance.yml@aabd5de46ae438478eb894707e5b1ea27aca8508'
    for name, change in delta['workflow_changes'].items():
        raw = shared_governance_previous_bytes(name)
        require(set(change) == {'before', 'after'} and raw.count(new_pin) == 1
                and digest(raw) == change['after']
                and digest(raw.replace(new_pin, old_pin)) == change['before'])
    for mapping, changes, allowed in ((sources, delta['source_changes'], frozenset(('.github/workflows/ci-cd.yml',))),
                                      (refs, delta['reference_changes'], CORE_GOVERNANCE_REFERENCES)):
        require(set(changes) == allowed)
        for name, change in changes.items():
            require(set(change) == {'before', 'after'} and change['before'] == mapping[name]
                    and change['after'] != change['before'] and isinstance(change['after'], str)
                    and len(change['after']) == 64 and all(c in '0123456789abcdef' for c in change['after']))
            mapping[name] = change['after']
    require(set(delta['auxiliary_changes']) == CORE_GOVERNANCE_AUXILIARY)
    for name, change in delta['auxiliary_changes'].items():
        require(set(change) == {'before', 'after'} and change['before'] != change['after']
                and digest(shared_governance_previous_bytes(name)) == change['after'])
    require(source_map_digest(sources) == delta['effective_source_map_sha256'] == CORE_GOVERNANCE_TRANSITION_MAP_SHA256)
    refs[CORE_GOVERNANCE_TRANSITION_PATH] = CORE_GOVERNANCE_TRANSITION_SHA256
    return sources, refs


API_CORE_IDENTITY_DELTA_PATH = 'docs/rendezvous/api-core-identity-source-delta-v1.json'
API_CORE_IDENTITY_DELTA_SHA256 = 'dc2ef35dd624d60efb99b3048e3617bc214578e57449dc9e2a73e8901719e2ab'
API_CORE_IDENTITY_REFERENCES = frozenset(('.github/workflows/deploy-api-worker.yml', '.github/workflows/api-worker-post-deployment-smoke.yml'))
SOURCE_PROVENANCE['api_core_identity_delta_sha256'] = API_CORE_IDENTITY_DELTA_SHA256


API_ORG_RELEASE_DELTA_PATH = 'docs/rendezvous/api-org-only-release-source-delta-v1.json'
API_ORG_RELEASE_DELTA_SHA256 = '9cdcbdcf78e1990adb86daa388feed9bc4f92a40b3140dddce05acf61bd16e00'
SOURCE_PROVENANCE['api_org_release_delta_sha256'] = API_ORG_RELEASE_DELTA_SHA256

API_ORG_CORE_AUTHORITY_DELTA_PATH = 'docs/rendezvous/api-org-core-authority-source-delta-v1.json'
API_ORG_CORE_AUTHORITY_DELTA_SHA256 = 'a4a87feb002f94f8a8db3afe3414372ea51ae11b04dd7167f0f832d4c1967de1'
SOURCE_PROVENANCE['api_org_core_authority_delta_sha256'] = API_ORG_CORE_AUTHORITY_DELTA_SHA256


def baseline_before_api_shared_governance():
    sources, refs = baseline_before_api_core_identity()
    delta = pinned_working_proof(API_CORE_IDENTITY_DELTA_PATH, API_CORE_IDENTITY_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'reference_changes', 'public_activation_allowed', 'production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_API_CORE_IDENTITY_SOURCE_ONLY_NOT_ACTIVATION'
            and delta['public_activation_allowed'] is False and delta['production_effect_authorized'] is False)
    require(set(delta['reference_changes']) == API_CORE_IDENTITY_REFERENCES)
    for name, change in delta['reference_changes'].items():
        require(set(change) == {'before', 'after'} and change['before'] == refs[name]
                and change['after'] != change['before'] and isinstance(change['after'], str)
                and len(change['after']) == 64 and all(c in '0123456789abcdef' for c in change['after']))
        refs[name] = change['after']
    refs[API_CORE_IDENTITY_DELTA_PATH] = API_CORE_IDENTITY_DELTA_SHA256
    return sources, refs


API_SHARED_GOVERNANCE_DELTA_PATH = 'docs/rendezvous/api-shared-governance-source-delta-v1.json'
API_SHARED_GOVERNANCE_DELTA_SHA256 = 'b9e44f138b5824cc29ca5fd99c3d822491486f2a720bb675303e65dc50a65376'
API_SHARED_GOVERNANCE_WORKFLOWS = frozenset(('.github/workflows/ci-cd.yml', '.github/workflows/codeql.yml', '.github/workflows/host-app-wake-receiving.yml', '.github/workflows/host-app-wake-source.yml', '.github/workflows/installation-principal-data.yml', '.github/workflows/installation-registry-transactions.yml', '.github/workflows/native-proof-data-journal.yml', '.github/workflows/native-proof-transcript.yml', '.github/workflows/principal-possession-data.yml', '.github/workflows/push-coordinator-source.yml', '.github/workflows/reusable-workflow-guard.yml', '.github/workflows/rich-delivery-adapter.yml', '.github/workflows/rich-session-data-profile.yml', '.github/workflows/semgrep.yml', '.github/workflows/surface-enrollment-source.yml', '.github/workflows/watch-moment-alert-source.yml', '.github/workflows/widget-first-key-source.yml', '.github/workflows/worker-do-registry-source.yml'))
API_SHARED_GOVERNANCE_MANIFESTS = frozenset(('coordinator/host-app-wake-receiving/runtime/source-inputs.json', 'coordinator/host-app-wake/source-manifest.json', 'coordinator/installation-principal/source-manifest.json', 'coordinator/installation-registry/source-manifest.json', 'coordinator/principal-possession/source-manifest.json', 'coordinator/rich-delivery/source-manifest.json', 'coordinator/rich-session/source-manifest.json', 'coordinator/source-manifest.json', 'coordinator/worker-do/source-manifest.json', 'qualification/watch-moment/source-manifest.json'))
API_SHARED_GOVERNANCE_SOURCES = frozenset(('.github/workflows/ci-cd.yml',))
API_SHARED_GOVERNANCE_REFERENCES = frozenset(('.github/workflows/reusable-workflow-guard.yml',)) | (API_SHARED_GOVERNANCE_MANIFESTS - frozenset(('coordinator/source-manifest.json',)))
API_SHARED_GOVERNANCE_OLD_PIN = b'pcvantol/djconnect/.github/workflows/software-assurance-governance.yml@aabd5de46ae438478eb894707e5b1ea27aca8508'
API_SHARED_GOVERNANCE_NEW_PIN = b'djconnect-music-dj/djconnect-shared-workflows/.github/workflows/software-assurance-governance-aabd.yml@b4e6470be61fee895af0e13ca1a63f101f03d647'
SOURCE_PROVENANCE['api_shared_governance_delta_sha256'] = API_SHARED_GOVERNANCE_DELTA_SHA256


API_GUARD_REFERENCE_DELTA_PATH = 'docs/rendezvous/api-guard-reference-source-delta-v1.json'
API_GUARD_REFERENCE_DELTA_SHA256 = 'a8ab1f34ef94c7c2ea44095d0b990b1d8ce25a59956aef83d32fda06aa38b32a'
API_GUARD_MANIFESTS = frozenset(('coordinator/installation-principal/source-manifest.json', 'coordinator/principal-possession/source-manifest.json'))
SOURCE_PROVENANCE['api_guard_reference_delta_sha256'] = API_GUARD_REFERENCE_DELTA_SHA256


API_GOVERNANCE_SUMMARY_DELTA_PATH = 'docs/rendezvous/api-governance-summary-pin-source-delta-v1.json'
API_GOVERNANCE_SUMMARY_DELTA_SHA256 = '15a78327a997ada80926e8443715787951b2a18967a7ddaac90fa373cd6efd32'
API_GOVERNANCE_SUMMARY_PIN = b'2a1c6fd2841b08630aee01402850f56840b50f70'
SOURCE_PROVENANCE['api_governance_summary_pin_delta_sha256'] = API_GOVERNANCE_SUMMARY_DELTA_SHA256



API_41_DELTA_PATH = 'docs/rendezvous/api-4-1-org-policy-source-delta-v1.json'
API_41_DELTA_SHA256 = '91645102ead4fa549b1b71c5d131516ea14b3024c9213518e27bb1aeee01e010'
API_41_WORKFLOWS = frozenset(('.github/workflows/ci-cd.yml', '.github/workflows/codeql.yml', '.github/workflows/host-app-wake-receiving.yml', '.github/workflows/host-app-wake-source.yml', '.github/workflows/installation-principal-data.yml', '.github/workflows/installation-registry-transactions.yml', '.github/workflows/native-proof-data-journal.yml', '.github/workflows/native-proof-transcript.yml', '.github/workflows/post-merge-release-evidence.yml', '.github/workflows/principal-possession-data.yml', '.github/workflows/push-coordinator-source.yml', '.github/workflows/reusable-workflow-guard.yml', '.github/workflows/rich-delivery-adapter.yml', '.github/workflows/rich-session-data-profile.yml', '.github/workflows/semgrep.yml', '.github/workflows/surface-enrollment-source.yml', '.github/workflows/trusted-delivery.yml', '.github/workflows/watch-moment-alert-source.yml', '.github/workflows/widget-first-key-source.yml', '.github/workflows/worker-do-registry-source.yml'))
API_41_VERSION_SOURCES = frozenset(('package-lock.json', 'package.json', 'scripts/qualify_rendezvous_product_build.mjs', 'src/releaseMetadata.ts'))
SOURCE_PROVENANCE['api_41_org_policy_source_delta_sha256'] = API_41_DELTA_SHA256

CANONICAL_PIN_DELTA_PATH = 'docs/rendezvous/api-canonical-workflow-pin-reset-v1.json'
CANONICAL_PIN_DELTA_SHA256 = '56fde11218670c5e22d23e9fe43eac373cec36e80501eafb563cf668f8369c8e'
SOURCE_PROVENANCE['canonical_workflow_pin_reset_sha256'] = CANONICAL_PIN_DELTA_SHA256


NATIVE_WIDGET_DELTA_PATH = 'docs/rendezvous/installation-native-widget-source-delta-v1.json'
NATIVE_WIDGET_DELTA_SHA256 = '6b3ffda494c1eb530919793555861437bb9d0030330f932803f31349eab79c42'
NATIVE_WIDGET_CHANGES = frozenset({'coordinator/host-app-wake-receiving/native-assertion.ts', 'src/surface-push/handler.ts', 'src/surface-push/store.ts', 'src/index.ts', 'src/surface-push/composition.ts'})
NATIVE_WIDGET_ADDITIONS = frozenset({'src/native-push/first-key-wire.ts', 'migrations/0016_native_installation_apple_key.sql', 'src/native-push/installation-reauthorization.ts', 'coordinator/host-app-wake-receiving/native-assertion-crypto.ts', 'src/native-push/installation-publisher.ts', 'migrations/0014_native_installation_publisher.sql', 'migrations/0015_native_installation_surface_roles.sql', 'src/native-push/first-key-service.ts', 'src/native-push/installation-first-key.ts', 'migrations/0017_native_installation_role_challenges.sql', 'src/native-push/installation-surface-dispatch.ts', 'src/native-push/installation-surface-enrol.ts', 'src/native-push/first-key-apple.ts', 'src/native-push/installation-policy.ts', 'src/native-push/installation-dispatch.ts'})
NATIVE_WIDGET_REFERENCE_CHANGES = frozenset(('coordinator/host-app-wake-receiving/runtime/source-inputs.json',))
NATIVE_WIDGET_REFERENCE_ADDITIONS = frozenset(('docs/native-push/NATIVE_INSTALLATION_PUBLISHER_V1.md',))
SOURCE_PROVENANCE.update(installation_native_widget_source_delta_sha256=NATIVE_WIDGET_DELTA_SHA256,
    installation_native_widget_source_map_sha256='5f085d985c94f1b4c317cf28b2e82dc1e2dd2d17cfd01faf2534ff62ab57b23f')


def native_widget_delta():
    delta = pinned_working_proof(NATIVE_WIDGET_DELTA_PATH, NATIVE_WIDGET_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'qualified_product_source',
        'baseline_source_map_sha256', 'effective_source_map_sha256', 'changes', 'additions',
        'reference_changes', 'reference_additions', 'prior_bytes_b64',
        'map_additions_are_compiled_inputs_not_claimed_git_additions', 'legacy_public_activation_allowed',
        'device_acceptance', 'production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
        and delta['scope'] == 'EXACT_INSTALLATION_NATIVE_WIDGET_SOURCE_NOT_DEVICE_ACCEPTANCE'
        and delta['base_source'] == '878a6701894d3044c29df3f85fcd3a17a4cffe71'
        and delta['qualified_product_source'] == '0434553364bad3916ab21372cc7bef57f34f0e04'
        and delta['map_additions_are_compiled_inputs_not_claimed_git_additions'] is True
        and delta['legacy_public_activation_allowed'] is False and delta['device_acceptance'] is False
        and delta['production_effect_authorized'] is False
        and set(delta['changes']) == NATIVE_WIDGET_CHANGES and set(delta['additions']) == NATIVE_WIDGET_ADDITIONS
        and set(delta['reference_changes']) == NATIVE_WIDGET_REFERENCE_CHANGES
        and set(delta['reference_additions']) == NATIVE_WIDGET_REFERENCE_ADDITIONS
        and set(delta['prior_bytes_b64']) == NATIVE_WIDGET_CHANGES | NATIVE_WIDGET_REFERENCE_CHANGES)
    import base64
    for name, change in {**delta['changes'], **delta['reference_changes']}.items():
        safe_path(name)
        require(set(change) == {'before', 'after'} and change['before'] != change['after'])
        original = base64.b64decode(delta['prior_bytes_b64'][name], validate=True)
        require(digest(original) == change['before'] and base64.b64encode(original).decode() == delta['prior_bytes_b64'][name])
    return delta


def native_before_bytes(name):
    raw = counter_previous_bytes(name, wrangler_4164_previous_bytes(name))
    if name not in NATIVE_WIDGET_CHANGES | NATIVE_WIDGET_REFERENCE_CHANGES:
        return raw
    import base64
    delta = native_widget_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(digest(raw) == change['after'])
    return base64.b64decode(delta['prior_bytes_b64'][name], validate=True)


def native_installation_delta(sources, references):
    delta = native_widget_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for target, changes in ((sources, delta['changes']), (references, delta['reference_changes'])):
        for name, change in changes.items():
            require(target[name] == change['before'] and digest(counter_previous_bytes(name, wrangler_4164_previous_bytes(name))) == change['after'])
            target[name] = change['after']
    for target, additions in ((sources, delta['additions']), (references, delta['reference_additions'])):
        for name, pin in additions.items():
            require(name not in target and digest(counter_previous_bytes(name, wrangler_4164_previous_bytes(name))) == pin)
            target[name] = pin
    require(source_map_digest(sources) == delta['effective_source_map_sha256']
        == SOURCE_PROVENANCE['installation_native_widget_source_map_sha256'])
    references[NATIVE_WIDGET_DELTA_PATH] = NATIVE_WIDGET_DELTA_SHA256
    return sources, references


COUNTER_WIDGET_DELTA_PATH = 'docs/rendezvous/native-widget-counter-integrity-source-delta-v1.json'
COUNTER_WIDGET_DELTA_SHA256 = 'b05b708ea760dedf25c56ed008f2e7d9ac6d7844b7924d3ce902266b30234fb2'
COUNTER_WIDGET_CHANGES = frozenset(('coordinator/host-app-wake-receiving/native-assertion-crypto.ts', 'src/native-push/installation-reauthorization.ts'))
COUNTER_WIDGET_REFERENCE_CHANGES = NATIVE_WIDGET_REFERENCE_CHANGES
SOURCE_PROVENANCE.update(native_widget_counter_integrity_delta_sha256=COUNTER_WIDGET_DELTA_SHA256,
    native_widget_counter_integrity_source_map_sha256='d5dc8c6a81173c94777bcdbe9227747fef288c20e48ccee194c8fd98c781e349')


def counter_widget_delta():
    delta = pinned_working_proof(COUNTER_WIDGET_DELTA_PATH, COUNTER_WIDGET_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'qualified_product_source',
        'baseline_source_map_sha256', 'effective_source_map_sha256', 'changes', 'reference_changes',
        'prior_bytes_b64', 'legacy_public_activation_allowed', 'device_acceptance', 'production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
        and delta['scope'] == 'EXACT_NATIVE_WIDGET_COUNTER_INTEGRITY_NOT_AUTHORITY'
        and delta['base_source'] == 'a926c936881bdbf80d12f464ab3eef9aadcfac56'
        and delta['qualified_product_source'] == 'd9df1610584960a7843361e9f8e5533b07bf85be'
        and delta['baseline_source_map_sha256'] == SOURCE_PROVENANCE['installation_native_widget_source_map_sha256']
        and delta['legacy_public_activation_allowed'] is False and delta['device_acceptance'] is False
        and delta['production_effect_authorized'] is False
        and set(delta['changes']) == COUNTER_WIDGET_CHANGES
        and set(delta['reference_changes']) == COUNTER_WIDGET_REFERENCE_CHANGES
        and set(delta['prior_bytes_b64']) == COUNTER_WIDGET_CHANGES | COUNTER_WIDGET_REFERENCE_CHANGES)
    import base64
    for name, change in {**delta['changes'], **delta['reference_changes']}.items():
        require(set(change) == {'before', 'after'} and change['before'] != change['after'])
        raw = base64.b64decode(delta['prior_bytes_b64'][name], validate=True)
        require(digest(raw) == change['before'] and base64.b64encode(raw).decode() == delta['prior_bytes_b64'][name])
    return delta


def counter_previous_bytes(name, raw):
    raw = ack_previous_bytes(name, raw)
    if name not in COUNTER_WIDGET_CHANGES | COUNTER_WIDGET_REFERENCE_CHANGES:
        return raw
    import base64
    delta = counter_widget_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(digest(raw) == change['after'])
    return base64.b64decode(delta['prior_bytes_b64'][name], validate=True)


def counter_installation_delta(sources, references):
    delta = counter_widget_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for target, changes in ((sources, delta['changes']), (references, delta['reference_changes'])):
        for name, change in changes.items():
            require(target[name] == change['before'] and digest(wrangler_4164_previous_bytes(name)) == change['after'])
            target[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256']
        == SOURCE_PROVENANCE['native_widget_counter_integrity_source_map_sha256'])
    references[COUNTER_WIDGET_DELTA_PATH] = COUNTER_WIDGET_DELTA_SHA256
    return sources, references


ACK_BOUNDS_DELTA_PATH = 'docs/rendezvous/native-ack-key-bounds-source-delta-v1.json'
ACK_BOUNDS_DELTA_SHA256 = '68ced5635e8010c94203c09711b3ab16f6cac15e6dea4c6ed07518f17a669ea5'
ACK_BOUNDS_CHANGES = frozenset(('src/native-push/first-key-apple.ts', 'src/native-push/first-key-service.ts'))
ACK_BOUNDS_REFERENCE_CHANGES = NATIVE_WIDGET_REFERENCE_ADDITIONS
SOURCE_PROVENANCE.update(native_ack_key_bounds_delta_sha256=ACK_BOUNDS_DELTA_SHA256,
    native_ack_key_bounds_source_map_sha256='72773388686c5c76a6d47ca5b48349da223b5ed3287b0f340f0413b311507add')


def ack_bounds_delta():
    delta = pinned_working_proof(ACK_BOUNDS_DELTA_PATH, ACK_BOUNDS_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'qualified_product_source',
        'baseline_source_map_sha256', 'effective_source_map_sha256', 'changes', 'reference_changes',
        'prior_bytes_b64', 'legacy_public_activation_allowed', 'device_acceptance', 'production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
        and delta['scope'] == 'EXACT_PRODUCTION_NATIVE_ACK_KEY_BOUNDS_NOT_AUTHORITY'
        and delta['base_source'] == 'dc82bbea402114a7e3b6bbea148b4fc90b0a9a6b'
        and delta['qualified_product_source'] == '3c2151e3b0e0dd29f33178b0061b576b8da9fd89'
        and delta['baseline_source_map_sha256'] == SOURCE_PROVENANCE['native_widget_counter_integrity_source_map_sha256']
        and delta['legacy_public_activation_allowed'] is False and delta['device_acceptance'] is False
        and delta['production_effect_authorized'] is False
        and set(delta['changes']) == ACK_BOUNDS_CHANGES
        and set(delta['reference_changes']) == ACK_BOUNDS_REFERENCE_CHANGES
        and set(delta['prior_bytes_b64']) == ACK_BOUNDS_CHANGES | ACK_BOUNDS_REFERENCE_CHANGES)
    import base64
    for name, change in {**delta['changes'], **delta['reference_changes']}.items():
        require(set(change) == {'before', 'after'} and change['before'] != change['after'])
        raw = base64.b64decode(delta['prior_bytes_b64'][name], validate=True)
        require(digest(raw) == change['before'] and base64.b64encode(raw).decode() == delta['prior_bytes_b64'][name])
    return delta


def ack_previous_bytes(name, raw):
    raw = unique_previous_bytes(name, raw)
    if name not in ACK_BOUNDS_CHANGES | ACK_BOUNDS_REFERENCE_CHANGES:
        return raw
    import base64
    delta = ack_bounds_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(digest(raw) == change['after'])
    return base64.b64decode(delta['prior_bytes_b64'][name], validate=True)


def ack_installation_delta(sources, references):
    delta = ack_bounds_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for target, changes in ((sources, delta['changes']), (references, delta['reference_changes'])):
        for name, change in changes.items():
            require(target[name] == change['before'] and digest(unique_previous_bytes(name, wrangler_4164_previous_bytes(name))) == change['after'])
            target[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256']
        == SOURCE_PROVENANCE['native_ack_key_bounds_source_map_sha256'])
    references[ACK_BOUNDS_DELTA_PATH] = ACK_BOUNDS_DELTA_SHA256
    return sources, references


UNIQUE_APPLE_DELTA_PATH = 'docs/rendezvous/native-apple-identity-uniqueness-source-delta-v1.json'
UNIQUE_APPLE_DELTA_SHA256 = '4df2a69f62d2ee0d69ad318bbefc4117b965c8c10ef2c5aca21e9ae3449a08c6'
UNIQUE_APPLE_CHANGES = frozenset(('src/native-push/first-key-service.ts',))
UNIQUE_APPLE_ADDITIONS = frozenset(('migrations/0018_native_installation_unique_apple_identity.sql',))
UNIQUE_APPLE_REFERENCE_CHANGES = NATIVE_WIDGET_REFERENCE_ADDITIONS
SOURCE_PROVENANCE.update(native_apple_identity_uniqueness_delta_sha256=UNIQUE_APPLE_DELTA_SHA256,
    native_apple_identity_uniqueness_source_map_sha256='897192620a65d85e209d37f2717e19514f468ccad203fe70d94261970086971a')


def unique_apple_delta():
    delta = pinned_working_proof(UNIQUE_APPLE_DELTA_PATH, UNIQUE_APPLE_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'qualified_product_source',
        'baseline_source_map_sha256', 'effective_source_map_sha256', 'changes', 'additions', 'reference_changes',
        'prior_bytes_b64', 'legacy_public_activation_allowed', 'device_acceptance', 'production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
        and delta['scope'] == 'EXACT_REGISTERED_APPLE_KEY_UNIQUENESS_NOT_AUTHORITY'
        and delta['base_source'] == '0e70921a4d96f24466c8eeabf22af05d2e4e5b10'
        and delta['qualified_product_source'] == '6d28012f2dc67bf46f327ff0a699f1dcce38d3d6'
        and delta['baseline_source_map_sha256'] == SOURCE_PROVENANCE['native_ack_key_bounds_source_map_sha256']
        and delta['legacy_public_activation_allowed'] is False and delta['device_acceptance'] is False
        and delta['production_effect_authorized'] is False
        and set(delta['changes']) == UNIQUE_APPLE_CHANGES and set(delta['additions']) == UNIQUE_APPLE_ADDITIONS
        and set(delta['reference_changes']) == UNIQUE_APPLE_REFERENCE_CHANGES
        and set(delta['prior_bytes_b64']) == UNIQUE_APPLE_CHANGES | UNIQUE_APPLE_REFERENCE_CHANGES)
    import base64
    for name, change in {**delta['changes'], **delta['reference_changes']}.items():
        require(set(change) == {'before', 'after'} and change['before'] != change['after'])
        raw = base64.b64decode(delta['prior_bytes_b64'][name], validate=True)
        require(digest(raw) == change['before'] and base64.b64encode(raw).decode() == delta['prior_bytes_b64'][name])
    return delta


def unique_previous_bytes(name, raw):
    raw = policy40533_previous_bytes(name, raw)
    if name not in UNIQUE_APPLE_CHANGES | UNIQUE_APPLE_REFERENCE_CHANGES:
        return raw
    import base64
    delta = unique_apple_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(digest(raw) == change['after'])
    return base64.b64decode(delta['prior_bytes_b64'][name], validate=True)


def unique_installation_delta(sources, references):
    delta = unique_apple_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for target, changes in ((sources, delta['changes']), (references, delta['reference_changes'])):
        for name, change in changes.items():
            require(target[name] == change['before'] and digest(policy40533_previous_bytes(name, wrangler_4164_previous_bytes(name))) == change['after'])
            target[name] = change['after']
    for name, pin in delta['additions'].items():
        require(name not in sources and digest(wrangler_4164_previous_bytes(name)) == pin)
        sources[name] = pin
    require(source_map_digest(sources) == delta['effective_source_map_sha256']
        == SOURCE_PROVENANCE['native_apple_identity_uniqueness_source_map_sha256'])
    references[UNIQUE_APPLE_DELTA_PATH] = UNIQUE_APPLE_DELTA_SHA256
    return sources, references


POLICY40533_DELTA_PATH = 'docs/rendezvous/native-ios40533-policy-source-delta-v1.json'
POLICY40533_DELTA_SHA256 = '75b7035dd6288326ae5518eff579cc921fb56eb6ff5484a75bc124c575b3bbfa'
POLICY40533_CHANGES = frozenset(('src/native-push/installation-policy.ts', 'src/native-push/installation-first-key.ts', 'src/native-push/first-key-service.ts'))
POLICY40533_REFERENCE_CHANGES = NATIVE_WIDGET_REFERENCE_ADDITIONS
POLICY40533_REFERENCE_ADDITIONS = frozenset(('docs/native-push/signed-ios-40533-policy-evidence.json',))
SOURCE_PROVENANCE.update(native_ios40533_policy_delta_sha256=POLICY40533_DELTA_SHA256,
    native_ios40533_policy_source_map_sha256='60d8a89d9d7136e83aea913deeb77ee7614f39342a0c6891e6d88347ca4de685')


def policy40533_delta():
    delta = pinned_working_proof(POLICY40533_DELTA_PATH, POLICY40533_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'qualified_product_source',
        'baseline_source_map_sha256', 'effective_source_map_sha256', 'changes', 'reference_changes',
        'reference_additions', 'prior_bytes_b64', 'legacy_public_activation_allowed', 'device_acceptance',
        'production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
        and delta['scope'] == 'EXACT_SELECTED_SIGNED_IOS40533_POLICY_NOT_NATIVE_ACCEPTANCE'
        and delta['base_source'] == 'c9da97d27123afa2d04098d19e3f30e1afc37d30'
        and delta['qualified_product_source'] == '9938907422fdf3f9c25d750b706c9eada9f2d360'
        and delta['baseline_source_map_sha256'] == SOURCE_PROVENANCE['native_apple_identity_uniqueness_source_map_sha256']
        and delta['legacy_public_activation_allowed'] is False and delta['device_acceptance'] is False
        and delta['production_effect_authorized'] is False
        and set(delta['changes']) == POLICY40533_CHANGES
        and set(delta['reference_changes']) == POLICY40533_REFERENCE_CHANGES
        and set(delta['reference_additions']) == POLICY40533_REFERENCE_ADDITIONS
        and set(delta['prior_bytes_b64']) == POLICY40533_CHANGES | POLICY40533_REFERENCE_CHANGES)
    import base64
    for name, change in {**delta['changes'], **delta['reference_changes']}.items():
        require(set(change) == {'before', 'after'} and change['before'] != change['after'])
        raw = base64.b64decode(delta['prior_bytes_b64'][name], validate=True)
        require(digest(raw) == change['before'] and base64.b64encode(raw).decode() == delta['prior_bytes_b64'][name])
    return delta


def policy40533_previous_bytes(name, raw):
    if name not in POLICY40533_CHANGES | POLICY40533_REFERENCE_CHANGES:
        return raw
    import base64
    delta = policy40533_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(digest(raw) == change['after'])
    return base64.b64decode(delta['prior_bytes_b64'][name], validate=True)


def policy40533_installation_delta(sources, references):
    delta = policy40533_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for target, changes in ((sources, delta['changes']), (references, delta['reference_changes'])):
        for name, change in changes.items():
            require(target[name] == change['before'] and digest(wrangler_4164_previous_bytes(name)) == change['after'])
            target[name] = change['after']
    for name, pin in delta['reference_additions'].items():
        require(name not in references and digest(wrangler_4164_previous_bytes(name)) == pin)
        references[name] = pin
    require(source_map_digest(sources) == delta['effective_source_map_sha256']
        == SOURCE_PROVENANCE['native_ios40533_policy_source_map_sha256'])
    references[POLICY40533_DELTA_PATH] = POLICY40533_DELTA_SHA256
    return sources, references


def canonical_pin_delta():
    delta = pinned_working_proof(CANONICAL_PIN_DELTA_PATH, CANONICAL_PIN_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'old_pin', 'new_pin', 'workflow_changes', 'manifest_changes', 'consumed_blobs', 'public_activation_allowed', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_CANONICAL_WORKFLOW_PIN_RESET_NOT_ACTIVATION'
            and delta['old_pin'] == '4025a68add8ba98f1f2e0307d7f3998e45c0d9ef'
            and delta['new_pin'] == 'ef8fe39c66689822887fee3720c7500eaa76955a'
            and delta['public_activation_allowed'] is False and delta['production_effect_authorized'] is False
            and set(delta['workflow_changes']) == API_41_WORKFLOWS
            and set(delta['manifest_changes']) == API_SHARED_GOVERNANCE_MANIFESTS)
    return delta


def canonical_pin_previous(name, raw):
    delta = canonical_pin_delta()
    changes = {**delta['workflow_changes'], **delta['manifest_changes']}
    if name not in changes:
        return raw
    change = changes[name]
    require(digest(raw) == change['after'])
    if name in delta['workflow_changes']:
        require(set(change) == {'before', 'after', 'replacements'}
                and type(change['replacements']) is int and change['replacements'] in (1, 2))
        before = ('@' + delta['old_pin']).encode()
        after = ('@' + delta['new_pin']).encode()
        require(raw.count(after) == change['replacements'] and before not in raw)
        raw = raw.replace(after, before)
    else:
        require(set(change) == {'before', 'after', 'replacements'})
        seen = set()
        for item in change['replacements']:
            require(set(item) == {'input', 'before', 'after'} and item['input'] in delta['workflow_changes'] and item['input'] not in seen)
            seen.add(item['input'])
            pin = delta['workflow_changes'][item['input']]
            before = f'"{item["input"]}": "{pin["before"]}"'.encode()
            after = f'"{item["input"]}": "{pin["after"]}"'.encode()
            require(item['before'].encode() == before and item['after'].encode() == after and raw.count(after) == 1)
            raw = raw.replace(after, before, 1)
    require(digest(raw) == change['before'])
    return raw


def api_41_delta():
    delta = pinned_working_proof(API_41_DELTA_PATH, API_41_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'workflow_changes', 'version_source_changes', 'public_activation_allowed', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_API_4_1_ORGANIZATION_PIN_SOURCE_ONLY_NOT_ACTIVATION'
            and delta['public_activation_allowed'] is False and delta['production_effect_authorized'] is False
            and set(delta['workflow_changes']) == API_41_WORKFLOWS
            and set(delta['version_source_changes']) == API_41_VERSION_SOURCES)
    return delta

def api_41_previous_workflow(name):
    raw = native_before_bytes(name)
    if name in API_41_WORKFLOWS:
        raw = canonical_pin_previous(name, raw)
    if name not in API_41_WORKFLOWS:
        return raw
    change = api_41_delta()['workflow_changes'][name]
    require(set(change) == {'before', 'after', 'replacements'} and digest(raw) == change['after'])
    require(isinstance(change['replacements'], list) and change['replacements'])
    for replacement in change['replacements']:
        require(set(replacement) == {'before', 'after'})
        before, after = replacement['before'].encode(), replacement['after'].encode()
        require(before != after and raw.count(after) == 1)
        raw = raw.replace(after, before)
    require(digest(raw) == change['before'])
    return raw

API_41_MANIFEST_DELTA_PATH = 'docs/rendezvous/api-4-1-manifest-refresh-delta-v1.json'
API_41_MANIFEST_DELTA_SHA256 = '339f9911e7dcd8a7a5d6aaca6edba4dd574261318faf24647aa228429b40f760'
SOURCE_PROVENANCE['api_41_manifest_refresh_delta_sha256'] = API_41_MANIFEST_DELTA_SHA256


def api_41_manifest_delta():
    delta = pinned_working_proof(API_41_MANIFEST_DELTA_PATH, API_41_MANIFEST_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'manifest_changes', 'public_activation_allowed', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_API_4_1_ACTIVE_MANIFEST_PINS_NOT_ACTIVATION'
            and delta['public_activation_allowed'] is False and delta['production_effect_authorized'] is False
            and set(delta['manifest_changes']) == API_SHARED_GOVERNANCE_MANIFESTS)
    return delta


def api_41_previous_manifest(name, raw):
    if name in API_SHARED_GOVERNANCE_MANIFESTS:
        raw = canonical_pin_previous(name, raw)
    changes = api_41_manifest_delta()['manifest_changes']
    if name not in changes:
        return raw
    change = changes[name]
    require(set(change) == {'before', 'after', 'replacements'} and digest(raw) == change['after']
            and isinstance(change['replacements'], list) and change['replacements'])
    allowed = {**api_41_delta()['workflow_changes'], **api_41_delta()['version_source_changes']}
    seen = set()
    for item in change['replacements']:
        require(set(item) == {'input', 'before', 'after'} and item['input'] in allowed and item['input'] not in seen)
        seen.add(item['input'])
        pin = allowed[item['input']]
        before = f'"{item["input"]}": "{pin["before"]}"'.encode()
        after = f'"{item["input"]}": "{pin["after"]}"'.encode()
        require(item['before'].encode() == before and item['after'].encode() == after and raw.count(after) == 1)
        raw = raw.replace(after, before, 1)
    require(digest(raw) == change['before'])
    return raw


def summary_previous_bytes(name):
    raw = api_41_previous_manifest(name, api_41_previous_workflow(name))
    delta = pinned_working_proof(API_GOVERNANCE_SUMMARY_DELTA_PATH, API_GOVERNANCE_SUMMARY_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'workflow_changes', 'manifest_changes', 'public_activation_allowed', 'production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_API_GOVERNANCE_SUMMARY_PIN_SOURCE_ONLY_NOT_ACTIVATION'
            and delta['public_activation_allowed'] is False and delta['production_effect_authorized'] is False
            and set(delta['workflow_changes']) == API_SHARED_GOVERNANCE_WORKFLOWS
            and set(delta['manifest_changes']) == API_SHARED_GOVERNANCE_MANIFESTS)
    if name in API_SHARED_GOVERNANCE_WORKFLOWS:
        change = delta['workflow_changes'][name]
        require(set(change) == {'before', 'after'} and digest(raw) == change['after'] and raw.count(API_GOVERNANCE_SUMMARY_PIN) == 1)
        previous = raw.replace(API_GOVERNANCE_SUMMARY_PIN, b'b4e6470be61fee895af0e13ca1a63f101f03d647')
    elif name in API_SHARED_GOVERNANCE_MANIFESTS:
        change = delta['manifest_changes'][name]
        require(set(change) == {'before', 'after', 'workflow'} and change['workflow'] in API_SHARED_GOVERNANCE_WORKFLOWS)
        workflow = delta['workflow_changes'][change['workflow']]
        require(digest(raw) == change['after'] and raw.count(workflow['after'].encode()) == 1)
        previous = raw.replace(workflow['after'].encode(), workflow['before'].encode())
    else:
        return raw
    require(digest(previous) == change['before'])
    return previous


def guard_previous_bytes(name):
    raw = summary_previous_bytes(name)
    if name not in API_GUARD_MANIFESTS:
        return raw
    delta = pinned_working_proof(API_GUARD_REFERENCE_DELTA_PATH, API_GUARD_REFERENCE_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'guard', 'manifest_changes', 'public_activation_allowed', 'production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_API_GUARD_REFERENCE_SOURCE_ONLY_NOT_ACTIVATION'
            and delta['public_activation_allowed'] is False and delta['production_effect_authorized'] is False)
    guard = delta['guard']
    require(set(guard) == {'path', 'before', 'after'} and guard['path'] == 'scripts/check_reusable_workflow_refs.sh'
            and guard['before'] == 'dd4f8093413999259d55bf950c2237f72d3e459bea0c43fae380b6774b8834b5'
            and guard['after'] == '6b127d78cfdfbcc65669ab43d2ab1967371cb9e136c691d882bf102adf68149c'
            and digest(safe_path(guard['path']).read_bytes()) == guard['after'])
    require(set(delta['manifest_changes']) == API_GUARD_MANIFESTS)
    change = delta['manifest_changes'][name]
    require(set(change) == {'before', 'after'} and digest(raw) == change['after']
            and raw.count(guard['after'].encode()) == 1)
    previous = raw.replace(guard['after'].encode(), guard['before'].encode())
    require(digest(previous) == change['before'])
    return previous


def shared_governance_previous_bytes(name):
    raw = guard_previous_bytes(name)
    if name in API_SHARED_GOVERNANCE_WORKFLOWS:
        require(raw.count(API_SHARED_GOVERNANCE_NEW_PIN) == 1)
        raw = raw.replace(API_SHARED_GOVERNANCE_NEW_PIN, API_SHARED_GOVERNANCE_OLD_PIN)
    elif name in API_SHARED_GOVERNANCE_MANIFESTS:
        delta = pinned_working_proof(API_SHARED_GOVERNANCE_DELTA_PATH, API_SHARED_GOVERNANCE_DELTA_SHA256)
        change = delta['manifest_changes'][name]
        workflow = delta['workflow_changes'][change['workflow']]
        old, new = workflow['before'].encode(), workflow['after'].encode()
        require(raw.count(new) == 1)
        raw = raw.replace(new, old)
    return raw


def baseline_before_wrangler_4164():
    delta = pinned_working_proof(API_SHARED_GOVERNANCE_DELTA_PATH, API_SHARED_GOVERNANCE_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'workflow_changes', 'manifest_changes', 'source_changes', 'reference_changes', 'public_activation_allowed', 'production_effect_authorized'})
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_API_SHARED_GOVERNANCE_SOURCE_ONLY_NOT_ACTIVATION'
            and delta['public_activation_allowed'] is False and delta['production_effect_authorized'] is False)
    require(set(delta['workflow_changes']) == API_SHARED_GOVERNANCE_WORKFLOWS)
    for name, change in delta['workflow_changes'].items():
        raw = summary_previous_bytes(name)
        require(set(change) == {'before', 'after'} and raw.count(API_SHARED_GOVERNANCE_NEW_PIN) == 1
                and digest(raw) == change['after']
                and digest(shared_governance_previous_bytes(name)) == change['before'])
    require(set(delta['manifest_changes']) == API_SHARED_GOVERNANCE_MANIFESTS)
    for name, change in delta['manifest_changes'].items():
        require(set(change) == {'before', 'after', 'workflow'}
                and change['workflow'] in API_SHARED_GOVERNANCE_WORKFLOWS
                and digest(guard_previous_bytes(name)) == change['after']
                and digest(shared_governance_previous_bytes(name)) == change['before'])
    sources, refs = baseline_before_api_shared_governance()
    require(set(delta['source_changes']) == API_SHARED_GOVERNANCE_SOURCES)
    require(set(delta['reference_changes']) == API_SHARED_GOVERNANCE_REFERENCES)
    for target, changes in ((sources, delta['source_changes']), (refs, delta['reference_changes'])):
        for name, change in changes.items():
            entry = delta['workflow_changes'].get(name) or delta['manifest_changes'][name]
            require(change == {'before': entry['before'], 'after': entry['after']} and change['before'] == target[name])
            target[name] = change['after']
    refs[API_SHARED_GOVERNANCE_DELTA_PATH] = API_SHARED_GOVERNANCE_DELTA_SHA256
    successor = pinned_working_proof(API_GUARD_REFERENCE_DELTA_PATH, API_GUARD_REFERENCE_DELTA_SHA256)
    for name, change in successor['manifest_changes'].items():
        require(name in API_GUARD_MANIFESTS and refs[name] == change['before'])
        refs[name] = change['after']
    refs[API_GUARD_REFERENCE_DELTA_PATH] = API_GUARD_REFERENCE_DELTA_SHA256
    summary = pinned_working_proof(API_GOVERNANCE_SUMMARY_DELTA_PATH, API_GOVERNANCE_SUMMARY_DELTA_SHA256)
    for name in API_SHARED_GOVERNANCE_WORKFLOWS | API_SHARED_GOVERNANCE_MANIFESTS:
        summary_previous_bytes(name)
        change = summary['workflow_changes'].get(name) or summary['manifest_changes'][name]
        for target in (sources, refs):
            if name in target:
                require(target[name] == change['before'])
                target[name] = change['after']
    refs[API_GOVERNANCE_SUMMARY_DELTA_PATH] = API_GOVERNANCE_SUMMARY_DELTA_SHA256
    org_release = pinned_working_proof(API_ORG_RELEASE_DELTA_PATH, API_ORG_RELEASE_DELTA_SHA256)
    require(set(org_release) == {'schema_version', 'scope', 'reference_changes', 'public_activation_allowed', 'production_effect_authorized'})
    require(type(org_release['schema_version']) is int and org_release['schema_version'] == 1
            and org_release['scope'] == 'EXACT_API_ORG_ONLY_RELEASE_SOURCE_NOT_ACTIVATION'
            and org_release['public_activation_allowed'] is False and org_release['production_effect_authorized'] is False
            and set(org_release['reference_changes']) == API_CORE_IDENTITY_REFERENCES)
    for name, change in org_release['reference_changes'].items():
        current = native_before_bytes(name)
        old_names = b"['pcvantol/djconnect', 'djconnect-music-dj/djconnect']"
        new_names = b"['djconnect-music-dj/djconnect']"
        require(set(change) == {'before', 'after'} and change['before'] == refs[name]
                and current.count(new_names) == 1
                and digest(current.replace(new_names, old_names, 1)) == change['after'])
        refs[name] = change['after']
    refs[API_ORG_RELEASE_DELTA_PATH] = API_ORG_RELEASE_DELTA_SHA256
    delta41 = api_41_delta()
    for name in API_41_WORKFLOWS:
        api_41_previous_workflow(name)
    for name, change in {**delta41['workflow_changes'], **delta41['version_source_changes']}.items():
        require(set(change) == ({'before', 'after', 'replacements'} if name in API_41_WORKFLOWS else {'before', 'after'}))
        require(digest(canonical_pin_previous(name, native_before_bytes(name))) == change['after'])
        for target in (sources, refs):
            if name in target:
                require(target[name] == change['before'])
                target[name] = change['after']
    refs[API_41_DELTA_PATH] = API_41_DELTA_SHA256
    authority = pinned_working_proof(API_ORG_CORE_AUTHORITY_DELTA_PATH, API_ORG_CORE_AUTHORITY_DELTA_SHA256)
    require(set(authority) == {'schema_version', 'scope', 'reference_changes', 'public_activation_allowed', 'production_effect_authorized'}
            and type(authority['schema_version']) is int and authority['schema_version'] == 1
            and authority['scope'] == 'EXACT_API_ORGANIZATION_CORE_AUTHORITY_NOT_ACTIVATION'
            and authority['public_activation_allowed'] is False and authority['production_effect_authorized'] is False
            and set(authority['reference_changes']) == API_CORE_IDENTITY_REFERENCES)
    for name, change in authority['reference_changes'].items():
        require(set(change) == {'before', 'after'} and change['before'] == refs[name]
                and digest(native_before_bytes(name)) == change['after'])
        refs[name] = change['after']
    refs[API_ORG_CORE_AUTHORITY_DELTA_PATH] = API_ORG_CORE_AUTHORITY_DELTA_SHA256
    manifest_delta = api_41_manifest_delta()
    for name, change in manifest_delta['manifest_changes'].items():
        previous = api_41_previous_manifest(name, native_before_bytes(name))
        require(digest(previous) == change['before'])
        for target in (sources, refs):
            if name in target:
                require(target[name] == change['before'])
                target[name] = change['after']
    refs[API_41_MANIFEST_DELTA_PATH] = API_41_MANIFEST_DELTA_SHA256
    canonical = canonical_pin_delta()
    for name, change in {**canonical['workflow_changes'], **canonical['manifest_changes']}.items():
        canonical_pin_previous(name, native_before_bytes(name))
        for target in (sources, refs):
            if name in target:
                require(target[name] == change['before'])
                target[name] = change['after']
    refs[CANONICAL_PIN_DELTA_PATH] = CANONICAL_PIN_DELTA_SHA256
    return policy40533_installation_delta(*unique_installation_delta(*ack_installation_delta(*counter_installation_delta(*native_installation_delta(sources, refs)))))


WRANGLER_4164_DELTA_PATH = 'docs/rendezvous/wrangler-4164-toolchain-source-delta-v1.json'
WRANGLER_4164_DELTA_SHA256 = '097e0869b700c8ee85967bbbe452c305bb0e036755b8430f1afae38d4ea66ef8'
WRANGLER_4164_SOURCE_MAP_SHA256 = 'cc1552857429152223ba313e6563a4f120adb31de5041677855059d597a6cfd4'
WRANGLER_4164_PROVENANCE = 'qualification/rendezvous/compatible-runtime-dependency-provenance-v8.json'
WRANGLER_4164_PREVIOUS_PROVENANCE = 'qualification/rendezvous/compatible-runtime-dependency-provenance-v7.json'
WRANGLER_4164_PREVIOUS_PROVENANCE_SHA256 = 'da360a3235824c2eb5daba56ff46be0627e85645a4714ce3dd34ff9c06ddd0f1'
WRANGLER_4164_REFERENCES = API_SHARED_GOVERNANCE_MANIFESTS - {'coordinator/source-manifest.json'}
SOURCE_PROVENANCE.update(wrangler_4164_delta_sha256=WRANGLER_4164_DELTA_SHA256,
                         wrangler_4164_source_map_sha256=WRANGLER_4164_SOURCE_MAP_SHA256)


def wrangler_4164_delta():
    delta = pinned_working_proof(WRANGLER_4164_DELTA_PATH, WRANGLER_4164_DELTA_SHA256)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes',
                           'reference_additions', 'public_activation_allowed'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_WRANGLER_4164_TOOLCHAIN_REFRESH_NOT_ACTIVATION'
            and delta['base_source'] == '4ace9ae7d9224411212ae1138b96fd75914cadde'
            and delta['public_activation_allowed'] is False
            and set(delta['changes']) == WRANGLER_4160_SOURCES
            and set(delta['reference_changes']) == WRANGLER_4164_REFERENCES
            and set(delta['reference_additions']) == {WRANGLER_4164_PROVENANCE})
    return delta


SUPPORTED_BUILDS_DELTA_PATH = 'docs/rendezvous/native-ios-supported-builds-source-delta-v1.json'
SUPPORTED_BUILDS_DELTA_PIN = '339f2a15b852309d6ca9d255f911908f79662e17584dbcc6ffd4afa3ea4ff4dc'
SUPPORTED_BUILDS_SOURCE_MAP = '3d7f0b99a98034b082a54edf955b88c236615699850b62e8ab19f8e71edca97f'
SUPPORTED_BUILDS_REFERENCE = 'coordinator/host-app-wake-receiving/runtime/source-inputs.json'
SUPPORTED_BUILDS_FILES = frozenset((
    'coordinator/host-app-wake-receiving/native-apple-evidence.mjs',
    'coordinator/host-app-wake-receiving/native-assertion-crypto.ts',
    'src/native-push/first-key-apple.ts',
    'src/native-push/installation-first-key.ts',
    'src/native-push/installation-policy.ts',
    'src/native-push/installation-reauthorization.ts',
))
SOURCE_PROVENANCE.update(native_ios_supported_builds_delta_sha256=SUPPORTED_BUILDS_DELTA_PIN,
                         native_ios_supported_builds_source_map_sha256=SUPPORTED_BUILDS_SOURCE_MAP)


def supported_builds_delta():
    delta = pinned_working_proof(SUPPORTED_BUILDS_DELTA_PATH, SUPPORTED_BUILDS_DELTA_PIN)
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'IOS_SUPPORTED_BUILDS_SOURCE_ONLY'
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == SUPPORTED_BUILDS_FILES
            and set(delta['reference_changes']) == {SUPPORTED_BUILDS_REFERENCE}
            and delta['baseline_source_map_sha256'] == WRANGLER_4164_SOURCE_MAP_SHA256
            and delta['effective_source_map_sha256'] == SUPPORTED_BUILDS_SOURCE_MAP)
    return delta


APPLE_PUSH_ROUTING_PATH = 'docs/rendezvous/apple-push-routing-source-delta-v1.json'
APPLE_PUSH_ROUTING_PIN = '6a503fe0936a659429ba77944bf24aef939ba267a1048421af50ef3ded700c77'
APPLE_PUSH_ROUTING_MAP = '9f70796cf93b47f68226d0afc1ef7e60b11e68448ffe286ed4621683e4ad7047'
APPLE_PUSH_ROUTING_FILES = frozenset(('src/handlers/push.ts', 'src/services/pushDelivery.ts'))
APPLE_PUSH_ROUTING_REFERENCE = 'src/surface-push/rich-activity-fragments.ts'
SOURCE_PROVENANCE.update(apple_push_routing_delta_sha256=APPLE_PUSH_ROUTING_PIN,
                         apple_push_routing_source_map_sha256=APPLE_PUSH_ROUTING_MAP)


def apple_push_routing_delta():
    delta = pinned_working_proof(APPLE_PUSH_ROUTING_PATH, APPLE_PUSH_ROUTING_PIN)
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'APPLE_PUSH_ROUTING_SOURCE_ONLY'
            and delta['production_effect_authorized'] is False
            and delta['baseline_source_map_sha256'] == SUPPORTED_BUILDS_SOURCE_MAP
            and delta['effective_source_map_sha256'] == APPLE_PUSH_ROUTING_MAP
            and set(delta['changes']) == APPLE_PUSH_ROUTING_FILES
            and set(delta['reference_additions']) == {APPLE_PUSH_ROUTING_REFERENCE})
    return delta


WIDGET_ADMISSION_PATH = 'docs/rendezvous/native-widget-continuous-admission-source-delta-v1.json'
WIDGET_ADMISSION_PIN = 'db0b03fa5ddb43d796cae00672683d8e48430acd250b27fbf96e23132f4b2c54'
WIDGET_ADMISSION_MAP = '32aa0091d6486a32aca1a089a500769dad49e1c56aa00e8a4bcc35af0dbf80fe'
WIDGET_ADMISSION_SOURCES = frozenset(('src/native-push/first-key-service.ts', 'src/native-push/installation-first-key.ts', 'src/native-push/installation-policy.ts', 'src/native-push/installation-reauthorization.ts', 'src/native-push/installation-surface-enrol.ts'))
WIDGET_ADMISSION_REFERENCES = frozenset(('docs/native-push/NATIVE_INSTALLATION_PUBLISHER_V1.md',))
SOURCE_PROVENANCE.update(native_widget_continuous_admission_delta_sha256=WIDGET_ADMISSION_PIN,
                         native_widget_continuous_admission_source_map_sha256=WIDGET_ADMISSION_MAP)


def widget_admission_delta():
    delta = pinned_working_proof(WIDGET_ADMISSION_PATH, WIDGET_ADMISSION_PIN)
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'NATIVE_WIDGET_CONTINUOUS_ADMISSION_SOURCE_ONLY'
            and delta['base_source'] == 'a2683b003a0617bea9bd11091dc04afc6439344c'
            and delta['production_effect_authorized'] is False
            and delta['baseline_source_map_sha256'] == APPLE_PUSH_ROUTING_MAP
            and delta['effective_source_map_sha256'] == WIDGET_ADMISSION_MAP
            and set(delta['changes']) == WIDGET_ADMISSION_SOURCES
            and set(delta['reference_changes']) == WIDGET_ADMISSION_REFERENCES)
    return delta


ALERT_ROTATION_PATH = 'docs/rendezvous/alert-token-rotation-source-delta-v1.json'
ALERT_ROTATION_PIN = '06504c0e5f7a6b329642c19bac1b63f11954100474861be7caa1b54af635acc1'
ALERT_ROTATION_MAP = '5edcc2f5de8e3b9ab62cede641993d9c41e7e448dd5cd617b163f6f3ab998439'
ALERT_ROTATION_SOURCE = 'src/repositories/registrations.ts'
ALERT_ROTATION_REFERENCE = 'coordinator/host-app-wake-receiving/runtime/source-inputs.json'
SOURCE_PROVENANCE.update(alert_token_rotation_delta_sha256=ALERT_ROTATION_PIN,
                         alert_token_rotation_source_map_sha256=ALERT_ROTATION_MAP)


def alert_rotation_delta():
    delta = pinned_working_proof(ALERT_ROTATION_PATH, ALERT_ROTATION_PIN)
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'ATOMIC_ALERT_TOKEN_ROTATION_SOURCE_ONLY'
            and delta['base_source'] == 'a565bc5b104afc1b392674367e828f2285d44015'
            and delta['production_effect_authorized'] is False
            and delta['baseline_source_map_sha256'] == WIDGET_ADMISSION_MAP
            and delta['effective_source_map_sha256'] == ALERT_ROTATION_MAP
            and set(delta['changes']) == {ALERT_ROTATION_SOURCE}
            and set(delta['reference_changes']) == {ALERT_ROTATION_REFERENCE})
    return delta


MAC_WIDGET_PATH = 'docs/rendezvous/native-macos-widget-source-delta-v1.json'
MAC_WIDGET_PIN = 'd70681cb959081a7199a939be067a84911010d6c4f587cfe235a75fbb18396d4'
MAC_WIDGET_MAP = '55f5b4832e031ee011cf46ab1f49f77519621c25d48adb91167f747822a6f757'
MAC_WIDGET_SOURCES = frozenset((
    'coordinator/host-app-wake-receiving/native-apple-evidence.mjs',
    'src/native-push/installation-first-key.ts',
    'src/native-push/installation-policy.ts',
    'src/native-push/installation-reauthorization.ts',
    'src/native-push/installation-surface-enrol.ts',
))
MAC_WIDGET_REFERENCES = frozenset(('coordinator/host-app-wake-receiving/runtime/source-inputs.json',))
SOURCE_PROVENANCE.update(native_macos_widget_delta_sha256=MAC_WIDGET_PIN,
                         native_macos_widget_source_map_sha256=MAC_WIDGET_MAP)


def mac_widget_delta():
    delta = pinned_working_proof(MAC_WIDGET_PATH, MAC_WIDGET_PIN)
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'NATIVE_MACOS_WIDGET_SOURCE_ONLY'
            and delta['base_source'] == '46ff0abc24c75bdf2a617fe1310d9f4efa08904d'
            and delta['production_effect_authorized'] is False
            and delta['baseline_source_map_sha256'] == ALERT_ROTATION_MAP
            and delta['effective_source_map_sha256'] == MAC_WIDGET_MAP
            and set(delta['changes']) == MAC_WIDGET_SOURCES
            and set(delta['reference_changes']) == MAC_WIDGET_REFERENCES)
    return delta


APPLE_MOMENT_PLATFORM_PATH = 'docs/rendezvous/apple-moment-platform-source-delta-v1.json'
APPLE_MOMENT_PLATFORM_PIN = '3ecb955933cb44834b3eecfe174d22c4990d9b3a7ff9913f80bc769fd95419f8'
APPLE_MOMENT_PLATFORM_REFERENCE = 'qualification/watch-moment/source-manifest.json'
SOURCE_PROVENANCE.update(apple_moment_platform_delta_sha256=APPLE_MOMENT_PLATFORM_PIN)


def apple_moment_platform_delta():
    delta = pinned_working_proof(APPLE_MOMENT_PLATFORM_PATH, APPLE_MOMENT_PLATFORM_PIN)
    require(type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'APPLE_MOMENT_PLATFORM_SOURCE_ONLY'
            and delta['base_source'] == '286456cef6a3c7398a9d2c41645ae65f350b4015'
            and delta['production_effect_authorized'] is False
            and set(delta['reference_changes']) == {APPLE_MOMENT_PLATFORM_REFERENCE})
    return delta


def apple_moment_platform_previous_bytes(name, raw):
    if name != APPLE_MOMENT_PLATFORM_REFERENCE:
        return raw
    import base64
    change = apple_moment_platform_delta()['reference_changes'][name]
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and digest(previous) == change['before']
            and change['before'] != change['after'])
    return previous


NPM_DEPENDENCY_DELTA = 'docs/rendezvous/npm-dependency-source-delta-v1.json'
NPM_DEPENDENCY_PIN = '75cf6e40b52bfb8b3a306bf59227e804f0df14d28a6e6928c212b40f99c52afd'
NPM_DEPENDENCY_MAP = '7a9ced63821de97926d12f20ee8ebe5ab869db6cafbf6799462780fc6a0e6082'
NPM_DEPENDENCY_PROVENANCE = 'qualification/rendezvous/compatible-runtime-dependency-provenance-v9.json'
NPM_DEPENDENCY_SCOPE = 'EXACT_NPM_DEPENDENCY_REFRESH_NOT_ACTIVATION'
NPM_DEPENDENCY_SOURCES = DEPENDENCY_SOURCES
SOURCE_PROVENANCE.update(npm_dependency_delta_sha256=NPM_DEPENDENCY_PIN,
                         npm_dependency_source_map_sha256=NPM_DEPENDENCY_MAP)


def npm_dependency_delta():
    delta = pinned_working_proof(NPM_DEPENDENCY_DELTA, NPM_DEPENDENCY_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes',
                           'reference_additions', 'public_activation_allowed'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == NPM_DEPENDENCY_SCOPE
            and delta['base_source'] == '68dfa865f57e02f55f0078e1ab327131c87dd849'
            and delta['baseline_source_map_sha256'] == MAC_WIDGET_MAP
            and delta['effective_source_map_sha256'] == NPM_DEPENDENCY_MAP
            and delta['public_activation_allowed'] is False
            and set(delta['changes']) == NPM_DEPENDENCY_SOURCES
            and set(delta['reference_changes']) == WRANGLER_4164_REFERENCES
            and set(delta['reference_additions']) == {NPM_DEPENDENCY_PROVENANCE})
    return delta


PRIVATE_ASK_DJ_REPLY_DELTA = 'docs/rendezvous/ask-dj-private-reply-source-delta-v1.json'
PRIVATE_ASK_DJ_REPLY_PIN = 'c5a283c928d5c297d0447560c2e033127f6b49e609d0dae3a0e766ab7c2c9e51'
PRIVATE_ASK_DJ_REPLY_MAP = '9be544b5cda88e3184023a885d7f41945cfe34258179e5d5cce0974359fc5cb7'
PRIVATE_ASK_DJ_REPLY_SOURCES = {'src/apns.ts', 'src/handlers/push.ts', 'src/services/pushDelivery.ts'}
PRIVATE_ASK_DJ_REPLY_REFERENCES = {'qualification/watch-moment/source-manifest.json'}
SOURCE_PROVENANCE.update(private_ask_dj_reply_delta_sha256=PRIVATE_ASK_DJ_REPLY_PIN,
                         private_ask_dj_reply_source_map_sha256=PRIVATE_ASK_DJ_REPLY_MAP)


def private_ask_dj_reply_delta():
    delta = pinned_working_proof(PRIVATE_ASK_DJ_REPLY_DELTA, PRIVATE_ASK_DJ_REPLY_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes', 'public_activation_allowed'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'PRIVATE_ASK_DJ_REPLY_TRANSPORT_SOURCE_ONLY'
            and delta['base_source'] == '5a5a974c202a807c37ad897eac995ba68acda598'
            and delta['baseline_source_map_sha256'] == NPM_DEPENDENCY_MAP
            and delta['effective_source_map_sha256'] == PRIVATE_ASK_DJ_REPLY_MAP
            and delta['public_activation_allowed'] is False
            and set(delta['changes']) == PRIVATE_ASK_DJ_REPLY_SOURCES
            and set(delta['reference_changes']) == PRIVATE_ASK_DJ_REPLY_REFERENCES)
    return delta


def private_ask_dj_reply_previous_bytes(name, raw):
    if name not in PRIVATE_ASK_DJ_REPLY_SOURCES | PRIVATE_ASK_DJ_REPLY_REFERENCES:
        return raw
    import base64
    delta = private_ask_dj_reply_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and digest(previous) == change['before']
            and change['before'] != change['after'])
    return previous


def npm_dependency_previous_bytes(name, raw):
    raw = apple_moment_platform_previous_bytes(name, raw)
    raw = private_ask_dj_reply_previous_bytes(name, raw)
    if name not in NPM_DEPENDENCY_SOURCES | WRANGLER_4164_REFERENCES:
        return raw
    delta = npm_dependency_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    return restore_pinned_dependency_input(raw, change)


def mac_widget_previous_bytes(name, raw):
    raw = npm_dependency_previous_bytes(name, raw)
    if name not in MAC_WIDGET_SOURCES | MAC_WIDGET_REFERENCES:
        return raw
    import base64
    delta = mac_widget_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and digest(previous) == change['before']
            and change['before'] != change['after'])
    return previous


def alert_rotation_previous_bytes(name, raw):
    raw = mac_widget_previous_bytes(name, raw)
    if name not in (ALERT_ROTATION_SOURCE, ALERT_ROTATION_REFERENCE):
        return raw
    import base64
    delta = alert_rotation_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and digest(previous) == change['before']
            and change['before'] != change['after'])
    return previous


def widget_admission_previous_bytes(name, raw):
    raw = alert_rotation_previous_bytes(name, raw)
    if name not in WIDGET_ADMISSION_SOURCES | WIDGET_ADMISSION_REFERENCES:
        return raw
    import base64
    delta = widget_admission_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and digest(previous) == change['before']
            and change['before'] != change['after'])
    return previous


def apple_push_routing_previous_bytes(name, raw):
    if name not in APPLE_PUSH_ROUTING_FILES:
        return raw
    import base64
    change = apple_push_routing_delta()['changes'][name]
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(raw) == change['after'] and digest(previous) == change['before']
            and change['after'] != change['before'])
    return previous


def supported_builds_previous_bytes(name, raw):
    if name not in SUPPORTED_BUILDS_FILES and name != SUPPORTED_BUILDS_REFERENCE:
        return raw
    delta = supported_builds_delta()
    change = delta['changes'].get(name) or delta['reference_changes'].get(name)
    import base64
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(raw) == change['after'] and digest(previous) == change['before']
            and change['after'] != change['before'])
    return previous


WATCH_WIDGET_INSTALLATION_PATH = 'docs/rendezvous/watch-widget-installation-source-delta-v1.json'
WATCH_WIDGET_INSTALLATION_PIN = 'a79de4bb84740bd29f9139264bc3c3d6e81a360641ff793f02519fc0f3d746a2'
WATCH_WIDGET_INSTALLATION_MAP = 'fb33ac76060c19d540ab4c7f2b7d7c0dcfaa770bc55956c509ba52efd16ba109'
WATCH_WIDGET_INSTALLATION_SOURCES = {
    'src/native-push/installation-first-key.ts', 'src/native-push/installation-policy.ts',
    'src/native-push/installation-reauthorization.ts', 'src/native-push/installation-surface-enrol.ts',
}
SOURCE_PROVENANCE.update(watch_widget_installation_delta_sha256=WATCH_WIDGET_INSTALLATION_PIN,
                         watch_widget_installation_source_map_sha256=WATCH_WIDGET_INSTALLATION_MAP)


def watch_widget_installation_delta():
    delta = pinned_working_proof(WATCH_WIDGET_INSTALLATION_PATH, WATCH_WIDGET_INSTALLATION_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'candidate', 'changes',
                           'baseline_source_map_sha256', 'effective_source_map_sha256', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_WATCH_WIDGET_INSTALLATION_SOURCE_ONLY'
            and delta['base_source'] == 'f4a25141f6aa8f47f538d8da42d9ff7a6fc57e00'
            and delta['candidate'] == 'd840aca3bcef81cf82d249285cce557d78a61e51'
            and delta['baseline_source_map_sha256'] == PRIVATE_ASK_DJ_REPLY_MAP
            and delta['effective_source_map_sha256'] == WATCH_WIDGET_INSTALLATION_MAP
            and set(delta['changes']) == WATCH_WIDGET_INSTALLATION_SOURCES
            and delta['production_effect_authorized'] is False)
    return delta


APPLE_PUSH_DELIVERY_PATH = 'docs/rendezvous/apple-push-delivery-wiring-source-delta-v1.json'
APPLE_PUSH_DELIVERY_PIN = '61b77d4da1371751786c7cc94228f10d99a99957707ced36d348afce32708346'
APPLE_PUSH_DELIVERY_MAP = '4f302ae53a638221242ccb856aff2997fb1ba4a59a19c41a765850bb212d4c04'
APPLE_PUSH_DELIVERY_SOURCES = {'rendezvous-build-inputs.json', 'src/index.ts',
                               'src/repositories/registrations.ts', 'src/validation.ts'}
APPLE_PUSH_DELIVERY_REFERENCES = {'coordinator/host-app-wake-receiving/runtime/source-inputs.json',
                                  'qualification/watch-moment/source-manifest.json',
                                  'scripts/test_production_d1_migrations.py'}
APPLE_PUSH_DELIVERY_ADDITIONS = {'docs/push/APP_MOMENT_CORE_CALLBACK_V1.md',
    'migrations/0019_app_moment_opt_in.sql', 'migrations/0020_watch_moment_operations.sql',
    'migrations/0021_app_moment_owner.sql', 'migrations/0022_app_moment_producers.sql',
    'migrations/0023_host_app_wake_receiving.sql', 'src/types.ts', 'src/watch-lifecycle/restore-dispatch.ts',
    'src/watch-moment/callback-signer.ts', 'src/watch-moment/core-authority.ts',
    'src/watch-moment/dispatch.ts', 'src/watch-moment/producer-proof.ts',
    'src/watch-lifecycle/dispatch-fence.ts', 'src/watch-lifecycle/dispatch-identity.ts',
    'src/watch-lifecycle/registry-scope.ts', 'src/watch-lifecycle/restore-authority.ts',
    'src/watch-moment/http.ts', 'src/watch-moment/payload.ts',
    'src/watch-moment/relay.ts', 'src/watch-moment/service.ts',
    'src/watch-moment/store.ts', 'src/watch-moment/wire.ts'}
SOURCE_PROVENANCE.update(apple_push_delivery_wiring_delta_sha256=APPLE_PUSH_DELIVERY_PIN,
                         apple_push_delivery_wiring_source_map_sha256=APPLE_PUSH_DELIVERY_MAP)


def apple_push_delivery_delta():
    delta = pinned_working_proof(APPLE_PUSH_DELIVERY_PATH, APPLE_PUSH_DELIVERY_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes',
                           'reference_additions', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_APPLE_PUSH_DELIVERY_WIRING_SOURCE_ONLY'
            and delta['base_source'] == '9d03f8f051c30b787e7f15c7cb34b97e50763e4d'
            and delta['baseline_source_map_sha256'] == WATCH_WIDGET_INSTALLATION_MAP
            and delta['effective_source_map_sha256'] == APPLE_PUSH_DELIVERY_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == APPLE_PUSH_DELIVERY_SOURCES
            and set(delta['reference_changes']) == APPLE_PUSH_DELIVERY_REFERENCES
            and set(delta['reference_additions']) == APPLE_PUSH_DELIVERY_ADDITIONS)
    return delta


ORDINARY_PUSH_REVOCATION_PATH = 'docs/rendezvous/ordinary-push-revocation-source-delta-v1.json'
ORDINARY_PUSH_REVOCATION_PIN = 'b754ccfde00ade285a6f3def064fd0969860e0be3db6e4446bb7a5463eb7a142'
ORDINARY_PUSH_REVOCATION_MAP = '01913b8d2af0038a6fb7ff510c6ea7cd73e4cf2dd849b2c6cd7e8282568c1a3a'
ORDINARY_PUSH_REVOCATION_SOURCES = {
    'package-lock.json', 'package.json', 'src/handlers/push.ts', 'src/index.ts',
    'src/repositories/registrations.ts', 'src/validation.ts',
    'scripts/qualify_rendezvous_product_build.mjs',
}
ORDINARY_PUSH_REVOCATION_REFERENCES = {
    'coordinator/host-app-wake/source-manifest.json',
    'coordinator/installation-principal/source-manifest.json',
    'coordinator/installation-registry/source-manifest.json',
    'coordinator/principal-possession/source-manifest.json',
    'coordinator/rich-delivery/source-manifest.json',
    'coordinator/rich-session/source-manifest.json',
    'coordinator/worker-do/source-manifest.json',
    'coordinator/host-app-wake-receiving/runtime/source-inputs.json',
    'qualification/watch-moment/source-manifest.json', 'src/types.ts',
}
ORDINARY_PUSH_REVOCATION_ADDITIONS = {
    'migrations/0024_ordinary_push_revocations.sql',
    'qualification/rendezvous/compatible-runtime-dependency-provenance-v10.json',
}
SOURCE_PROVENANCE.update(ordinary_push_revocation_delta_sha256=ORDINARY_PUSH_REVOCATION_PIN,
                         ordinary_push_revocation_source_map_sha256=ORDINARY_PUSH_REVOCATION_MAP)


def ordinary_push_revocation_delta():
    delta = pinned_working_proof(ORDINARY_PUSH_REVOCATION_PATH, ORDINARY_PUSH_REVOCATION_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes',
                           'reference_additions', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORDINARY_PUSH_REVOCATION_SOURCE_ONLY'
            and delta['base_source'] == '30c75a09a0c3d8038a54af13cd94a62f3a25f117'
            and delta['baseline_source_map_sha256'] == APPLE_PUSH_DELIVERY_MAP
            and delta['effective_source_map_sha256'] == ORDINARY_PUSH_REVOCATION_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == ORDINARY_PUSH_REVOCATION_SOURCES
            and set(delta['reference_changes']) == ORDINARY_PUSH_REVOCATION_REFERENCES
            and set(delta['reference_additions']) == ORDINARY_PUSH_REVOCATION_ADDITIONS)
    return delta


ORDINARY_PUSH_CAPABILITY_PATH = 'docs/rendezvous/ordinary-push-receipt-capability-source-delta-v1.json'
ORDINARY_PUSH_CAPABILITY_PIN = '80de025779229233007cc6f53a25de37661449686655331a888c30b27992c677'
ORDINARY_PUSH_CAPABILITY_MAP = '66ebee76d642f15b9451926aa89afe9a25a912da5305c1eb554ff52d70576eb5'
ORDINARY_PUSH_CAPABILITY_SOURCES = {'src/repositories/registrations.ts', 'src/validation.ts'}
ORDINARY_PUSH_CAPABILITY_REFERENCES = {
    'coordinator/host-app-wake-receiving/runtime/source-inputs.json',
    'qualification/watch-moment/source-manifest.json', 'src/types.ts',
}
ORDINARY_PUSH_CAPABILITY_ADDITIONS = {'migrations/0025_ordinary_push_receipt_capability.sql'}
SOURCE_PROVENANCE.update(ordinary_push_receipt_capability_delta_sha256=ORDINARY_PUSH_CAPABILITY_PIN,
                         ordinary_push_receipt_capability_source_map_sha256=ORDINARY_PUSH_CAPABILITY_MAP)


def ordinary_push_capability_delta():
    delta = pinned_working_proof(ORDINARY_PUSH_CAPABILITY_PATH, ORDINARY_PUSH_CAPABILITY_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes',
                           'reference_additions', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORDINARY_PUSH_RECEIPT_COMPATIBILITY_SOURCE_ONLY'
            and delta['base_source'] == 'aaa42b426defef9806ea9aa5a0fd74c2efa21ab2'
            and delta['baseline_source_map_sha256'] == ORDINARY_PUSH_REVOCATION_MAP
            and delta['effective_source_map_sha256'] == ORDINARY_PUSH_CAPABILITY_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == ORDINARY_PUSH_CAPABILITY_SOURCES
            and set(delta['reference_changes']) == ORDINARY_PUSH_CAPABILITY_REFERENCES
            and set(delta['reference_additions']) == ORDINARY_PUSH_CAPABILITY_ADDITIONS)
    return delta


HOST_WAKE_CONSENT_EFFECT_PATH = 'docs/rendezvous/host-wake-consent-effect-source-delta-v1.json'
HOST_WAKE_CONSENT_EFFECT_PIN = 'e2d53b5f78ff2c7a327d9142027e9f4a10a2513214f70280efd203c4bc6be476'
HOST_WAKE_CONSENT_EFFECT_MAP = 'f1844b46e88f724fe5eb5e7490268c61eda95398f5b7223b3501794b2b2b258d'
HOST_WAKE_CONSENT_EFFECT_SOURCES = {
    'coordinator/host-app-wake-receiving/native-policy-store.ts',
    'coordinator/host-app-wake-receiving/service.ts',
}
HOST_WAKE_CONSENT_EFFECT_REFERENCES = {'coordinator/host-app-wake-receiving/runtime/source-inputs.json'}
SOURCE_PROVENANCE.update(host_wake_consent_effect_delta_sha256=HOST_WAKE_CONSENT_EFFECT_PIN,
                         host_wake_consent_effect_source_map_sha256=HOST_WAKE_CONSENT_EFFECT_MAP)


def host_wake_consent_effect_delta():
    delta = pinned_working_proof(HOST_WAKE_CONSENT_EFFECT_PATH, HOST_WAKE_CONSENT_EFFECT_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes',
                           'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_HOST_WAKE_CONSENT_EFFECT_FENCE_SOURCE_ONLY'
            and delta['base_source'] == 'ce3f0a3d5617123df12b35f8c1f70f00208b868b'
            and delta['baseline_source_map_sha256'] == ORDINARY_PUSH_CAPABILITY_MAP
            and delta['effective_source_map_sha256'] == HOST_WAKE_CONSENT_EFFECT_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == HOST_WAKE_CONSENT_EFFECT_SOURCES
            and set(delta['reference_changes']) == HOST_WAKE_CONSENT_EFFECT_REFERENCES)
    return delta


PRIVATE_MOMENT_API_BINDING_PATH = 'docs/rendezvous/private-moment-api-binding-source-delta-v1.json'
PRIVATE_MOMENT_API_BINDING_PIN = '4b76a387e21da81b9c6ab28928f9ff1049e580cbb5515ebfb534ee4b2d678cfd'
PRIVATE_MOMENT_API_BINDING_MAP = 'e126672afe1da0acc1683a30ee6049df8e975c0fedde92ad4227227827037143'
PRIVATE_MOMENT_API_BINDING_SOURCES = {
    'qualification/rendezvous/vitest.product-composition.config.mts',
    'rendezvous-build-inputs.json',
    'vitest.config.mts',
    'wrangler.jsonc',
}
PRIVATE_MOMENT_API_BINDING_REFERENCES = {
    'coordinator/host-app-wake/source-manifest.json',
    'coordinator/installation-principal/source-manifest.json',
    'coordinator/installation-registry/source-manifest.json',
    'coordinator/principal-possession/source-manifest.json',
    'coordinator/rich-session/source-manifest.json',
    'qualification/watch-moment/source-manifest.json',
    'wrangler.jsonc',
}
SOURCE_PROVENANCE.update(private_moment_api_binding_delta_sha256=PRIVATE_MOMENT_API_BINDING_PIN,
                         private_moment_api_binding_source_map_sha256=PRIVATE_MOMENT_API_BINDING_MAP)


def private_moment_api_binding_delta():
    delta = pinned_working_proof(PRIVATE_MOMENT_API_BINDING_PATH, PRIVATE_MOMENT_API_BINDING_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes',
                           'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_PRIVATE_MOMENT_API_BINDING_SOURCE_ONLY'
            and delta['base_source'] == '4f3b55661cfd382879ab4a9bb216b87f5e6084fa'
            and delta['baseline_source_map_sha256'] == HOST_WAKE_CONSENT_EFFECT_MAP
            and delta['effective_source_map_sha256'] == PRIVATE_MOMENT_API_BINDING_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == PRIVATE_MOMENT_API_BINDING_SOURCES
            and set(delta['reference_changes']) == PRIVATE_MOMENT_API_BINDING_REFERENCES)
    return delta


FOUNDATION_PUSH_LOCALE_PATH = 'docs/rendezvous/foundation-push-locale-source-delta-v1.json'
FOUNDATION_PUSH_LOCALE_PIN = 'b5b2d6e6e64afbb2747b1e3bf6da3d0c2e536a4725640fb98996adebc32e850d'
FOUNDATION_PUSH_LOCALE_MAP = '9cf5f1844ec3f35606c8c5099dbbe117058a8d9ce1408859c3521f7600c0a2e1'
FOUNDATION_PUSH_LOCALE_SOURCE = 'src/messages.ts'
SOURCE_PROVENANCE.update(foundation_push_locale_delta_sha256=FOUNDATION_PUSH_LOCALE_PIN,
                         foundation_push_locale_source_map_sha256=FOUNDATION_PUSH_LOCALE_MAP)


def foundation_push_locale_delta():
    delta = pinned_working_proof(FOUNDATION_PUSH_LOCALE_PATH, FOUNDATION_PUSH_LOCALE_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_FOUNDATION_PUSH_LOCALE_SOURCE_ONLY'
            and delta['base_source'] == '5baf4a3a75626aff6e1307ad294ea6b5513a15f5'
            and delta['baseline_source_map_sha256'] == PRIVATE_MOMENT_API_BINDING_MAP
            and delta['effective_source_map_sha256'] == FOUNDATION_PUSH_LOCALE_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == {FOUNDATION_PUSH_LOCALE_SOURCE}
            and set(delta['reference_changes']) == {
                'coordinator/host-app-wake-receiving/runtime/source-inputs.json',
                'qualification/watch-moment/source-manifest.json'})
    return delta


HOST_WAKE_INTENT_DISPATCH_PATH = 'docs/rendezvous/host-wake-intent-dispatch-source-delta-v1.json'
HOST_WAKE_INTENT_DISPATCH_PIN = '990db5eed5cd333bf67487e604d0942559dc372c4baec07ea76ab83afe25f326'
HOST_WAKE_INTENT_DISPATCH_MAP = 'dbe5c91ea6d4803f034a70f6302e6b3571601dbca536eccc8c057ae57437d862'
HOST_WAKE_INTENT_DISPATCH_SOURCE = 'src/host-wake-receiving/dispatch.ts'
SOURCE_PROVENANCE.update(host_wake_intent_dispatch_delta_sha256=HOST_WAKE_INTENT_DISPATCH_PIN,
                         host_wake_intent_dispatch_source_map_sha256=HOST_WAKE_INTENT_DISPATCH_MAP)


def host_wake_intent_dispatch_delta():
    delta = pinned_working_proof(HOST_WAKE_INTENT_DISPATCH_PATH, HOST_WAKE_INTENT_DISPATCH_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_HOST_WAKE_INTENT_DISPATCH_SOURCE_ONLY'
            and delta['base_source'] == 'b2c2411ca4d9bb6a2ceb896a532fc427780df932'
            and delta['baseline_source_map_sha256'] == FOUNDATION_PUSH_LOCALE_MAP
            and delta['effective_source_map_sha256'] == HOST_WAKE_INTENT_DISPATCH_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == {HOST_WAKE_INTENT_DISPATCH_SOURCE})
    return delta


NATIVE_WIDGET_TESTFLIGHT_PATH = 'docs/rendezvous/native-widget-testflight-source-delta-v1.json'
NATIVE_WIDGET_TESTFLIGHT_PIN = '9f41e67de2b0e886d4d14028ea14dc572f9daf90423c53149c8390db22120a77'
NATIVE_WIDGET_TESTFLIGHT_MAP = 'da27d626aa66386aa48df17b7a7b47c02153724715920293d7c66223764484ae'
NATIVE_WIDGET_TESTFLIGHT_SOURCES = {'src/native-push/installation-policy.ts', 'src/native-push/installation-first-key.ts', 'src/native-push/installation-surface-enrol.ts', 'src/native-push/installation-reauthorization.ts'}
SOURCE_PROVENANCE.update(native_widget_testflight_delta_sha256=NATIVE_WIDGET_TESTFLIGHT_PIN,
                         native_widget_testflight_source_map_sha256=NATIVE_WIDGET_TESTFLIGHT_MAP)


def native_widget_testflight_delta():
    delta = pinned_working_proof(NATIVE_WIDGET_TESTFLIGHT_PATH, NATIVE_WIDGET_TESTFLIGHT_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_NATIVE_WIDGET_TESTFLIGHT_SOURCE_ONLY'
            and delta['base_source'] == 'b9903ba35314d2dd8a14e2910f6bfc156ffdf0c7'
            and delta['baseline_source_map_sha256'] == HOST_WAKE_INTENT_DISPATCH_MAP
            and delta['effective_source_map_sha256'] == NATIVE_WIDGET_TESTFLIGHT_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == NATIVE_WIDGET_TESTFLIGHT_SOURCES)
    return delta


LIVE_ACTIVITY_RELAY_PATH = 'docs/rendezvous/live-activity-relay-authority-source-delta-v1.json'
LIVE_ACTIVITY_RELAY_PIN = '0caca20eba2f644bec2ee50b2c57fff070006fbdc390aebb8e9975153fad60a5'
LIVE_ACTIVITY_RELAY_MAP = 'e924c8632d85db7d9dfc80a215e6066c8e3a1365dbf80959ac3e5edeb38431b9'
LIVE_ACTIVITY_RELAY_SOURCE = 'src/surface-push/handler.ts'
SOURCE_PROVENANCE.update(live_activity_relay_delta_sha256=LIVE_ACTIVITY_RELAY_PIN,
                         live_activity_relay_source_map_sha256=LIVE_ACTIVITY_RELAY_MAP)


def live_activity_relay_delta():
    delta = pinned_working_proof(LIVE_ACTIVITY_RELAY_PATH, LIVE_ACTIVITY_RELAY_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_LIVE_ACTIVITY_RELAY_AUTHORITY_SOURCE_ONLY'
            and delta['base_source'] == 'e1572d3d822db10bf84ca5dc730cf2fc1f595bfd'
            and delta['baseline_source_map_sha256'] == NATIVE_WIDGET_TESTFLIGHT_MAP
            and delta['effective_source_map_sha256'] == LIVE_ACTIVITY_RELAY_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == {LIVE_ACTIVITY_RELAY_SOURCE})
    return delta


ASK_DJ_CREDENTIAL_FENCE_PATH = 'docs/rendezvous/ask-dj-install-credential-fence-source-delta-v1.json'
ASK_DJ_CREDENTIAL_FENCE_PIN = '7860257a8b459676de6d07110b0abad259a1f349b0849a02b1f6edb8b8aaff31'
ASK_DJ_CREDENTIAL_FENCE_MAP = 'f6a081ff1f67a0e289341dcc09349602159652070b1a697a0857232fa1312e59'
SOURCE_PROVENANCE.update(ask_dj_install_credential_fence_delta_sha256=ASK_DJ_CREDENTIAL_FENCE_PIN,
                         ask_dj_install_credential_fence_source_map_sha256=ASK_DJ_CREDENTIAL_FENCE_MAP)


def ask_dj_credential_fence_delta():
    delta = pinned_working_proof(ASK_DJ_CREDENTIAL_FENCE_PATH, ASK_DJ_CREDENTIAL_FENCE_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ASK_DJ_INSTALL_CREDENTIAL_FENCE_SOURCE_ONLY'
            and delta['base_source'] == '3ef84225736e5eac9d60e4e001733ec1128b3c6f'
            and delta['baseline_source_map_sha256'] == LIVE_ACTIVITY_RELAY_MAP
            and delta['effective_source_map_sha256'] == ASK_DJ_CREDENTIAL_FENCE_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == APPLE_PUSH_ROUTING_FILES)
    return delta


HOST_WAKE_DISPATCH_CONSENT_PATH = 'docs/rendezvous/host-wake-dispatch-consent-source-delta-v1.json'
HOST_WAKE_DISPATCH_CONSENT_PIN = 'b072cb9d3c44fea45b7d4b3e7ec3772401a1efc4ba5e3a28a8f03a5c85a9edff'
HOST_WAKE_DISPATCH_CONSENT_MAP = 'f5ffa053fcdb72c44c05d8c581f2d87b4645d6d5263289f30e1574cda07f6a05'
HOST_WAKE_DISPATCH_CONSENT_SOURCES = {
    'coordinator/host-app-wake-receiving/source-backend.ts',
    'coordinator/host-app-wake-receiving/target-transport.ts',
}
HOST_WAKE_DISPATCH_CONSENT_REFERENCES = {'coordinator/host-app-wake-receiving/runtime/source-inputs.json'}
SOURCE_PROVENANCE.update(host_wake_dispatch_consent_delta_sha256=HOST_WAKE_DISPATCH_CONSENT_PIN,
                         host_wake_dispatch_consent_source_map_sha256=HOST_WAKE_DISPATCH_CONSENT_MAP)


def host_wake_dispatch_consent_delta():
    delta = pinned_working_proof(HOST_WAKE_DISPATCH_CONSENT_PATH, HOST_WAKE_DISPATCH_CONSENT_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_HOST_WAKE_DISPATCH_CONSENT_SOURCE_ONLY'
            and delta['base_source'] == '05bd9c4bd88e113271cf8f44951326f5f949a038'
            and delta['baseline_source_map_sha256'] == ASK_DJ_CREDENTIAL_FENCE_MAP
            and delta['effective_source_map_sha256'] == HOST_WAKE_DISPATCH_CONSENT_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == HOST_WAKE_DISPATCH_CONSENT_SOURCES
            and set(delta['reference_changes']) == HOST_WAKE_DISPATCH_CONSENT_REFERENCES)
    return delta



NEUTRAL_PAIRED_RUNTIME_PATH = 'docs/rendezvous/neutral-paired-runtime-source-delta-v1.json'
NEUTRAL_PAIRED_RUNTIME_PIN = '9a729397b291f4cb3cf255adb60ff93c77f00d83079f1f1824e321eb20e01089'
NEUTRAL_PAIRED_RUNTIME_MAP = 'ca394fa1fc4b028c1366db7fda8ac36a6726d1a58dc03af6d6f5b35d6bd04ed9'
NEUTRAL_PAIRED_RUNTIME_SOURCE = 'src/native-push/installation-dispatch.ts'
NEUTRAL_PAIRED_RUNTIME_ADDITIONS = {
    'src/native-push/paired-transport.ts', 'src/host-wake-receiving/ordinary-distribution.ts',
}
NEUTRAL_PAIRED_RUNTIME_REFERENCES = {
    'migrations/0026_ordinary_host_wake_distributions.sql', 'migrations/0027_native_paired_transport.sql',
}
SOURCE_PROVENANCE.update(neutral_paired_runtime_delta_sha256=NEUTRAL_PAIRED_RUNTIME_PIN,
                         neutral_paired_runtime_source_map_sha256=NEUTRAL_PAIRED_RUNTIME_MAP)


def neutral_paired_runtime_delta():
    delta = pinned_working_proof(NEUTRAL_PAIRED_RUNTIME_PATH, NEUTRAL_PAIRED_RUNTIME_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'source_additions',
                           'reference_additions', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_NEUTRAL_PAIRED_RUNTIME_SOURCE_ONLY'
            and delta['base_source'] == '2bd421bac7284025750dbcad79d388cab972d1f7'
            and delta['baseline_source_map_sha256'] == HOST_WAKE_DISPATCH_CONSENT_MAP
            and delta['effective_source_map_sha256'] == NEUTRAL_PAIRED_RUNTIME_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == {NEUTRAL_PAIRED_RUNTIME_SOURCE}
            and set(delta['source_additions']) == NEUTRAL_PAIRED_RUNTIME_ADDITIONS
            and set(delta['reference_additions']) == NEUTRAL_PAIRED_RUNTIME_REFERENCES)
    return delta



ORDINARY_ACTIVITYKIT_RUNTIME_PATH = 'docs/rendezvous/ordinary-activitykit-runtime-source-delta-v1.json'
ORDINARY_ACTIVITYKIT_RUNTIME_PIN = 'd9180fb4c4737e8a9fa2fd1bc941feab8cab96b17cac4d07be0053cbacd1f66c'
ORDINARY_ACTIVITYKIT_RUNTIME_MAP = '5e1834aadfeb74000bb5e6c4a333e9febb8a556766a63bd3ac7d7c357df4709c'
ORDINARY_ACTIVITYKIT_RUNTIME_SOURCE = 'src/index.ts'
ORDINARY_ACTIVITYKIT_RUNTIME_ADDITIONS = {
    'src/live-activity/ordinary-runtime.ts', 'src/live-activity/ordinary-target.ts',
    'src/live-activity/ordinary-end.ts', 'src/live-activity/ordinary-target-wire.ts',
    'src/surface-push/rich-activity-fragments.ts',
}
ORDINARY_ACTIVITYKIT_RUNTIME_REFERENCES = {'migrations/0028_ordinary_activity_targets.sql'}
SOURCE_PROVENANCE.update(ordinary_activitykit_runtime_delta_sha256=ORDINARY_ACTIVITYKIT_RUNTIME_PIN,
                         ordinary_activitykit_runtime_source_map_sha256=ORDINARY_ACTIVITYKIT_RUNTIME_MAP)


def ordinary_activitykit_runtime_delta():
    delta = pinned_working_proof(ORDINARY_ACTIVITYKIT_RUNTIME_PATH, ORDINARY_ACTIVITYKIT_RUNTIME_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'source_additions',
                           'reference_additions', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORDINARY_ACTIVITYKIT_RUNTIME_SOURCE_ONLY'
            and delta['base_source'] == 'bfb816377c11281f5aa6a93521f56ad21c6fe9ff'
            and delta['baseline_source_map_sha256'] == NEUTRAL_PAIRED_RUNTIME_MAP
            and delta['effective_source_map_sha256'] == ORDINARY_ACTIVITYKIT_RUNTIME_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == {ORDINARY_ACTIVITYKIT_RUNTIME_SOURCE}
            and set(delta['source_additions']) == ORDINARY_ACTIVITYKIT_RUNTIME_ADDITIONS
            and set(delta['reference_additions']) == ORDINARY_ACTIVITYKIT_RUNTIME_REFERENCES)
    return delta


def read_before_ordinary_activitykit_runtime(name):
    raw = read_before_ordinary_host_wake_runtime(name)
    if name != ORDINARY_ACTIVITYKIT_RUNTIME_SOURCE:
        return raw
    return restore_pinned_dependency_input(raw, ordinary_activitykit_runtime_delta()['changes'][name])


ORDINARY_HOST_WAKE_RUNTIME_PATH = 'docs/rendezvous/ordinary-host-wake-runtime-source-delta-v1.json'
ORDINARY_HOST_WAKE_RUNTIME_PIN = '54d5ad81ce56ce7d8c203fc543acf3e4751f858192a08eadffec9b37da3f1779'
ORDINARY_HOST_WAKE_RUNTIME_MAP = '2d853fc76c2d003959b51df1440a75312507c18c3d16acc5381cfc575b853940'
ORDINARY_HOST_WAKE_RUNTIME_SOURCE = 'src/host-wake-receiving/dispatch.ts'
ORDINARY_HOST_WAKE_RUNTIME_ADDITIONS = {
    'src/host-wake-receiving/ordinary-issuer.ts',
    'src/host-wake-receiving/ordinary-native-role.ts',
    'src/host-wake-receiving/ordinary-paired-witness.ts',
    'src/host-wake-receiving/ordinary-runtime.ts',
    'src/host-wake-receiving/ordinary-target.ts',
    'src/host-wake-receiving/ordinary-wake.ts',
}
ORDINARY_HOST_WAKE_RUNTIME_REFERENCES = {'migrations/0029_ordinary_host_wake.sql'}
SOURCE_PROVENANCE.update(ordinary_host_wake_runtime_delta_sha256=ORDINARY_HOST_WAKE_RUNTIME_PIN,
                         ordinary_host_wake_runtime_source_map_sha256=ORDINARY_HOST_WAKE_RUNTIME_MAP)


def ordinary_host_wake_runtime_delta():
    delta = pinned_working_proof(ORDINARY_HOST_WAKE_RUNTIME_PATH, ORDINARY_HOST_WAKE_RUNTIME_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'source_additions',
                           'reference_additions', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORDINARY_HOST_WAKE_RUNTIME_SOURCE_ONLY'
            and delta['base_source'] == 'a53191ab237fe38081f25df307d9f9638f15a477'
            and delta['baseline_source_map_sha256'] == ORDINARY_ACTIVITYKIT_RUNTIME_MAP
            and delta['effective_source_map_sha256'] == ORDINARY_HOST_WAKE_RUNTIME_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == {ORDINARY_HOST_WAKE_RUNTIME_SOURCE}
            and set(delta['source_additions']) == ORDINARY_HOST_WAKE_RUNTIME_ADDITIONS
            and set(delta['reference_additions']) == ORDINARY_HOST_WAKE_RUNTIME_REFERENCES)
    return delta


def read_before_ordinary_host_wake_runtime(name):
    raw = read_before_portable_moments_runtime(name)
    if name != ORDINARY_HOST_WAKE_RUNTIME_SOURCE:
        return raw
    return restore_pinned_dependency_input(raw, ordinary_host_wake_runtime_delta()['changes'][name])


PORTABLE_MOMENTS_RUNTIME_PATH = 'docs/rendezvous/portable-moments-runtime-source-delta-v1.json'
PORTABLE_MOMENTS_RUNTIME_PIN = 'a2ef093b7f592b549f25eba225056b0a754038d2b8b05a348c100008cdb99fec'
PORTABLE_MOMENTS_RUNTIME_MAP = '067108e6aea6007cd5dcc8dc4874ee63ba7d009f28f265759260d66cce641a53'
PORTABLE_MOMENTS_RUNTIME_SOURCE = 'src/index.ts'
PORTABLE_MOMENTS_RUNTIME_ADDITIONS = {'src/watch-moment/outbound-proof.ts', 'src/watch-moment/portable-composition.ts'}
PORTABLE_MOMENTS_RUNTIME_REFERENCES = {'migrations/0030_portable_moment_outbound_challenges.sql'}
SOURCE_PROVENANCE.update(portable_moments_runtime_delta_sha256=PORTABLE_MOMENTS_RUNTIME_PIN,
                         portable_moments_runtime_source_map_sha256=PORTABLE_MOMENTS_RUNTIME_MAP)


def portable_moments_runtime_delta():
    delta = pinned_working_proof(PORTABLE_MOMENTS_RUNTIME_PATH, PORTABLE_MOMENTS_RUNTIME_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'source_additions',
                           'reference_additions', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_PORTABLE_MOMENTS_RUNTIME_SOURCE_ONLY'
            and delta['base_source'] == '7421332de4e6d0321376ffc2f470a4ac1dbc706d'
            and delta['baseline_source_map_sha256'] == ORDINARY_HOST_WAKE_RUNTIME_MAP
            and delta['effective_source_map_sha256'] == PORTABLE_MOMENTS_RUNTIME_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == {PORTABLE_MOMENTS_RUNTIME_SOURCE}
            and set(delta['source_additions']) == PORTABLE_MOMENTS_RUNTIME_ADDITIONS
            and set(delta['reference_additions']) == PORTABLE_MOMENTS_RUNTIME_REFERENCES)
    return delta


def read_before_portable_moments_runtime(name):
    raw = read_before_ordinary_alert_runtime(name)
    if name != PORTABLE_MOMENTS_RUNTIME_SOURCE:
        return raw
    return restore_pinned_dependency_input(raw, portable_moments_runtime_delta()['changes'][name])


ORDINARY_ALERT_RUNTIME_PATH = 'docs/rendezvous/ordinary-alert-runtime-source-delta-v1.json'
ORDINARY_ALERT_RUNTIME_PIN = '343a757d267c781c596fdd0050a57c89eb58dfab8766f13d1c1afde6341e6413'
ORDINARY_ALERT_RUNTIME_MAP = '65e5f9b66e1e18415ec2038ce8f25d212b94c4387bd61e76223effdc1acfb8c9'
ORDINARY_ALERT_RUNTIME_SOURCE = 'src/index.ts'
ORDINARY_ALERT_RUNTIME_ADDITIONS = {'src/ordinary-alerts/consent.ts', 'src/ordinary-alerts/runtime.ts'}
ORDINARY_ALERT_RUNTIME_REFERENCES = {'migrations/0031_ordinary_alert_consent.sql',
                                     'migrations/0032_ordinary_alert_profile_bindings.sql'}
SOURCE_PROVENANCE.update(ordinary_alert_runtime_delta_sha256=ORDINARY_ALERT_RUNTIME_PIN,
                         ordinary_alert_runtime_source_map_sha256=ORDINARY_ALERT_RUNTIME_MAP)


def ordinary_alert_runtime_delta():
    delta = pinned_working_proof(ORDINARY_ALERT_RUNTIME_PATH, ORDINARY_ALERT_RUNTIME_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'source_additions',
                           'reference_additions', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORDINARY_ALERT_RUNTIME_SOURCE_ONLY'
            and delta['base_source'] == 'e6b7cb11b01584b0d6db955e26cab70d33ff0dfb'
            and delta['baseline_source_map_sha256'] == PORTABLE_MOMENTS_RUNTIME_MAP
            and delta['effective_source_map_sha256'] == ORDINARY_ALERT_RUNTIME_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == {ORDINARY_ALERT_RUNTIME_SOURCE}
            and set(delta['source_additions']) == ORDINARY_ALERT_RUNTIME_ADDITIONS
            and set(delta['reference_additions']) == ORDINARY_ALERT_RUNTIME_REFERENCES)
    return delta


def read_before_ordinary_alert_runtime(name):
    raw = read_before_ordinary_ask_dj_outbound(name)
    if name != ORDINARY_ALERT_RUNTIME_SOURCE:
        return raw
    return restore_pinned_dependency_input(raw, ordinary_alert_runtime_delta()['changes'][name])


ORDINARY_ALERT_ROTATION_PATH = 'docs/rendezvous/ordinary-alert-recipient-rotation-source-delta-v1.json'
ORDINARY_ALERT_ROTATION_PIN = 'b5e5c51a189ceb3f628973eedeb09099f32883db6b66d736b532f733d0b65577'
ORDINARY_ALERT_ROTATION_MAP = '2e2e2d90a70d91ad1c2d4a2365eb817aae79298857657425f380fd9baeaf88d3'
ORDINARY_ALERT_ROTATION_SOURCE = 'src/ordinary-alerts/consent.ts'
ORDINARY_ALERT_ROTATION_REFERENCES = {'migrations/0033_ordinary_alert_recipient_rotations.sql'}
SOURCE_PROVENANCE.update(ordinary_alert_rotation_delta_sha256=ORDINARY_ALERT_ROTATION_PIN,
                         ordinary_alert_rotation_source_map_sha256=ORDINARY_ALERT_ROTATION_MAP)


def ordinary_alert_rotation_delta():
    delta = pinned_working_proof(ORDINARY_ALERT_ROTATION_PATH, ORDINARY_ALERT_ROTATION_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_additions',
                           'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORDINARY_ALERT_RECIPIENT_ROTATION_SOURCE_ONLY'
            and delta['base_source'] == 'd44050b42c230b3462f5caa1fe365259eeb5a99b'
            and delta['baseline_source_map_sha256'] == ORDINARY_ALERT_RUNTIME_MAP
            and delta['effective_source_map_sha256'] == ORDINARY_ALERT_ROTATION_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == {ORDINARY_ALERT_ROTATION_SOURCE}
            and set(delta['reference_additions']) == ORDINARY_ALERT_ROTATION_REFERENCES)
    return delta


def read_before_ordinary_alert_rotation(name):
    raw = read_before_ordinary_alert_reacquisition(name)
    if name != ORDINARY_ALERT_ROTATION_SOURCE:
        return raw
    return restore_pinned_dependency_input(raw, ordinary_alert_rotation_delta()['changes'][name])


ORDINARY_HOST_WAKE_ORIGIN_PATH = 'docs/rendezvous/ordinary-host-wake-origin-source-delta-v1.json'
ORDINARY_HOST_WAKE_ORIGIN_PIN = '2d2e51303af0020de89e802c07ac7477dedf3601272aa1a7a1ddea9f0c776a8b'
ORDINARY_HOST_WAKE_ORIGIN_MAP = '088b24c5980704419a485217900a8b90d0e2c6cd0751779025ab8364363e471a'
ORDINARY_HOST_WAKE_ORIGIN_CHANGES = {'src/host-wake-receiving/ordinary-wake.ts', 'src/host-wake-receiving/ordinary-runtime.ts', 'src/host-wake-receiving/ordinary-target.ts'}
ORDINARY_HOST_WAKE_ORIGIN_ADDITIONS = {'src/host-wake-receiving/ordinary-origin-wire.ts', 'src/host-wake-receiving/ordinary-origin.ts'}
ORDINARY_HOST_WAKE_ORIGIN_REFERENCES = {'migrations/0034_ordinary_host_wake_origin.sql'}
SOURCE_PROVENANCE.update(ordinary_host_wake_origin_delta_sha256=ORDINARY_HOST_WAKE_ORIGIN_PIN,
                         ordinary_host_wake_origin_source_map_sha256=ORDINARY_HOST_WAKE_ORIGIN_MAP)


def ordinary_host_wake_origin_delta():
    delta = pinned_working_proof(ORDINARY_HOST_WAKE_ORIGIN_PATH, ORDINARY_HOST_WAKE_ORIGIN_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'source_additions',
                           'reference_additions', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORDINARY_HOST_WAKE_ORIGIN_SOURCE_ONLY'
            and delta['base_source'] == '371f4b60fe1f9f293d1af74f080cd64800180be7'
            and delta['baseline_source_map_sha256'] == ORDINARY_ALERT_ROTATION_MAP
            and delta['effective_source_map_sha256'] == ORDINARY_HOST_WAKE_ORIGIN_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == ORDINARY_HOST_WAKE_ORIGIN_CHANGES
            and set(delta['source_additions']) == ORDINARY_HOST_WAKE_ORIGIN_ADDITIONS
            and set(delta['reference_additions']) == ORDINARY_HOST_WAKE_ORIGIN_REFERENCES)
    return delta


def read_before_ordinary_host_wake_origin(name):
    raw = read_before_ordinary_host_wake_target_policy(name)
    if name not in ORDINARY_HOST_WAKE_ORIGIN_CHANGES:
        return raw
    return restore_pinned_dependency_input(raw, ordinary_host_wake_origin_delta()['changes'][name])


ORDINARY_ALERT_DELIVERY_PATH = 'docs/rendezvous/ordinary-alert-delivery-source-delta-v1.json'
ORDINARY_ALERT_DELIVERY_PIN = 'e4dcbf410defeeda605cb4b32e551a42a380d50d8d47a151c2d67c89916cbe3e'
ORDINARY_ALERT_DELIVERY_MAP = '14af3117060ddcd9294ce8d53308d3f4127f57d2648f547159a70a1ac91764f7'
ORDINARY_ALERT_DELIVERY_SOURCES = PORTABLE_MOMENTS_RUNTIME_ADDITIONS
ORDINARY_ALERT_DELIVERY_ADDITIONS = {'src/ordinary-alerts/delivery.ts'}
SOURCE_PROVENANCE.update(ordinary_alert_delivery_delta_sha256=ORDINARY_ALERT_DELIVERY_PIN,
                         ordinary_alert_delivery_source_map_sha256=ORDINARY_ALERT_DELIVERY_MAP)


def ordinary_alert_delivery_delta():
    delta = pinned_working_proof(ORDINARY_ALERT_DELIVERY_PATH, ORDINARY_ALERT_DELIVERY_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'source_additions',
                           'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORDINARY_ALERT_DELIVERY_SOURCE_ONLY'
            and delta['base_source'] == '889423b21717e8a32624e1d7b7eaa50dcf25e0c8'
            and delta['baseline_source_map_sha256'] == ORDINARY_HOST_WAKE_ORIGIN_MAP
            and delta['effective_source_map_sha256'] == ORDINARY_ALERT_DELIVERY_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == ORDINARY_ALERT_DELIVERY_SOURCES
            and set(delta['source_additions']) == ORDINARY_ALERT_DELIVERY_ADDITIONS)
    return delta


def read_before_ordinary_alert_delivery(name):
    raw = read_before_ordinary_apple_push_production(name)
    if name not in ORDINARY_ALERT_DELIVERY_SOURCES:
        return raw
    return restore_pinned_dependency_input(raw, ordinary_alert_delivery_delta()['changes'][name])


ORDINARY_ALERT_REACQUISITION_PATH = 'docs/rendezvous/ordinary-alert-recipient-reacquisition-source-delta-v1.json'
ORDINARY_ALERT_REACQUISITION_PIN = '6a20ad2888f1094577fd27bdd4cc2d12acdce00d1f25d72e1ba7961928765523'
ORDINARY_ALERT_REACQUISITION_MAP = 'c10930d0676db4e41af92b07ed5079974d5ed7ceb7c1cb90edfff045c88ed59d'
ORDINARY_ALERT_REACQUISITION_SOURCE = ORDINARY_ALERT_ROTATION_SOURCE
SOURCE_PROVENANCE.update(ordinary_alert_reacquisition_delta_sha256=ORDINARY_ALERT_REACQUISITION_PIN,
                         ordinary_alert_reacquisition_source_map_sha256=ORDINARY_ALERT_REACQUISITION_MAP)


def ordinary_alert_reacquisition_delta():
    delta = pinned_working_proof(ORDINARY_ALERT_REACQUISITION_PATH, ORDINARY_ALERT_REACQUISITION_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORDINARY_ALERT_RECIPIENT_REACQUISITION_SOURCE_ONLY'
            and delta['base_source'] == '7927ef959f27cec633c33b5452b18c9dad608b89'
            and delta['baseline_source_map_sha256'] == ORDINARY_ALERT_DELIVERY_MAP
            and delta['effective_source_map_sha256'] == ORDINARY_ALERT_REACQUISITION_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == {ORDINARY_ALERT_REACQUISITION_SOURCE})
    return delta


def read_before_ordinary_alert_reacquisition(name):
    raw = read_before_ordinary_ask_dj_outbound(name)
    if name != ORDINARY_ALERT_REACQUISITION_SOURCE:
        return raw
    return restore_pinned_dependency_input(raw, ordinary_alert_reacquisition_delta()['changes'][name])


ORDINARY_HOST_WAKE_TARGET_POLICY_PATH = 'docs/rendezvous/ordinary-host-wake-target-policy-source-delta-v1.json'
ORDINARY_HOST_WAKE_TARGET_POLICY_PIN = '18088d1d4901f8d9ddc35a8904d298b769cf5240c1dea5c27970976e564326b2'
ORDINARY_HOST_WAKE_TARGET_POLICY_MAP = '9be67c170fd32e6397cac388caf9eb45e9337a471ea7410ac49a17bc119d7fef'
ORDINARY_HOST_WAKE_TARGET_POLICY_CHANGES = {
    'src/host-wake-receiving/ordinary-distribution.ts',
    'src/host-wake-receiving/ordinary-runtime.ts',
    'src/host-wake-receiving/ordinary-target.ts',
}
SOURCE_PROVENANCE.update(ordinary_host_wake_target_policy_delta_sha256=ORDINARY_HOST_WAKE_TARGET_POLICY_PIN,
                         ordinary_host_wake_target_policy_source_map_sha256=ORDINARY_HOST_WAKE_TARGET_POLICY_MAP)


def ordinary_host_wake_target_policy_delta():
    delta = pinned_working_proof(ORDINARY_HOST_WAKE_TARGET_POLICY_PATH, ORDINARY_HOST_WAKE_TARGET_POLICY_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORDINARY_HOST_WAKE_TARGET_POLICY_SOURCE_ONLY'
            and delta['base_source'] == '224e2b97e219cfa6aa0928e2899e23e7430c724d'
            and delta['baseline_source_map_sha256'] == ORDINARY_ALERT_REACQUISITION_MAP
            and delta['effective_source_map_sha256'] == ORDINARY_HOST_WAKE_TARGET_POLICY_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == ORDINARY_HOST_WAKE_TARGET_POLICY_CHANGES)
    return delta


def read_before_ordinary_host_wake_target_policy(name):
    raw = read_before_ordinary_paired_enrollment(name)
    if name not in ORDINARY_HOST_WAKE_TARGET_POLICY_CHANGES:
        return raw
    return restore_pinned_dependency_input(raw, ordinary_host_wake_target_policy_delta()['changes'][name])


ORDINARY_ASK_DJ_OUTBOUND_PATH = 'docs/rendezvous/ordinary-ask-dj-outbound-source-delta-v1.json'
ORDINARY_ASK_DJ_OUTBOUND_PIN = '2c123bd71a7a74b4f1391533093161dc15a9f548654400cef656f590c39f7019'
ORDINARY_ASK_DJ_OUTBOUND_MAP = '95a843907f731ff2c7b586fff9c52681e1300c586f21bfde114a2acb6d2ed73e'
ORDINARY_ASK_DJ_OUTBOUND_CHANGES = {'src/index.ts', 'src/ordinary-alerts/consent.ts',
                                   'src/ordinary-alerts/delivery.ts', 'src/services/pushDelivery.ts'}
ORDINARY_ASK_DJ_OUTBOUND_ADDITIONS = {'src/ordinary-alerts/ask-dj-outbound.ts', 'src/ordinary-alerts/ask-dj-wire.ts',
                                    'src/ordinary-alerts/paired-authority.ts'}
ORDINARY_ASK_DJ_OUTBOUND_REFERENCES = {'migrations/0035_ordinary_ask_dj_deliveries.sql'}
SOURCE_PROVENANCE.update(ordinary_ask_dj_outbound_delta_sha256=ORDINARY_ASK_DJ_OUTBOUND_PIN,
                         ordinary_ask_dj_outbound_source_map_sha256=ORDINARY_ASK_DJ_OUTBOUND_MAP)


def ordinary_ask_dj_outbound_delta():
    delta = pinned_working_proof(ORDINARY_ASK_DJ_OUTBOUND_PATH, ORDINARY_ASK_DJ_OUTBOUND_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'source_additions',
                           'reference_additions', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORDINARY_ASK_DJ_OUTBOUND_SOURCE_ONLY'
            and delta['base_source'] == '8ec75311b7c5feafa525bbdf248ff81c2e9ec4b0'
            and delta['baseline_source_map_sha256'] == ORDINARY_HOST_WAKE_TARGET_POLICY_MAP
            and delta['effective_source_map_sha256'] == ORDINARY_ASK_DJ_OUTBOUND_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == ORDINARY_ASK_DJ_OUTBOUND_CHANGES
            and set(delta['source_additions']) == ORDINARY_ASK_DJ_OUTBOUND_ADDITIONS
            and set(delta['reference_additions']) == ORDINARY_ASK_DJ_OUTBOUND_REFERENCES)
    return delta


def read_before_ordinary_ask_dj_outbound(name):
    raw = read_before_ordinary_paired_enrollment(name)
    if name not in ORDINARY_ASK_DJ_OUTBOUND_CHANGES:
        return raw
    return restore_pinned_dependency_input(raw, ordinary_ask_dj_outbound_delta()['changes'][name])


ORDINARY_PAIRED_ENROLLMENT_PATH = 'docs/rendezvous/ordinary-paired-enrollment-source-delta-v1.json'
ORDINARY_PAIRED_ENROLLMENT_PIN = '6817ad0add564265afb7f10eb728347cd77f388b5b43e2c3885ba825f6d1cd0a'
ORDINARY_PAIRED_ENROLLMENT_MAP = 'e40d32e6833fe2f948241dfb2a4d7bd08987fe636d6f2478273fbed6ab3b0c52'
ORDINARY_PAIRED_ENROLLMENT_CHANGES = {
    'rendezvous-build-inputs.json', 'src/host-wake-receiving/ordinary-distribution.ts',
    'src/native-push/paired-transport.ts', 'src/ordinary-alerts/paired-authority.ts', 'wrangler.jsonc',
}
ORDINARY_PAIRED_ENROLLMENT_REFERENCES = {
    'coordinator/host-app-wake/source-manifest.json', 'coordinator/installation-principal/source-manifest.json',
    'coordinator/installation-registry/source-manifest.json', 'coordinator/principal-possession/source-manifest.json',
    'coordinator/rich-session/source-manifest.json', 'qualification/watch-moment/source-manifest.json', 'wrangler.jsonc',
}
SOURCE_PROVENANCE.update(ordinary_paired_enrollment_delta_sha256=ORDINARY_PAIRED_ENROLLMENT_PIN,
                         ordinary_paired_enrollment_source_map_sha256=ORDINARY_PAIRED_ENROLLMENT_MAP)


def ordinary_paired_enrollment_delta():
    delta = pinned_working_proof(ORDINARY_PAIRED_ENROLLMENT_PATH, ORDINARY_PAIRED_ENROLLMENT_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'changes', 'reference_changes', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORDINARY_PAIRED_ENROLLMENT_SOURCE_ONLY'
            and delta['base_source'] == '686f20eb25eda781ba0ea6c5a9a74b666633cfc6'
            and delta['baseline_source_map_sha256'] == ORDINARY_ASK_DJ_OUTBOUND_MAP
            and delta['effective_source_map_sha256'] == ORDINARY_PAIRED_ENROLLMENT_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == ORDINARY_PAIRED_ENROLLMENT_CHANGES
            and set(delta['reference_changes']) == ORDINARY_PAIRED_ENROLLMENT_REFERENCES
            and delta['reference_changes']['wrangler.jsonc'] == delta['changes']['wrangler.jsonc'])
    return delta


ORDINARY_APPLE_PUSH_PRODUCTION_PATH = 'docs/rendezvous/ordinary-apple-push-production-source-delta-v1.json'
ORDINARY_APPLE_PUSH_PRODUCTION_PIN = '7ea397f5292e865c4549c2b8916d65360d2bc498f8f144a8292820e392e8e64f'
ORDINARY_APPLE_PUSH_PRODUCTION_MAP = '0ca72272899906b3edbf4fd1942529e993552f3a71dc36197128b5eb21f82dde'
ORDINARY_APPLE_PUSH_PRODUCTION_INPUTS = {
    'changes': {
    'src/apns.ts',
    'src/host-wake-receiving/ordinary-distribution.ts',
    'src/host-wake-receiving/ordinary-paired-witness.ts',
    'src/host-wake-receiving/ordinary-target.ts',
    'src/host-wake-receiving/ordinary-wake.ts',
    'src/live-activity/ordinary-end.ts',
    'src/live-activity/ordinary-runtime.ts',
    'src/ordinary-alerts/ask-dj-outbound.ts',
    'src/surface-push/composition.ts',
    'src/surface-push/handler.ts',
    'src/watch-moment/portable-composition.ts',
},
    'reference_changes': {
    '.github/workflows/api-release-artifact.yml',
    '.github/workflows/deploy-api-worker.yml',
    'qualification/watch-moment/source-manifest.json',
    'src/types.ts',
},
    'source_additions': {
    'src/ordinary-alerts/provider.ts',
    'src/surface-push/realm-provider.ts',
},
    'reference_additions': {
    'deployment/apple-push-production.json',
},
}
SOURCE_PROVENANCE.update(ordinary_apple_push_production_delta_sha256=ORDINARY_APPLE_PUSH_PRODUCTION_PIN,
                         ordinary_apple_push_production_source_map_sha256=ORDINARY_APPLE_PUSH_PRODUCTION_MAP)


def ordinary_apple_push_production_delta():
    delta = pinned_working_proof(ORDINARY_APPLE_PUSH_PRODUCTION_PATH, ORDINARY_APPLE_PUSH_PRODUCTION_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'production_effect_authorized',
                           *ORDINARY_APPLE_PUSH_PRODUCTION_INPUTS}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_ORDINARY_APPLE_PUSH_PRODUCTION_SOURCE_ONLY'
            and delta['base_source'] == 'd24d9b330ed5a1f80a8d0f77fc9cd3af961fb268'
            and delta['baseline_source_map_sha256'] == ORDINARY_PAIRED_ENROLLMENT_MAP
            and delta['effective_source_map_sha256'] == ORDINARY_APPLE_PUSH_PRODUCTION_MAP
            and delta['production_effect_authorized'] is False
            and all(set(delta[role]) == paths for role, paths in ORDINARY_APPLE_PUSH_PRODUCTION_INPUTS.items()))
    return delta



APPLE_PUSH_WORKER_REDIRECT_PATH = 'docs/rendezvous/apple-push-worker-redirect-source-delta-v1.json'
APPLE_PUSH_WORKER_REDIRECT_PIN = '3c4c91d3c6e8dfb7599c8c5dc79e09657d2310c0392fd7828759109529ccdf72'
APPLE_PUSH_WORKER_REDIRECT_MAP = '595fcc29c2eb69d2f1319b9ea05d5434d2a37b42c58267df1a39ec808891c86c'
APPLE_PUSH_WORKER_REDIRECT_INPUTS = {
    'changes': {'coordinator/host-app-wake/service.ts', 'src/host-wake-receiving/ordinary-wake.ts',
                'src/live-activity/ordinary-end.ts'},
    'reference_changes': {
        'coordinator/host-app-wake-receiving/runtime/source-inputs.json',
        'coordinator/host-app-wake/source-manifest.json', 'coordinator/rich-delivery/source-manifest.json',
        'qualification/watch-moment/source-manifest.json', 'src/watch-moment/core-authority.ts',
        'src/watch-moment/relay.ts',
    },
    'source_additions': {'src/fetch-redirect.ts'},
}
SOURCE_PROVENANCE.update(apple_push_worker_redirect_delta_sha256=APPLE_PUSH_WORKER_REDIRECT_PIN,
                         apple_push_worker_redirect_source_map_sha256=APPLE_PUSH_WORKER_REDIRECT_MAP)


def apple_push_worker_redirect_delta():
    delta = pinned_working_proof(APPLE_PUSH_WORKER_REDIRECT_PATH, APPLE_PUSH_WORKER_REDIRECT_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'production_effect_authorized',
                           *APPLE_PUSH_WORKER_REDIRECT_INPUTS}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_APPLE_PUSH_WORKER_REDIRECT_SOURCE_ONLY'
            and delta['base_source'] == '4994125f6f6e2954b0b76c8861c44ea3f9aa2ed4'
            and delta['baseline_source_map_sha256'] == ORDINARY_APPLE_PUSH_PRODUCTION_MAP
            and delta['effective_source_map_sha256'] == APPLE_PUSH_WORKER_REDIRECT_MAP
            and delta['production_effect_authorized'] is False
            and all(set(delta[role]) == paths for role, paths in APPLE_PUSH_WORKER_REDIRECT_INPUTS.items()))
    return delta


RUNTIME_DEPENDENCY_LOWER_CHAIN_PATH = 'docs/rendezvous/cbor-wrangler-dependency-source-delta-v1.json'
RUNTIME_DEPENDENCY_LOWER_CHAIN_PIN = '731138c75ffeb4a7e988ad94ed610d929e30eb4b3556bffdbf6b5e89787e7dd0'
RUNTIME_DEPENDENCY_LOWER_CHAIN_MAP = 'ad57fffaa44131bc4f7fa716d94f5614c2c3d44c259adde15b7ffd98e9d6f73c'
RUNTIME_DEPENDENCY_LOWER_CHAIN_INPUTS = {
    'changes': {
        'package-lock.json',
        'package.json',
        'rendezvous-build-inputs.json',
        'scripts/qualify_rendezvous_product_build.mjs',
    },
    'reference_changes': {
        'THIRD_PARTY_NOTICES.md',
        'coordinator/host-app-wake-receiving/runtime/source-inputs.json',
        'coordinator/host-app-wake/source-manifest.json',
        'coordinator/installation-principal/source-manifest.json',
        'coordinator/installation-registry/source-manifest.json',
        'coordinator/principal-possession/source-manifest.json',
        'coordinator/rich-delivery/source-manifest.json',
        'coordinator/rich-session/source-manifest.json',
        'coordinator/worker-do/source-manifest.json',
        'qualification/watch-moment/source-manifest.json',
    },
    'other_changes': set(),
}
SOURCE_PROVENANCE.update(runtime_dependency_lower_chain_delta_sha256=RUNTIME_DEPENDENCY_LOWER_CHAIN_PIN,
                         runtime_dependency_lower_chain_source_map_sha256=RUNTIME_DEPENDENCY_LOWER_CHAIN_MAP)


def runtime_dependency_lower_chain_delta():
    delta = pinned_working_proof(RUNTIME_DEPENDENCY_LOWER_CHAIN_PATH, RUNTIME_DEPENDENCY_LOWER_CHAIN_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'production_effect_authorized', 'provenance_sha256',
                           *RUNTIME_DEPENDENCY_LOWER_CHAIN_INPUTS}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_RUNTIME_DEPENDENCIES_NOT_ACTIVATION'
            and delta['base_source'] == '4e48fda9dc80f6eab20930a6d1b75c9feaf676f9'
            and delta['baseline_source_map_sha256'] == PAIRED_TRANSPORT_EXPIRY_MAP
            and delta['effective_source_map_sha256'] == RUNTIME_DEPENDENCY_LOWER_CHAIN_MAP
            and delta['production_effect_authorized'] is False
            and all(set(delta[role]) == paths for role, paths in RUNTIME_DEPENDENCY_LOWER_CHAIN_INPUTS.items()))
    return delta


def read_before_runtime_dependency_lower_chain(name):
    raw = read_before_paired_transport_renewal(name)
    for role, paths in RUNTIME_DEPENDENCY_LOWER_CHAIN_INPUTS.items():
        if name in paths:
            change = runtime_dependency_lower_chain_delta()[role][name]
            return restore_pinned_dependency_input(raw, change)
    return raw


PAIRED_TRANSPORT_EXPIRY_PATH = 'docs/rendezvous/paired-transport-expiry-source-delta-v1.json'
PAIRED_TRANSPORT_EXPIRY_SOURCE = 'src/native-push/paired-transport.ts'
PAIRED_TRANSPORT_EXPIRY_PIN = '82ae2a978728c717a297cc8f082ec2612f61eda9365a1c16f289884df39f763b'
PAIRED_TRANSPORT_EXPIRY_MAP = '5c7e19af639bde801b05406eeabc7fb08167d816d2d163d462d2f9143098c6a2'
SOURCE_PROVENANCE.update(paired_transport_expiry_delta_sha256=PAIRED_TRANSPORT_EXPIRY_PIN,
                         paired_transport_expiry_source_map_sha256=PAIRED_TRANSPORT_EXPIRY_MAP)

PAIRED_TRANSPORT_RENEWAL_PATH = 'docs/rendezvous/paired-transport-renewal-source-delta-v1.json'
PAIRED_TRANSPORT_RENEWAL_PIN = 'fb9585a41eb4f6bcde9ec86971949e751e72691d35e2916614be686eea1703ff'
PAIRED_TRANSPORT_RENEWAL_MAP = 'fc7755731b3c04e04864df02cfeedb3ec457b7420a4084f640c19c2d69692ab8'
PAIRED_TRANSPORT_RENEWAL_CHANGES = {
    'coordinator/host-app-wake-receiving/native-apple-evidence.mjs',
    'src/native-push/first-key-apple.ts',
    'src/native-push/installation-first-key.ts',
    'src/native-push/paired-transport.ts',
}
PAIRED_TRANSPORT_RENEWAL_ADDITIONS = {'coordinator/host-app-wake-receiving/native-apple-evidence.d.mts',
                                    'migrations/0036_paired_transport_apple_status.sql'}
PAIRED_TRANSPORT_RENEWAL_REFERENCES = {'coordinator/host-app-wake-receiving/runtime/source-inputs.json'}
SOURCE_PROVENANCE.update(paired_transport_renewal_delta_sha256=PAIRED_TRANSPORT_RENEWAL_PIN,
                         paired_transport_renewal_source_map_sha256=PAIRED_TRANSPORT_RENEWAL_MAP)


def paired_transport_renewal_delta():
    delta = pinned_working_proof(PAIRED_TRANSPORT_RENEWAL_PATH, PAIRED_TRANSPORT_RENEWAL_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'production_effect_authorized', 'changes', 'source_additions',
                           'reference_changes'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_PAIRED_TRANSPORT_RENEWAL_SOURCE_ONLY'
            and delta['base_source'] == 'c5664b8e5296672bf56edae2f93a8d70456a667b'
            and delta['baseline_source_map_sha256'] == RUNTIME_DEPENDENCY_LOWER_CHAIN_MAP
            and delta['effective_source_map_sha256'] == PAIRED_TRANSPORT_RENEWAL_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == PAIRED_TRANSPORT_RENEWAL_CHANGES
            and set(delta['source_additions']) == PAIRED_TRANSPORT_RENEWAL_ADDITIONS
            and set(delta['reference_changes']) == PAIRED_TRANSPORT_RENEWAL_REFERENCES)
    return delta


WORKFLOW_ACTION_DEPENDENCY_PATH = 'docs/rendezvous/workflow-action-dependency-source-delta-v1.json'
WORKFLOW_ACTION_DEPENDENCY_PIN = '4c558f37bbcda8957b58d4be4a292cf904e6831f064ab34f75068fa53b9a8b28'
WORKFLOW_ACTION_DEPENDENCY_MAP = '5fec7892995c81c9698cb57b902af33ec230d04589d6b492f11d865a4899098e'
WORKFLOW_ACTION_DEPENDENCY_INPUTS = {
    'changes': {
        '.github/workflows/ci-cd.yml',
    },
    'reference_changes': {
        '.github/workflows/api-release-artifact.yml',
        'coordinator/host-app-wake-receiving/runtime/source-inputs.json',
        'coordinator/host-app-wake/source-manifest.json',
        'coordinator/installation-principal/source-manifest.json',
        'coordinator/installation-registry/source-manifest.json',
        'coordinator/principal-possession/source-manifest.json',
        'coordinator/rich-delivery/source-manifest.json',
        'coordinator/rich-session/source-manifest.json',
        'coordinator/worker-do/source-manifest.json',
        'qualification/watch-moment/source-manifest.json',
    },
    'other_changes': {
        '.github/workflows/api-production-readiness.yml',
        '.github/workflows/deploy-moment-private-workers.yml',
        '.github/workflows/enroll-private-moment-producer.yml',
        '.github/workflows/host-app-wake-receiving.yml',
        '.github/workflows/host-app-wake-source.yml',
        '.github/workflows/host-wake-private-worker-artifact.yml',
        '.github/workflows/ingest-ordinary-host-wake-distributions.yml',
        '.github/workflows/installation-principal-data.yml',
        '.github/workflows/installation-registry-transactions.yml',
        '.github/workflows/local-native-qualification.yml',
        '.github/workflows/moment-private-worker-artifact.yml',
        '.github/workflows/native-proof-data-journal.yml',
        '.github/workflows/native-proof-transcript.yml',
        '.github/workflows/principal-possession-data.yml',
        '.github/workflows/push-coordinator-source.yml',
        '.github/workflows/rendezvous-qa-build.yml',
        '.github/workflows/rich-delivery-adapter.yml',
        '.github/workflows/rich-session-data-profile.yml',
        '.github/workflows/rotate-private-moment-producer-origin.yml',
        '.github/workflows/stage-moment-callback-custody.yml',
        '.github/workflows/surface-enrollment-source.yml',
        '.github/workflows/tde-observe.yml',
        '.github/workflows/upgrade-moment-private-authority.yml',
        '.github/workflows/watch-moment-alert-source.yml',
        '.github/workflows/widget-first-key-source.yml',
        '.github/workflows/worker-do-registry-source.yml',
        'coordinator/source-manifest.json',
    },
}
SOURCE_PROVENANCE.update(workflow_action_dependency_delta_sha256=WORKFLOW_ACTION_DEPENDENCY_PIN,
                         workflow_action_dependency_source_map_sha256=WORKFLOW_ACTION_DEPENDENCY_MAP)


def workflow_action_dependency_delta():
    delta = pinned_working_proof(WORKFLOW_ACTION_DEPENDENCY_PATH, WORKFLOW_ACTION_DEPENDENCY_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'production_effect_authorized',
                           *WORKFLOW_ACTION_DEPENDENCY_INPUTS}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_WORKFLOW_ACTION_DEPENDENCIES_NOT_ACTIVATION'
            and delta['base_source'] == 'f49965c3c590a77c8bd88112bfcf891e022620bb'
            and delta['baseline_source_map_sha256'] == PAIRED_TRANSPORT_RENEWAL_MAP
            and delta['effective_source_map_sha256'] == WORKFLOW_ACTION_DEPENDENCY_MAP
            and delta['production_effect_authorized'] is False
            and all(set(delta[role]) == paths for role, paths in WORKFLOW_ACTION_DEPENDENCY_INPUTS.items()))
    return delta


SHARED_ALERT_PROVIDER_PATH = 'docs/rendezvous/shared-alert-provider-source-delta-v1.json'
SHARED_ALERT_PROVIDER_PIN = '52014bf2e97c835875540669a9c0bc987f64f42c85b73817bcd1e5dd04ef6827'
SHARED_ALERT_PROVIDER_MAP = 'e53464f4c36008ee3c6136685d539c8b3c9e11f45b521e29844dbb8131c884d3'
SHARED_ALERT_PROVIDER_INPUTS = {
    'changes': {
        'src/apns.ts',
        'src/host-wake-receiving/ordinary-distribution.ts',
        'src/live-activity/ordinary-end.ts',
        'src/live-activity/ordinary-runtime.ts',
        'src/live-activity/ordinary-target-wire.ts',
        'src/live-activity/ordinary-target.ts',
        'src/native-push/installation-dispatch.ts',
        'src/native-push/paired-transport.ts',
        'src/ordinary-alerts/ask-dj-outbound.ts',
        'src/ordinary-alerts/ask-dj-wire.ts',
        'src/ordinary-alerts/consent.ts',
        'src/ordinary-alerts/delivery.ts',
        'src/ordinary-alerts/paired-authority.ts',
        'src/ordinary-alerts/runtime.ts',
        'src/services/pushDelivery.ts',
        'src/watch-moment/outbound-proof.ts',
        'src/watch-moment/portable-composition.ts',
    },
    'reference_changes': {
        'deployment/apple-push-production.json',
        'qualification/watch-moment/source-manifest.json',
        'src/types.ts',
        'src/watch-moment/producer-proof.ts',
    },
    'source_additions': {
        'migrations/0037_ordinary_macos_alert_distributions.sql',
        'migrations/0038_ordinary_activity_updates.sql',
        'src/live-activity/ordinary-dispatch-support.ts',
        'src/live-activity/ordinary-update.ts',
        'src/native-push/ordinary-mac-distribution.ts',
    },
    'reference_additions': {
        'deployment/host-wake/ingest_ordinary_distributions.py',
        'deployment/host-wake/ordinary_macos_signed_distribution.py',
        'deployment/host-wake/ordinary_signed_distribution.py',
    },
}
SOURCE_PROVENANCE.update(shared_alert_provider_delta_sha256=SHARED_ALERT_PROVIDER_PIN,
                         shared_alert_provider_source_map_sha256=SHARED_ALERT_PROVIDER_MAP)


def shared_alert_provider_delta():
    delta = pinned_working_proof(SHARED_ALERT_PROVIDER_PATH, SHARED_ALERT_PROVIDER_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'production_effect_authorized', *SHARED_ALERT_PROVIDER_INPUTS}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_APPLE_PUSH_SCOPED_SOURCE_ONLY'
            and delta['base_source'] == 'b99371efd41ef6ef84454e5ae0309e9ee822ccfe'
            and delta['baseline_source_map_sha256'] == WORKFLOW_ACTION_DEPENDENCY_MAP
            and delta['effective_source_map_sha256'] == SHARED_ALERT_PROVIDER_MAP
            and delta['production_effect_authorized'] is False
            and all(set(delta[role]) == paths for role, paths in SHARED_ALERT_PROVIDER_INPUTS.items()))
    return delta


WATCH_MOMENT_OWNER_REFERENCE_PATH = 'docs/rendezvous/watch-moment-owner-reference-delta-v1.json'
WATCH_MOMENT_OWNER_REFERENCE_PIN = 'd20b1e6e02701220a2149ddd3b0ddbb2f566d4cf04090d908300b3b844df1867'
WATCH_MOMENT_OWNER_HISTORY = {'.github/workflows/watch-moment-alert-source.yml'}
WATCH_MOMENT_OWNER_REFERENCES = {
    'qualification/watch-moment/source-manifest.json',
    'src/watch-moment/service.ts',
}
SOURCE_PROVENANCE.update(watch_moment_owner_reference_delta_sha256=WATCH_MOMENT_OWNER_REFERENCE_PIN)


def watch_moment_owner_reference_delta():
    delta = pinned_working_proof(WATCH_MOMENT_OWNER_REFERENCE_PATH, WATCH_MOMENT_OWNER_REFERENCE_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'reference_changes', 'historical_changes', 'production_effect_authorized'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_WATCH_MOMENT_OWNER_REFERENCES_NOT_ACTIVATION'
            and delta['base_source'] == '20f342d30eb8f3baa96470596dd4119b10ce505f'
            and delta['baseline_source_map_sha256'] == delta['effective_source_map_sha256'] == SHARED_ALERT_PROVIDER_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['reference_changes']) == WATCH_MOMENT_OWNER_REFERENCES
            and set(delta['historical_changes']) == WATCH_MOMENT_OWNER_HISTORY)
    return delta


MAC_MINI_PROFILE_PATH = 'docs/rendezvous/ordinary-mac-mini-40589-profile-source-delta-v1.json'
MAC_MINI_PROFILE_PIN = 'a3c870a43349e09c671fc08b114677e8807f09dec7b87dc309bdbd90b56fd5d7'
MAC_MINI_PROFILE_MAP = 'c29f974cf9d3f8c5d69338a3b75bfd87f1edcf0b95b7c4fbcc72676c26c0e503'
MAC_MINI_PROFILE_INPUTS = {
    'changes': {'src/native-push/ordinary-mac-distribution.ts', 'src/native-push/paired-transport.ts'},
    'reference_changes': {'deployment/host-wake/ordinary_macos_signed_distribution.py'},
}
SOURCE_PROVENANCE.update(ordinary_mac_mini_40589_profile_delta_sha256=MAC_MINI_PROFILE_PIN,
                         ordinary_mac_mini_40589_profile_source_map_sha256=MAC_MINI_PROFILE_MAP)


def ordinary_mac_mini_profile_delta():
    delta = pinned_working_proof(MAC_MINI_PROFILE_PATH, MAC_MINI_PROFILE_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'production_effect_authorized', *MAC_MINI_PROFILE_INPUTS}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_MAC_MINI_40589_ORDINARY_ALERT_PROFILE_SOURCE_ONLY'
            and delta['base_source'] == 'ec90afbb6efb771b22de71117a4d3e80407b2c31'
            and delta['baseline_source_map_sha256'] == SHARED_ALERT_PROVIDER_MAP
            and delta['effective_source_map_sha256'] == MAC_MINI_PROFILE_MAP
            and delta['production_effect_authorized'] is False
            and all(set(delta[role]) == names for role, names in MAC_MINI_PROFILE_INPUTS.items()))
    return delta


MAC_EXCEPTION_RETIREMENT_PATH = 'docs/rendezvous/retire-device-specific-ordinary-macos-alerts-v1.json'
MAC_EXCEPTION_RETIREMENT_PIN = 'e9090741dd26043c62f17cf6ba53f5f561efd672c47dc771bb71dc8d8b736178'
MAC_EXCEPTION_RETIREMENT_MAP = '51de6cdda2109d4b863482d17b5ff14da75e2a6a81e75910741615a4a6d7cfe4'
MAC_EXCEPTION_RETIREMENT_PARENT = '6b7300e39d11356d5d2f46dfb91476651a1a80e8'
SOURCE_PROVENANCE.update(ordinary_macos_device_exception_retirement_delta_sha256=MAC_EXCEPTION_RETIREMENT_PIN,
                         ordinary_macos_device_exception_retirement_source_map_sha256=MAC_EXCEPTION_RETIREMENT_MAP)


def ordinary_mac_exception_retirement_delta():
    delta = pinned_working_proof(MAC_EXCEPTION_RETIREMENT_PATH, MAC_EXCEPTION_RETIREMENT_PIN)
    require(set(delta) == {'schema_version','scope','base_source','baseline_source_map_sha256',
                           'effective_source_map_sha256','production_effect_authorized', *MAC_MINI_PROFILE_INPUTS}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'RETIRE_EXACT_DEVICE_SPECIFIC_MACOS_ALERT_SOURCE_ONLY'
            and delta['base_source'] == MAC_EXCEPTION_RETIREMENT_PARENT
            and delta['baseline_source_map_sha256'] == MAC_MINI_PROFILE_MAP
            and delta['effective_source_map_sha256'] == MAC_EXCEPTION_RETIREMENT_MAP
            and delta['production_effect_authorized'] is False
            and all(set(delta[role]) == names for role, names in MAC_MINI_PROFILE_INPUTS.items()))
    return delta


INTEGRATED_FIVE_PUSH_PATH = 'docs/rendezvous/integrated-five-push-source-delta-v1.json'
INTEGRATED_FIVE_PUSH_PIN = 'fb0546cc382eca5a05d5ae281792fbbd5d0febffe0493748337c122274dd0d3d'
INTEGRATED_FIVE_PUSH_PARENT = '81ba4dbaba8dfc4fe590514464cddc8a9cf1d38f'
INTEGRATED_FIVE_PUSH_ROLES = ('changes', 'reference_changes', 'historical_changes',
                             'source_additions', 'reference_additions')


def integrated_five_push_delta():
    delta = pinned_working_proof(INTEGRATED_FIVE_PUSH_PATH, INTEGRATED_FIVE_PUSH_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'production_effect_authorized', 'migration_authorized',
                           *INTEGRATED_FIVE_PUSH_ROLES}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_INTEGRATED_FIVE_PUSH_SOURCE_ONLY_NOT_ACTIVATION'
            and delta['base_source'] == INTEGRATED_FIVE_PUSH_PARENT
            and delta['baseline_source_map_sha256'] == MAC_EXCEPTION_RETIREMENT_MAP
            and delta['production_effect_authorized'] is False and delta['migration_authorized'] is False)
    require(all(isinstance(delta[role], dict) for role in INTEGRATED_FIVE_PUSH_ROLES))
    names = [name for role in INTEGRATED_FIVE_PUSH_ROLES for name in delta[role]]
    require(len(names) == len(set(names)) and INTEGRATED_FIVE_PUSH_PATH not in names)
    return delta


APPLE_PROJECT_INTAKE_PATH = 'docs/rendezvous/apple-project-intake-source-delta-v1.json'
APPLE_PROJECT_INTAKE_PIN = '726966c3cd77b14fdca41f76e74fb618fbd811e0af8849cbea2eb7f6742e9273'
APPLE_PROJECT_INTAKE_PARENT = '3c90c96e66021cbaa5ace8a7d1d2753feec66b8a'
APPLE_PROJECT_INTAKE_MAP = '58fe379032e16191d0a552212f2b6454ee1eb6953920034ec5de33499eeb354b'
APPLE_PROJECT_INTAKE_INPUTS = {'changes': ('src/live-activity/ordinary-runtime.ts', 'src/live-activity/ordinary-update.ts', 'src/native-push/installation-dispatch.ts'), 'reference_changes': ('deployment/host-wake/PROJECT_RELEASE_ACTIONS_BRIDGE.md', 'deployment/host-wake/project_release_actions_evidence.py', 'deployment/host-wake/test_project_release_actions_evidence.py', 'qualification/apple-project-release/MAC_WIDGET_ROLE.md', 'qualification/rendezvous/api-41-source-delta.check.mjs', 'scripts/test_rendezvous_deployment_plan.py', 'src/native-push/project-release-catalog.ts', 'test/native-installation-surface.spec.ts', 'test/ordinary-activitykit-update-runtime.spec.ts'), 'source_additions': ('src/native-push/project-mac-widget-role-status.ts',), 'reference_additions': ('deployment/host-wake/project_release_catalog_writer.py', 'deployment/host-wake/project_release_controller_authority.py', 'deployment/host-wake/test_project_release_catalog_writer.py')}


def apple_project_intake_delta():
    delta = pinned_working_proof(APPLE_PROJECT_INTAKE_PATH, APPLE_PROJECT_INTAKE_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'production_effect_authorized', 'migration_authorized',
                           *APPLE_PROJECT_INTAKE_INPUTS}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_APPLE_PROJECT_INTAKE_SOURCE_ONLY_NOT_ACTIVATION'
            and delta['base_source'] == APPLE_PROJECT_INTAKE_PARENT
            and delta['baseline_source_map_sha256'] == 'ccce0eae3b57192223e5ffcb8cb93e3dd6bddb66e9d9b11fc87a4450a94c39eb'
            and delta['effective_source_map_sha256'] == APPLE_PROJECT_INTAKE_MAP
            and delta['production_effect_authorized'] is False and delta['migration_authorized'] is False
            and all(type(delta[role]) is dict and tuple(sorted(delta[role])) == names
                    for role, names in APPLE_PROJECT_INTAKE_INPUTS.items()))
    return delta


INTAKE_HISTORY_RETENTION_PATH = 'docs/rendezvous/apple-project-intake-history-retention-delta-v1.json'
INTAKE_HISTORY_RETENTION_PIN = '3ca5e5a6b2cde5a5e003f63eeac33f4629c96a5198b4a139d9dc19fc8e381e1b'
INTAKE_HISTORY_RETENTION_REFERENCES = ('.github/workflows/local-native-qualification.yml',
                                       'scripts/test_rendezvous_deployment_plan.py')


def intake_history_retention_delta():
    delta = pinned_working_proof(INTAKE_HISTORY_RETENTION_PATH, INTAKE_HISTORY_RETENTION_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'base_tree', 'preceding_intake_delta_sha256',
                           'unchanged_source_map_sha256', 'production_effect_authorized', 'migration_authorized',
                           'retained_anchor', 'reference_changes'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_APPLE_PROJECT_INTAKE_HISTORY_RETENTION_ONLY_NOT_ACTIVATION'
            and delta['base_source'] == '293a0373cdd947e509f7fa89121c7d018a6f5cfb'
            and delta['base_tree'] == '00807aa971dcd405de4f540929182ac9645de1ce'
            and delta['preceding_intake_delta_sha256'] == APPLE_PROJECT_INTAKE_PIN
            and delta['unchanged_source_map_sha256'] == APPLE_PROJECT_INTAKE_MAP
            and delta['production_effect_authorized'] is False and delta['migration_authorized'] is False
            and delta['retained_anchor'] == {'commit': APPLE_PROJECT_INTAKE_PARENT,
                                               'tree': '1205dec2c966aba12865ad31d2ccab5edfcd946e'}
            and type(delta['reference_changes']) is dict
            and set(delta['reference_changes']) == set(INTAKE_HISTORY_RETENTION_REFERENCES))
    return delta


WATCH_ACTOR_ACK_PATH = 'docs/rendezvous/watch-actor-ack-source-delta-v1.json'
WATCH_ACTOR_ACK_PIN = '08ca58fd95d585f3de0edf6c628286489da0efee893e6403ffceba65ec4c698e'
WATCH_ACTOR_ACK_MAP = '391ad98d1a20f4be1ba3cdd853de923fb9c60ec68f7a7556ef191bd589185569'
WATCH_ACTOR_ACK_ROLES = {
    'changes': ('src/repositories/registrations.ts', 'src/watch-lifecycle/shared-watch-broker-reviewed.ts', 'src/watch-lifecycle/shared-watch-machine-broker.ts', 'src/watch-lifecycle/shared-watch-machine-ingress.ts', 'src/watch-lifecycle/shared-watch-moment-runtime.ts', 'src/watch-lifecycle/shared-watch-reviewed-assembly.ts'),
    'reference_changes': ('coordinator/host-app-wake-receiving/runtime/source-inputs.json', 'qualification/rendezvous/api-41-source-delta.check.mjs', 'scripts/test_rendezvous_deployment_plan.py', 'src/watch-lifecycle/shared-watch-admission-journal.ts'),
    'source_additions': ('src/watch-lifecycle/shared-watch-core-ack-verifier.ts', 'src/watch-lifecycle/shared-watch-ordinary-ack-claim.ts', 'src/watch-lifecycle/shared-watch-ordinary-ack-write.ts'),
    'reference_additions': ('migrations/0045_watch_ordinary_ack_staging.sql', 'qualification/watch-moment/restore/shared-watch-enrolled-owner-fence.case.ts', 'qualification/watch-moment/restore/shared-watch-ordinary-ack-claim.case.ts'),
}


def watch_actor_ack_delta():
    delta = pinned_working_proof(WATCH_ACTOR_ACK_PATH, WATCH_ACTOR_ACK_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'base_tree',
                           'preceding_history_sha256', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'production_effect_authorized',
                           'migration_authorized', *WATCH_ACTOR_ACK_ROLES}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_WATCH_ACTOR_ACK_SOURCE_ONLY_NOT_ACTIVATION'
            and delta['base_source'] == 'b3a8ae28b20100a97f53b3bf1abc2c9cb8d83177'
            and delta['base_tree'] == '97ea30acbf70abeb3476fdbcb5a413bb0e38ec5b'
            and delta['preceding_history_sha256'] == INTAKE_HISTORY_RETENTION_PIN
            and delta['baseline_source_map_sha256'] == APPLE_PROJECT_INTAKE_MAP
            and delta['effective_source_map_sha256'] == WATCH_ACTOR_ACK_MAP
            and delta['production_effect_authorized'] is False and delta['migration_authorized'] is False
            and all(type(delta[role]) is dict and tuple(sorted(delta[role])) == names
                    for role, names in WATCH_ACTOR_ACK_ROLES.items()))
    return delta


def read_before_watch_actor_ack(name, delta=None):
    raw = read_before_watch_receipt_reader(name)
    if name not in WATCH_ACTOR_ACK_ROLES['changes'] + WATCH_ACTOR_ACK_ROLES['reference_changes']:
        return raw
    delta = watch_actor_ack_delta() if delta is None else delta
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['before'] != change['after']
            and type(change['previous_bytes_b64']) is str and len(change['previous_bytes_b64']) <= 2 * 1024 * 1024)
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before']
            and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


WATCH_RECEIPT_READER_PATH = 'docs/rendezvous/watch-receipt-reader-source-delta-v1.json'
WATCH_RECEIPT_READER_PIN = '21aa5f9d5ea68e9c82220ebca7d89acdc54278077ce1cbb007efca7baa964915'
WATCH_RECEIPT_READER_MAP = '63902753bf05dda186f600ac212464edae18f70dd567a6f2c4acca4c3843a59c'
WATCH_RECEIPT_READER_ROLES = {
    'changes': ('src/watch-lifecycle/shared-watch-ordinary-ack-claim.ts',),
    'reference_changes': ('qualification/rendezvous/api-41-source-delta.check.mjs', 'qualification/watch-moment/restore/shared-watch-ordinary-ack-claim.case.ts', 'scripts/test_rendezvous_deployment_plan.py'),
    'source_additions': ('src/watch-lifecycle/shared-watch-ordinary-ack-reader.ts', 'src/watch-lifecycle/shared-watch-ordinary-ack-row.ts'),
    'reference_additions': ('deployment/watch-lifecycle/WATCH_ORDINARY_ACK_READER.md',),
}


def watch_receipt_reader_delta():
    delta = pinned_working_proof(WATCH_RECEIPT_READER_PATH, WATCH_RECEIPT_READER_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'base_tree',
                           'preceding_watch_actor_ack_sha256', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'production_effect_authorized',
                           'migration_authorized', *WATCH_RECEIPT_READER_ROLES}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_WATCH_RECEIPT_READER_SOURCE_ONLY_NOT_ACTIVATION'
            and delta['base_source'] == '89f8994bfd657c57a64a2bbbec323a1485cbe2ec'
            and delta['base_tree'] == '046a3bdcb84890d791bb43716d82618934045d72'
            and delta['preceding_watch_actor_ack_sha256'] == WATCH_ACTOR_ACK_PIN
            and delta['baseline_source_map_sha256'] == WATCH_ACTOR_ACK_MAP
            and delta['effective_source_map_sha256'] == WATCH_RECEIPT_READER_MAP
            and delta['production_effect_authorized'] is False and delta['migration_authorized'] is False
            and all(type(delta[role]) is dict and tuple(sorted(delta[role])) == names
                    for role, names in WATCH_RECEIPT_READER_ROLES.items()))
    return delta


API_RELEASE_VERSION_INPUT_PATH = 'docs/rendezvous/api-release-version-input-delta-v1.json'
API_RELEASE_VERSION_INPUT_PIN = '2ffd293612645c69cc38e06dcec2b4a79602869926e9bcb712c15134e1456961'
API_RELEASE_VERSION_WORKFLOW = '.github/workflows/api-release-artifact.yml'
API_RELEASE_VERSION_REFERENCES = {API_RELEASE_VERSION_WORKFLOW, 'scripts/test_rendezvous_deployment_plan.py'}
SOURCE_PROVENANCE.update(api_release_version_input_delta_sha256=API_RELEASE_VERSION_INPUT_PIN)


def api_release_version_input_delta():
    delta = pinned_working_proof(API_RELEASE_VERSION_INPUT_PATH, API_RELEASE_VERSION_INPUT_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'reference_changes', 'activation_allowed'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_API_RELEASE_VERSION_INPUT_NOT_ACTIVATION'
            and delta['base_source'] == 'daec40066130628647b9a15501bb7f231371be1e' and delta['activation_allowed'] is False
            and set(delta['reference_changes']) == API_RELEASE_VERSION_REFERENCES)
    return delta


COMPOSITION_MINUTE_FIXTURE_PATH = 'docs/rendezvous/product-composition-minute-fixture-delta-v1.json'
COMPOSITION_MINUTE_FIXTURE_PIN = '403f749dfc0a65a46b5b3238f30204bcaf849fb1c8b9f6c0d335e5463fe92d68'
COMPOSITION_MINUTE_FIXTURE_SOURCE = 'qualification/rendezvous/product-composition.check.ts'
COMPOSITION_MINUTE_FIXTURE_REFERENCE = 'scripts/test_rendezvous_deployment_plan.py'
COMPOSITION_MINUTE_FIXTURE_MAP = 'b0bfb3ce675ea429635c56c799c3f48ab9a15fc6d32808fc923526494c5bf4eb'
SOURCE_PROVENANCE.update(composition_minute_fixture_delta_sha256=COMPOSITION_MINUTE_FIXTURE_PIN)


def composition_minute_fixture_delta():
    delta = pinned_working_proof(COMPOSITION_MINUTE_FIXTURE_PATH, COMPOSITION_MINUTE_FIXTURE_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'changes', 'reference_changes',
                           'baseline_source_map_sha256', 'effective_source_map_sha256', 'activation_allowed'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_PRODUCT_COMPOSITION_MINUTE_FIXTURE_NOT_ACTIVATION'
            and delta['base_source'] == '9f2a3ae4907ec3147501ebc7699514f1c0314ccc' and delta['activation_allowed'] is False
            and delta['baseline_source_map_sha256'] == WATCH_RECEIPT_READER_MAP
            and delta['effective_source_map_sha256'] == COMPOSITION_MINUTE_FIXTURE_MAP
            and set(delta['changes']) == {COMPOSITION_MINUTE_FIXTURE_SOURCE}
            and set(delta['reference_changes']) == {COMPOSITION_MINUTE_FIXTURE_REFERENCE})
    return delta


DEVICE_TEST_PUSH_PATH = 'docs/rendezvous/device-test-push-source-delta-v1.json'
DEVICE_TEST_PUSH_PIN = '2057d5cf385e364af55e30245a3813b4ced4f8d733cc56716297f62f4a5b7a58'
DEVICE_TEST_PUSH_MAP = 'edede3214b57d3c0fd447a950cb757c7d68ad59a82f2f3ddf5e911d802d8ce10'
DEVICE_TEST_PUSH_REFERENCE = 'scripts/test_rendezvous_deployment_plan.py'
DEVICE_TEST_PUSH_SOURCES = ('src/handlers/push.ts', 'src/index.ts', 'src/services/pushDelivery.ts')

SOURCE_PROVENANCE.update(device_test_push_delta_sha256=DEVICE_TEST_PUSH_PIN,
                         device_test_push_source_map_sha256=DEVICE_TEST_PUSH_MAP)


def device_test_push_delta():
    delta = pinned_working_proof(DEVICE_TEST_PUSH_PATH, DEVICE_TEST_PUSH_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'production_effect_authorized', 'changes', 'reference_changes'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_DEVICE_TEST_PUSH_SOURCE_ONLY_NOT_ACTIVATION'
            and delta['base_source'] == '7473aa8f4079a5fc528127faf9226363cfbf3fbd'
            and delta['baseline_source_map_sha256'] == COMPOSITION_MINUTE_FIXTURE_MAP
            and delta['effective_source_map_sha256'] == DEVICE_TEST_PUSH_MAP
            and delta['production_effect_authorized'] is False
            and tuple(sorted(delta['changes'])) == DEVICE_TEST_PUSH_SOURCES
            and set(delta['reference_changes']) == {DEVICE_TEST_PUSH_REFERENCE})
    return delta


BROKER_CUSTODY_PATH = 'docs/rendezvous/watch-broker-custody-source-delta-v1.json'
BROKER_CUSTODY_PIN = '59e8b9884f12e215aafa80fd025169ef5e2d146b1821f23b2a7d88f7206c624b'
BROKER_CUSTODY_CHANGED = ('deployment/watch-lifecycle/WATCH_MACHINE_PRODUCTION.md', 'qualification/watch-moment/shared-machine-broker.check.mjs', 'scripts/test_rendezvous_deployment_plan.py', 'src/watch-lifecycle/shared-watch-broker-reviewed.ts')
SOURCE_PROVENANCE['watch_broker_custody_delta_sha256'] = BROKER_CUSTODY_PIN


def broker_custody_delta():
    delta = pinned_working_proof(BROKER_CUSTODY_PATH, BROKER_CUSTODY_PIN)
    require(delta['activation_allowed'] is False and delta['base_source'] == 'b013d0f5bde08e6e05a942294fd19203cf69793f'
            and delta['baseline_source_map_sha256'] == DEVICE_TEST_PUSH_MAP)
    return delta


ASK_RECIPIENT_PATH = 'docs/rendezvous/ask-recipient-source-delta-v1.json'
ASK_RECIPIENT_PIN = '0fb5b7048d29654c0bf075cc3d289fcd94b44b17eff41b70d91e816ab49884e5'
ASK_RECIPIENT_CHANGED = ('src/services/pushDelivery.ts', 'test/moment-outbound-proof.spec.ts', 'scripts/test_rendezvous_deployment_plan.py')
SOURCE_PROVENANCE['ask_recipient_delta_sha256'] = ASK_RECIPIENT_PIN


def ask_recipient_delta():
    delta = pinned_working_proof(ASK_RECIPIENT_PATH, ASK_RECIPIENT_PIN)
    require(delta['activation_allowed'] is False and delta['base_source'] == '9ac6005b667ffcc55ab7c953e20d29ae77b8415a'
            and set(delta['changes']) == {ASK_RECIPIENT_CHANGED[0]}
            and set(delta['reference_changes']) == set(ASK_RECIPIENT_CHANGED[1:]))
    return delta


MOBILE_PROJECT_RELEASE_PATH = 'docs/rendezvous/mobile-project-release-source-delta-v1.json'
MOBILE_PROJECT_RELEASE_PIN = 'd6e1ff5c7e2255654a05a5c26ad6ff8ab1850f734e87960b254914352d50ca26'
MOBILE_PROJECT_RELEASE_SOURCES = ('src/host-wake-receiving/ordinary-distribution.ts', 'src/index.ts', 'src/live-activity/ordinary-dispatch-support.ts', 'src/live-activity/ordinary-end.ts', 'src/live-activity/ordinary-runtime.ts', 'src/live-activity/ordinary-target.ts', 'src/live-activity/ordinary-update.ts', 'src/native-push/paired-transport.ts', 'src/native-push/project-release-runtime.ts', 'src/ordinary-alerts/delivery.ts', 'src/ordinary-alerts/paired-authority.ts', 'src/watch-moment/outbound-proof.ts')
MOBILE_PROJECT_RELEASE_REFS = ('deployment/apple-push-production.json', 'deployment/host-wake/project_release_actions_evidence.py', 'deployment/host-wake/test_project_release_actions_evidence.py', 'scripts/test_rendezvous_deployment_plan.py', 'src/native-push/project-release-catalog.ts', 'test/apple-project-release-catalog.spec.ts', 'test/ordinary-activitykit-target.spec.ts')
MOBILE_PROJECT_RELEASE_ADDITIONS = ('.github/workflows/ingest-project-release.yml', 'deployment/host-wake/approved-project-release-controllers.json', 'deployment/host-wake/catch_up_project_releases.py', 'deployment/host-wake/ingest_project_release.py', 'deployment/host-wake/project_release_writer_port.py', 'deployment/host-wake/test_catch_up_project_releases.py', 'deployment/host-wake/test_ingest_project_release.py', 'deployment/host-wake/test_project_release_writer_port.py', 'src/native-push/project-release-writer-http.ts', 'src/native-push/project-release-writer-oidc.ts', 'src/native-push/project-release-writer-storage.ts', 'test/project-release-writer-http.spec.ts', 'test/project-release-writer-oidc.spec.ts')
SOURCE_PROVENANCE['mobile_project_release_delta_sha256'] = MOBILE_PROJECT_RELEASE_PIN


def mobile_project_release_delta():
    delta = pinned_working_proof(MOBILE_PROJECT_RELEASE_PATH, MOBILE_PROJECT_RELEASE_PIN)
    require(delta['activation_allowed'] is False and delta['base_source'] == '01e80a352addf2ff5da7e5a2590853fe9426c260'
            and set(delta['changes']) == set(MOBILE_PROJECT_RELEASE_SOURCES)
            and set(delta['reference_changes']) == set(MOBILE_PROJECT_RELEASE_REFS)
            and set(delta['reference_additions']) == set(MOBILE_PROJECT_RELEASE_ADDITIONS))
    return delta


NATIVE_PUSH_DIAGNOSTICS_PATH = 'docs/rendezvous/native-push-registration-diagnostics-source-delta-v1.json'
NATIVE_PUSH_DIAGNOSTICS_PIN = '285ca2cd1db6265e5508576c13c3d6d4c66c5d0da308a046b3024c034eac96f2'
NATIVE_PUSH_DIAGNOSTICS_SOURCES = ('src/native-push/first-key-service.ts', 'src/native-push/installation-first-key.ts', 'src/native-push/paired-transport.ts')
NATIVE_PUSH_DIAGNOSTICS_ADDITION = 'src/native-push/registration-diagnostics.ts'
SOURCE_PROVENANCE['native_push_registration_diagnostics_delta_sha256'] = NATIVE_PUSH_DIAGNOSTICS_PIN


def native_push_diagnostics_delta():
    delta = pinned_working_proof(NATIVE_PUSH_DIAGNOSTICS_PATH, NATIVE_PUSH_DIAGNOSTICS_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256', 'changes', 'source_additions', 'reference_changes'}
            and delta['schema_version'] == 1
            and delta['scope'] == 'NATIVE_PUSH_REGISTRATION_DIAGNOSTICS_SOURCE_ONLY'
            and delta['base_source'] == '993446ad48845adc40e1a07ef2aba8cbad424265'
            and delta['activation_allowed'] is False
            and set(delta['changes']) == set(NATIVE_PUSH_DIAGNOSTICS_SOURCES)
            and set(delta['source_additions']) == {NATIVE_PUSH_DIAGNOSTICS_ADDITION}
            and set(delta['reference_changes']) == {'scripts/test_rendezvous_deployment_plan.py'})
    return delta


RELAY_REGISTRATION_REASON_PATH = 'docs/rendezvous/relay-registration-reason-source-delta-v1.json'
RELAY_REGISTRATION_REASON_PIN = '034770e206fb5bb8ee26813c08ff32395f966fde59255378f42f516901e6a922'
RELAY_REGISTRATION_REASON_SOURCES = ('src/native-push/first-key-service.ts', 'src/native-push/paired-transport.ts', 'src/native-push/registration-diagnostics.ts')
RELAY_REGISTRATION_REASON_REFERENCE = 'scripts/test_rendezvous_deployment_plan.py'
SOURCE_PROVENANCE['relay_registration_reason_delta_sha256'] = RELAY_REGISTRATION_REASON_PIN


def relay_registration_reason_delta():
    delta = pinned_working_proof(RELAY_REGISTRATION_REASON_PATH, RELAY_REGISTRATION_REASON_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256', 'changes', 'reference_changes'}
            and delta['schema_version'] == 1
            and delta['scope'] == 'RELAY_REGISTRATION_REASON_SOURCE_ONLY'
            and delta['base_source'] == 'abe0055c28b3afa6684e91b41c21dd17114a86e3'
            and delta['activation_allowed'] is False
            and set(delta['changes']) == set(RELAY_REGISTRATION_REASON_SOURCES)
            and set(delta['reference_changes']) == {RELAY_REGISTRATION_REASON_REFERENCE})
    return delta


VITE_TOOLCHAIN_PATH = 'docs/rendezvous/vite-844-toolchain-source-delta-v1.json'
VITE_TOOLCHAIN_PIN = 'ce8045393532f5ba0613d94f3c8b94ebe399ff185024925ebea8fa0b583d33f4'
VITE_TOOLCHAIN_SCOPE = 'EXACT_VITE_844_TOOLCHAIN_REFRESH_NOT_ACTIVATION'
VITE_TOOLCHAIN_PROVENANCE = 'qualification/rendezvous/compatible-runtime-dependency-provenance-v12.json'
VITE_TOOLCHAIN_SOURCES = ('package-lock.json', 'scripts/qualify_rendezvous_product_build.mjs')
VITE_TOOLCHAIN_REFERENCES = ('coordinator/host-app-wake-receiving/runtime/source-inputs.json',
    'coordinator/installation-principal/source-manifest.json',
    'coordinator/host-app-wake/source-manifest.json',
    'coordinator/principal-possession/source-manifest.json',
    'coordinator/rich-delivery/source-manifest.json',
    'coordinator/rich-session/source-manifest.json',
    'coordinator/worker-do/source-manifest.json',
    'coordinator/installation-registry/source-manifest.json',
    'qualification/watch-moment/source-manifest.json',
    'scripts/test_rendezvous_deployment_plan.py',)
SOURCE_PROVENANCE['vite_toolchain_delta_sha256'] = VITE_TOOLCHAIN_PIN


def vite_toolchain_delta():
    delta = pinned_working_proof(VITE_TOOLCHAIN_PATH, VITE_TOOLCHAIN_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256',
                           'changes', 'reference_changes', 'reference_additions'}
            and delta['schema_version'] == 1 and delta['scope'] == VITE_TOOLCHAIN_SCOPE
            and delta['base_source'] == '1373f97391935db3f22b233f794daf271d844e3d' and delta['activation_allowed'] is False
            and set(delta['changes']) == set(VITE_TOOLCHAIN_SOURCES)
            and set(delta['reference_changes']) == set(VITE_TOOLCHAIN_REFERENCES)
            and set(delta['reference_additions']) == {VITE_TOOLCHAIN_PROVENANCE})
    return delta


WRANGLER_TOOLCHAIN_PATH = 'docs/rendezvous/wrangler-41721-toolchain-source-delta-v1.json'
WRANGLER_TOOLCHAIN_PIN = 'ffc356fd24f10dfb3d205aada46a568e0359809a0b02258b092194f7bbdfa6be'
WRANGLER_TOOLCHAIN_SCOPE = 'EXACT_WRANGLER_41721_TOOLCHAIN_REFRESH_NOT_ACTIVATION'
WRANGLER_TOOLCHAIN_PROVENANCE = 'qualification/rendezvous/compatible-runtime-dependency-provenance-v13.json'
WRANGLER_TOOLCHAIN_SOURCES = ('package.json', 'package-lock.json', 'scripts/qualify_rendezvous_product_build.mjs')
SOURCE_PROVENANCE['wrangler_toolchain_delta_sha256'] = WRANGLER_TOOLCHAIN_PIN


def wrangler_toolchain_delta():
    delta = pinned_working_proof(WRANGLER_TOOLCHAIN_PATH, WRANGLER_TOOLCHAIN_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256',
                           'changes', 'reference_changes', 'reference_additions'}
            and delta['schema_version'] == 1 and delta['scope'] == WRANGLER_TOOLCHAIN_SCOPE
            and delta['base_source'] == '572bdafe3a46e0a3f177714bfd72bfa54a3638e1' and delta['activation_allowed'] is False
            and set(delta['changes']) == set(WRANGLER_TOOLCHAIN_SOURCES)
            and set(delta['reference_changes']) == set(VITE_TOOLCHAIN_REFERENCES)
            and set(delta['reference_additions']) == {WRANGLER_TOOLCHAIN_PROVENANCE})
    return delta


def read_before_wrangler_toolchain(name):
    raw = read_before_wrangler_41731_toolchain(name)
    if name not in WRANGLER_TOOLCHAIN_SOURCES + VITE_TOOLCHAIN_REFERENCES:
        return raw
    delta = wrangler_toolchain_delta()
    return restore_pinned_dependency_input(raw, delta['changes'].get(name) or delta['reference_changes'][name])


WRANGLER_41731_TOOLCHAIN_PATH = 'docs/rendezvous/wrangler-41731-toolchain-source-delta-v1.json'
WRANGLER_41731_TOOLCHAIN_PIN = 'acbf9541f99c11a5f9c8c02619444e7dd82a96148fe5056851d689737403075b'
WRANGLER_41731_TOOLCHAIN_SCOPE = 'EXACT_WRANGLER_41731_TOOLCHAIN_REFRESH_NOT_ACTIVATION'
WRANGLER_41731_TOOLCHAIN_PROVENANCE = 'qualification/rendezvous/compatible-runtime-dependency-provenance-v14.json'
WRANGLER_41731_TOOLCHAIN_SOURCES = ('package.json', 'package-lock.json', 'scripts/qualify_rendezvous_product_build.mjs')
SOURCE_PROVENANCE['wrangler_41731_toolchain_delta_sha256'] = WRANGLER_41731_TOOLCHAIN_PIN


def wrangler_41731_toolchain_delta():
    delta = pinned_working_proof(WRANGLER_41731_TOOLCHAIN_PATH, WRANGLER_41731_TOOLCHAIN_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256',
                           'changes', 'reference_changes', 'reference_additions'}
            and delta['schema_version'] == 1 and delta['scope'] == WRANGLER_41731_TOOLCHAIN_SCOPE
            and delta['base_source'] == 'd35ebbd626575bd884a3ff3ccbd2229eefac4714' and delta['activation_allowed'] is False
            and set(delta['changes']) == set(WRANGLER_41731_TOOLCHAIN_SOURCES)
            and set(delta['reference_changes']) == set(VITE_TOOLCHAIN_REFERENCES)
            and set(delta['reference_additions']) == {WRANGLER_41731_TOOLCHAIN_PROVENANCE})
    return delta


MAC_WIDGET_CDHASH_PATH = 'docs/rendezvous/mac-widget-cdhash-source-delta-v1.json'
MAC_WIDGET_CDHASH_PIN = '5a1e31bd59f2904649c845a9dc79c0fbe1502c60d9b4586d4a6ecb2d3cf8cb5e'
MAC_WIDGET_CDHASH_SOURCES = ('coordinator/host-app-wake-receiving/native-apple-evidence.d.mts', 'coordinator/host-app-wake-receiving/native-apple-evidence.mjs', 'coordinator/host-app-wake-receiving/native-assertion-crypto.ts', 'src/native-push/first-key-apple.ts', 'src/native-push/installation-first-key.ts', 'src/native-push/installation-reauthorization.ts', 'src/native-push/installation-surface-enrol.ts', 'src/native-push/project-mac-widget-role-status.ts', 'src/native-push/project-widget-reauthorization.ts', 'src/native-push/project-widget-role.ts')
MAC_WIDGET_CDHASH_REFERENCES = ('coordinator/host-app-wake-receiving/runtime/source-inputs.json', 'deployment/host-wake/project_release_actions_evidence.py', 'deployment/host-wake/test_project_release_catalog_writer.py', 'scripts/test_rendezvous_deployment_plan.py', 'src/native-push/project-release-catalog.ts', 'test/apple-project-release-catalog.spec.ts', 'test/native-installation-surface.spec.ts')
SOURCE_PROVENANCE['mac_widget_cdhash_delta_sha256'] = MAC_WIDGET_CDHASH_PIN


def mac_widget_cdhash_delta():
    delta = pinned_working_proof(MAC_WIDGET_CDHASH_PATH, MAC_WIDGET_CDHASH_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256',
                           'changes', 'reference_changes'}
            and delta['schema_version'] == 1
            and delta['scope'] == 'MAC_WIDGET_CDHASH_SOURCE_ONLY'
            and delta['base_source'] == '9e8e18a303de8e80767fdc18aa6aaacf92053adf'
            and delta['activation_allowed'] is False
            and set(delta['changes']) == set(MAC_WIDGET_CDHASH_SOURCES)
            and set(delta['reference_changes']) == set(MAC_WIDGET_CDHASH_REFERENCES))
    return delta



def read_before_mac_widget_cdhash(name):
    raw = before_widget_controller(name)
    if name not in MAC_WIDGET_CDHASH_SOURCES + MAC_WIDGET_CDHASH_REFERENCES:
        return raw
    delta = mac_widget_cdhash_delta()
    return restore_pinned_dependency_input(raw, delta['changes'].get(name) or delta['reference_changes'][name])


APPLE_STATUS_RETRY_PATH = 'docs/rendezvous/apple-status-retry-source-delta-v1.json'
APPLE_STATUS_RETRY_PIN = '55401f29f46a0a9a718c27d3f75aba8e9547671b67b589c79983423cb6378476'
APPLE_STATUS_RETRY_SOURCES = ('coordinator/host-app-wake-receiving/native-apple-evidence.mjs', 'src/live-activity/ordinary-update.ts')
APPLE_STATUS_RETRY_REFERENCE = 'scripts/test_rendezvous_deployment_plan.py'
SOURCE_PROVENANCE['apple_status_retry_delta_sha256'] = APPLE_STATUS_RETRY_PIN


def apple_status_retry_delta():
    delta = pinned_working_proof(APPLE_STATUS_RETRY_PATH, APPLE_STATUS_RETRY_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256',
                           'changes', 'reference_changes'}
            and delta['schema_version'] == 1
            and delta['scope'] == 'APPLE_STATUS_RETRY_SOURCE_ONLY'
            and delta['base_source'] == 'e8e1dbf1403c6822de39d2c9108757d3ae8e0377'
            and delta['activation_allowed'] is False
            and set(delta['changes']) == set(APPLE_STATUS_RETRY_SOURCES)
            and set(delta['reference_changes']) == {APPLE_STATUS_RETRY_REFERENCE, 'test/ordinary-activitykit-update-runtime.spec.ts', 'coordinator/host-app-wake-receiving/runtime/source-inputs.json'})
    return delta


def read_before_apple_status_retry(name):
    raw = read_before_mac_widget_cdhash(name)
    if name not in APPLE_STATUS_RETRY_SOURCES + (APPLE_STATUS_RETRY_REFERENCE, 'test/ordinary-activitykit-update-runtime.spec.ts', 'coordinator/host-app-wake-receiving/runtime/source-inputs.json'):
        return raw
    delta = apple_status_retry_delta()
    return restore_pinned_dependency_input(raw, delta['changes'].get(name) or delta['reference_changes'][name])



WIDGET_FIRST_KEY_SUCCESSOR_PATH = 'docs/rendezvous/widget-first-key-successor-source-delta-v1.json'
WIDGET_FIRST_KEY_SUCCESSOR_PIN = '51af672b1ce88f19917ca98f6f8996a2bfb84935a00c1c57ab7343566f38c58b'
WIDGET_FIRST_KEY_SUCCESSOR_SOURCES = ('src/native-push/first-key-service.ts',)
WIDGET_FIRST_KEY_SUCCESSOR_REFERENCE = 'scripts/test_rendezvous_deployment_plan.py'
SOURCE_PROVENANCE['widget_first_key_successor_delta_sha256'] = WIDGET_FIRST_KEY_SUCCESSOR_PIN


def widget_first_key_successor_delta():
    delta = pinned_working_proof(WIDGET_FIRST_KEY_SUCCESSOR_PATH, WIDGET_FIRST_KEY_SUCCESSOR_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256',
                           'changes', 'reference_changes'}
            and delta['schema_version'] == 1
            and delta['scope'] == 'WIDGET_FIRST_KEY_SUCCESSOR_SOURCE_ONLY'
            and delta['base_source'] == '62e68e095cce47ea5771725c78efbbe5e942675c'
            and delta['activation_allowed'] is False
            and set(delta['changes']) == set(WIDGET_FIRST_KEY_SUCCESSOR_SOURCES)
            and set(delta['reference_changes']) == {WIDGET_FIRST_KEY_SUCCESSOR_REFERENCE})
    return delta


def read_before_widget_first_key_successor(name):
    raw = read_before_apple_status_retry(name)
    if name not in WIDGET_FIRST_KEY_SUCCESSOR_SOURCES + (WIDGET_FIRST_KEY_SUCCESSOR_REFERENCE,):
        return raw
    delta = widget_first_key_successor_delta()
    return restore_pinned_dependency_input(raw, delta['changes'].get(name) or delta['reference_changes'][name])



EXPIRED_APPLE_EVIDENCE_RECOVERY_PATH = 'docs/rendezvous/expired-apple-evidence-recovery-source-delta-v1.json'
EXPIRED_APPLE_EVIDENCE_RECOVERY_PIN = '90c8a551dc46fad7e8c7f608107dfd328c4a214002fd7fa1e81b6a78877cea21'
EXPIRED_APPLE_EVIDENCE_RECOVERY_SOURCES = ('src/native-push/paired-transport.ts',)
EXPIRED_APPLE_EVIDENCE_RECOVERY_REFERENCE = 'scripts/test_rendezvous_deployment_plan.py'
SOURCE_PROVENANCE['expired_apple_evidence_recovery_delta_sha256'] = EXPIRED_APPLE_EVIDENCE_RECOVERY_PIN


def expired_apple_evidence_recovery_delta():
    delta = pinned_working_proof(EXPIRED_APPLE_EVIDENCE_RECOVERY_PATH, EXPIRED_APPLE_EVIDENCE_RECOVERY_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256',
                           'changes', 'reference_changes'}
            and delta['schema_version'] == 1
            and delta['scope'] == 'EXPIRED_APPLE_EVIDENCE_RECOVERY_SOURCE_ONLY'
            and delta['base_source'] == 'd7b12add879f00217244441091e828bd9925689d'
            and delta['activation_allowed'] is False
            and set(delta['changes']) == set(EXPIRED_APPLE_EVIDENCE_RECOVERY_SOURCES)
            and set(delta['reference_changes']) == {EXPIRED_APPLE_EVIDENCE_RECOVERY_REFERENCE})
    return delta


def read_before_expired_apple_evidence_recovery(name):
    raw = read_before_widget_first_key_successor(name)
    if name not in EXPIRED_APPLE_EVIDENCE_RECOVERY_SOURCES + (EXPIRED_APPLE_EVIDENCE_RECOVERY_REFERENCE,):
        return raw
    delta = expired_apple_evidence_recovery_delta()
    return restore_pinned_dependency_input(raw, delta['changes'].get(name) or delta['reference_changes'][name])



WATCH_WIDGET_RECEIPT_PATH = 'docs/rendezvous/watch-widget-receipt-restoration-source-delta-v1.json'
WATCH_WIDGET_RECEIPT_PIN = 'b7e6fe9c4f2ac6f872631b04dffb11b29080c511bbcb7aac2b9ee8c7d1c90c7d'
WATCH_WIDGET_RECEIPT_SOURCES = ('src/native-push/first-key-service.ts', 'src/native-push/paired-transport.ts')
WATCH_WIDGET_RECEIPT_REFERENCE = 'scripts/test_rendezvous_deployment_plan.py'
SOURCE_PROVENANCE['watch_widget_receipt_delta_sha256'] = WATCH_WIDGET_RECEIPT_PIN


def watch_widget_receipt_delta():
    delta = pinned_working_proof(WATCH_WIDGET_RECEIPT_PATH, WATCH_WIDGET_RECEIPT_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256',
                           'changes', 'reference_changes'}
            and delta['schema_version'] == 1
            and delta['scope'] == 'WATCH_WIDGET_RECEIPT_RESTORATION_SOURCE_ONLY'
            and delta['base_source'] == '0f47bd64fafec37404f4cfd977e00b4554777ec8'
            and delta['activation_allowed'] is False
            and set(delta['changes']) == set(WATCH_WIDGET_RECEIPT_SOURCES)
            and set(delta['reference_changes']) == {WATCH_WIDGET_RECEIPT_REFERENCE})
    return delta


def read_before_watch_widget_receipt(name):
    raw = read_before_expired_apple_evidence_recovery(name)
    if name not in WATCH_WIDGET_RECEIPT_SOURCES + (WATCH_WIDGET_RECEIPT_REFERENCE,):
        return raw
    delta = watch_widget_receipt_delta()
    return restore_pinned_dependency_input(raw, delta['changes'].get(name) or delta['reference_changes'][name])



RELAY_RENEWAL_FAILURE_PHASES_PATH = 'docs/rendezvous/relay-renewal-failure-phases-source-delta-v1.json'
RELAY_RENEWAL_FAILURE_PHASES_PIN = 'ffb27c0584b7ec02dfb5ac344acf822b36613e93acafcfa48897394ab11331f3'
RELAY_RENEWAL_FAILURE_PHASES_SOURCE = 'src/native-push/paired-transport.ts'
RELAY_RENEWAL_FAILURE_PHASES_REFERENCE = 'scripts/test_rendezvous_deployment_plan.py'
SOURCE_PROVENANCE['relay_renewal_failure_phases_delta_sha256'] = RELAY_RENEWAL_FAILURE_PHASES_PIN


def relay_renewal_failure_phases_delta():
    delta = pinned_working_proof(RELAY_RENEWAL_FAILURE_PHASES_PATH, RELAY_RENEWAL_FAILURE_PHASES_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256',
                           'changes', 'reference_changes'}
            and delta['schema_version'] == 1
            and delta['scope'] == 'RELAY_RENEWAL_FAILURE_PHASES_SOURCE_ONLY'
            and delta['base_source'] == 'efb69051d58e8b0e3cffca5ed982e9eb74c54642'
            and delta['activation_allowed'] is False
            and set(delta['changes']) == {RELAY_RENEWAL_FAILURE_PHASES_SOURCE}
            and set(delta['reference_changes']) == {RELAY_RENEWAL_FAILURE_PHASES_REFERENCE})
    return delta


def read_before_relay_renewal_failure_phases(name):
    raw = read_before_watch_widget_receipt(name)
    if name not in (RELAY_RENEWAL_FAILURE_PHASES_SOURCE, RELAY_RENEWAL_FAILURE_PHASES_REFERENCE):
        return raw
    delta = relay_renewal_failure_phases_delta()
    return restore_pinned_dependency_input(raw, delta['changes'].get(name) or delta['reference_changes'][name])


def read_before_wrangler_41731_toolchain(name):
    raw = read_before_relay_renewal_failure_phases(name)
    if name not in WRANGLER_41731_TOOLCHAIN_SOURCES + VITE_TOOLCHAIN_REFERENCES:
        return raw
    delta = wrangler_41731_toolchain_delta()
    return restore_pinned_dependency_input(raw, delta['changes'].get(name) or delta['reference_changes'][name])


def read_before_vite_toolchain(name):
    raw = read_before_wrangler_toolchain(name)
    if name not in VITE_TOOLCHAIN_SOURCES + VITE_TOOLCHAIN_REFERENCES:
        return raw
    delta = vite_toolchain_delta()
    return restore_pinned_dependency_input(raw, delta['changes'].get(name) or delta['reference_changes'][name])


def read_before_relay_registration_reason(name):
    raw = read_before_vite_toolchain(name)
    if name not in RELAY_REGISTRATION_REASON_SOURCES + (RELAY_REGISTRATION_REASON_REFERENCE,):
        return raw
    delta = relay_registration_reason_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['before'] != change['after'])
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before']
            and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


def read_before_native_push_diagnostics(name):
    raw = read_before_relay_registration_reason(name)
    if name not in NATIVE_PUSH_DIAGNOSTICS_SOURCES + ('scripts/test_rendezvous_deployment_plan.py',):
        return raw
    delta = native_push_diagnostics_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['before'] != change['after'])
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before']
            and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


def read_before_mobile_project_release(name):
    raw = read_before_native_push_diagnostics(name)
    if name not in MOBILE_PROJECT_RELEASE_SOURCES + MOBILE_PROJECT_RELEASE_REFS:
        return raw
    delta = mobile_project_release_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['before'] != change['after'])
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before']
            and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


INTERNAL_WATCH_PATH = 'docs/rendezvous/internal-watch-source-delta-v1.json'
INTERNAL_WATCH_PIN = '858b33e6549e0c73f697b2f579b40fc1c4d95e7ba555a3aa5fbe35679f44d83a'
INTERNAL_WATCH_CHANGED = (
    'src/watch-lifecycle/project-watch-release.ts',
    'src/watch-lifecycle/shared-watch-reviewed-assembly.ts',
    'src/native-push/project-release-catalog.ts',
    'deployment/host-wake/project_release_actions_evidence.py',
    'deployment/host-wake/test_project_release_actions_evidence.py',
    'test/apple-project-release-catalog.spec.ts',
    'test/project-watch-release.spec.ts',
    'scripts/test_rendezvous_deployment_plan.py',
)
SOURCE_PROVENANCE['internal_watch_delta_sha256'] = INTERNAL_WATCH_PIN


def internal_watch_delta():
    delta = pinned_working_proof(INTERNAL_WATCH_PATH, INTERNAL_WATCH_PIN)
    require(delta['activation_allowed'] is False and delta['base_source'] == 'e447fe1a887bb7d8eda1df6cac41907da7be0128'
            and set(delta['changes']) == set(INTERNAL_WATCH_CHANGED[:2])
            and set(delta['reference_changes']) == set(INTERNAL_WATCH_CHANGED[2:])
            and set(delta['reference_additions']) == {'deployment/host-wake/test_project_release_catalog_canary.py'})
    return delta


def read_before_internal_watch(name):
    raw = read_before_mobile_project_release(name)
    if name not in INTERNAL_WATCH_CHANGED:
        return raw
    delta = internal_watch_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['before'] != change['after'])
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before']
            and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


MOBILE_WIDGET_PATH = 'docs/rendezvous/mobile-widget-source-delta-v1.json'
MOBILE_WIDGET_PIN = '4d047f1b66c2644e507035780f3c515950e19b56f04ce14dbf578187991e0db9'
MOBILE_WIDGET_CHANGED = (
    'src/native-push/installation-surface-enrol.ts',
    'src/native-push/project-mac-widget-role-status.ts',
    'src/native-push/project-widget-reauthorization.ts',
    'src/native-push/project-widget-role.ts',
    'deployment/host-wake/project_release_actions_evidence.py',
    'deployment/host-wake/test_project_release_actions_evidence.py',
    'src/native-push/project-release-catalog.ts',
    'test/apple-project-release-catalog.spec.ts',
    'test/native-installation-surface.spec.ts',
    'test/surface-provider.spec.ts',
    'scripts/test_rendezvous_deployment_plan.py',
)
SOURCE_PROVENANCE['mobile_widget_delta_sha256'] = MOBILE_WIDGET_PIN


def mobile_widget_delta():
    delta = pinned_working_proof(MOBILE_WIDGET_PATH, MOBILE_WIDGET_PIN)
    require(delta['activation_allowed'] is False and delta['base_source'] == 'acd9cf9161cae786d48d8084772edb8c799aee54'
            and set(delta['changes']) == set(MOBILE_WIDGET_CHANGED[:4])
            and set(delta['reference_changes']) == set(MOBILE_WIDGET_CHANGED[4:])
            and set(delta['reference_additions']) == {'migrations/0046_native_project_mobile_widget_internal.sql'})
    return delta


def read_before_mobile_widget(name):
    raw = read_before_internal_watch(name)
    if name not in MOBILE_WIDGET_CHANGED:
        return raw
    delta = mobile_widget_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['before'] != change['after'])
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before']
            and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


def read_before_ask_recipient(name):
    raw = read_before_mobile_widget(name)
    if name not in ASK_RECIPIENT_CHANGED:
        return raw
    delta = ask_recipient_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['before'] != change['after'])
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before']
            and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


def read_before_broker_custody(name):
    raw = read_before_ask_recipient(name)
    if name not in BROKER_CUSTODY_CHANGED:
        return raw
    delta = broker_custody_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['before'] != change['after'])
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before']
            and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


def read_before_device_test_push(name):
    raw = read_before_broker_custody(name)
    if name not in DEVICE_TEST_PUSH_SOURCES and name != DEVICE_TEST_PUSH_REFERENCE:
        return raw
    delta = device_test_push_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['before'] != change['after'])
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before']
            and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


def read_before_composition_minute_fixture(name):
    raw = read_before_device_test_push(name)
    if name not in {COMPOSITION_MINUTE_FIXTURE_SOURCE, COMPOSITION_MINUTE_FIXTURE_REFERENCE}:
        return raw
    delta = composition_minute_fixture_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['before'] != change['after'])
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before'])
    return previous


def read_before_api_release_version_input(name):
    raw = read_before_composition_minute_fixture(name)
    if name not in API_RELEASE_VERSION_REFERENCES:
        return raw
    change = api_release_version_input_delta()['reference_changes'][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['before'] != change['after'])
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before'])
    return previous


def read_before_watch_receipt_reader(name, delta=None):
    raw = read_before_api_release_version_input(name)
    if name not in WATCH_RECEIPT_READER_ROLES['changes'] + WATCH_RECEIPT_READER_ROLES['reference_changes']:
        return raw
    delta = watch_receipt_reader_delta() if delta is None else delta
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['before'] != change['after']
            and type(change['previous_bytes_b64']) is str and len(change['previous_bytes_b64']) <= 2 * 1024 * 1024)
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before']
            and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


def read_before_intake_history_retention(name):
    raw = read_before_watch_actor_ack(name)
    if name not in INTAKE_HISTORY_RETENTION_REFERENCES:
        return raw
    change = intake_history_retention_delta()['reference_changes'][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['before'] != change['after']
            and type(change['previous_bytes_b64']) is str and len(change['previous_bytes_b64']) <= 2 * 1024 * 1024)
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before']
            and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


def read_before_apple_project_intake(name, delta=None):
    raw = read_before_intake_history_retention(name)
    if name not in APPLE_PROJECT_INTAKE_INPUTS['changes'] + APPLE_PROJECT_INTAKE_INPUTS['reference_changes']:
        return raw
    delta = apple_project_intake_delta() if delta is None else delta
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['after'] != change['before']
            and type(change['previous_bytes_b64']) is str and len(change['previous_bytes_b64']) <= 2 * 1024 * 1024)
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before'] and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


def read_before_integrated_five_push(name, delta=None):
    raw = read_before_apple_project_intake(name)
    if delta is None:
        delta = integrated_five_push_delta()
    for role in INTEGRATED_FIVE_PUSH_ROLES[:3]:
        if (change := delta[role].get(name)) is None:
            continue
        require(set(change) == {'before', 'after', 'previous_bytes_b64'}
                and digest(raw) == change['after'] and change['after'] != change['before']
                and isinstance(change['previous_bytes_b64'], str)
                and len(change['previous_bytes_b64']) <= 2 * 1024 * 1024)
        previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
        require(digest(previous) == change['before']
                and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
        return previous
    return raw


def read_before_ordinary_mac_exception_retirement(name):
    raw = read_before_integrated_five_push(name)
    role = next((role for role, names in MAC_MINI_PROFILE_INPUTS.items() if name in names), None)
    if role is None:
        return raw
    change = ordinary_mac_exception_retirement_delta()[role][name]
    require(set(change) == {'before','after','previous_bytes_b64'} and digest(raw) == change['after']
            and change['before'] != change['after'] and isinstance(change['previous_bytes_b64'], str)
            and len(change['previous_bytes_b64']) <= 2 * 1024 * 1024)
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before'] and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


def read_before_ordinary_mac_mini_profile(name):
    raw = read_before_ordinary_mac_exception_retirement(name)
    role = next((role for role, names in MAC_MINI_PROFILE_INPUTS.items() if name in names), None)
    if role is None:
        return raw
    change = ordinary_mac_mini_profile_delta()[role][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'} and change['before'] != change['after']
            and digest(raw) == change['after'] and isinstance(change['previous_bytes_b64'], str)
            and len(change['previous_bytes_b64']) <= 2 * 1024 * 1024)
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before']
            and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


def read_before_watch_moment_owner_reference(name):
    raw = read_before_ordinary_mac_mini_profile(name)
    role = ('reference_changes' if name in WATCH_MOMENT_OWNER_REFERENCES else
            'historical_changes' if name in WATCH_MOMENT_OWNER_HISTORY else None)
    if role is None:
        return raw
    change = watch_moment_owner_reference_delta()[role][name]
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and change['before'] != change['after'] and digest(raw) == change['after'])
    require(isinstance(change['previous_bytes_b64'], str) and len(change['previous_bytes_b64']) <= 2 * 1024 * 1024)
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before']
            and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


def read_before_shared_alert_provider(name):
    raw = read_before_watch_moment_owner_reference(name)
    for role, paths in SHARED_ALERT_PROVIDER_INPUTS.items():
        if role in {'changes', 'reference_changes'} and name in paths:
            return restore_pinned_dependency_input(raw, shared_alert_provider_delta()[role][name])
    return raw


def read_before_workflow_pin_refresh(name):
    raw = read_before_shared_alert_provider(name)
    for role, paths in WORKFLOW_ACTION_DEPENDENCY_INPUTS.items():
        if name in paths:
            change = workflow_action_dependency_delta()[role][name]
            return restore_pinned_dependency_input(raw, change)
    return raw


def read_before_paired_transport_renewal(name):
    raw = read_before_workflow_pin_refresh(name)
    if name not in PAIRED_TRANSPORT_RENEWAL_CHANGES | PAIRED_TRANSPORT_RENEWAL_REFERENCES:
        return raw
    delta = paired_transport_renewal_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    import base64
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(set(change) == {'before', 'after', 'previous_bytes_b64'} and change['before'] != change['after']
            and digest(raw) == change['after'] and digest(previous) == change['before'])
    return previous


def paired_transport_expiry_delta():
    delta = pinned_working_proof(PAIRED_TRANSPORT_EXPIRY_PATH, PAIRED_TRANSPORT_EXPIRY_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'baseline_source_map_sha256',
                           'effective_source_map_sha256', 'production_effect_authorized', 'changes'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_PAIRED_TRANSPORT_EXPIRY_SOURCE_ONLY'
            and delta['base_source'] == '281e54f042c271900f8ce79f204c8225067fa6c2'
            and delta['baseline_source_map_sha256'] == APPLE_PUSH_WORKER_REDIRECT_MAP
            and delta['effective_source_map_sha256'] == PAIRED_TRANSPORT_EXPIRY_MAP
            and delta['production_effect_authorized'] is False
            and set(delta['changes']) == {PAIRED_TRANSPORT_EXPIRY_SOURCE})
    return delta


def read_before_paired_transport_expiry(name):
    raw = read_before_runtime_dependency_lower_chain(name)
    if name != PAIRED_TRANSPORT_EXPIRY_SOURCE:
        return raw
    change = paired_transport_expiry_delta()['changes'][name]
    import base64
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(set(change) == {'before', 'after', 'previous_bytes_b64'} and change['before'] != change['after']
            and digest(raw) == change['after'] and digest(previous) == change['before'])
    return previous


def read_before_apple_push_worker_redirect(name):
    raw = read_before_paired_transport_expiry(name)
    if name not in APPLE_PUSH_WORKER_REDIRECT_INPUTS['changes'] | APPLE_PUSH_WORKER_REDIRECT_INPUTS['reference_changes']:
        return raw
    delta = apple_push_worker_redirect_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    import base64
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(set(change) == {'before', 'after', 'previous_bytes_b64'} and change['before'] != change['after']
            and digest(raw) == change['after'] and digest(previous) == change['before'])
    return previous


def read_before_ordinary_apple_push_production(name):
    raw = read_before_apple_push_worker_redirect(name)
    if name not in ORDINARY_APPLE_PUSH_PRODUCTION_INPUTS['changes'] | ORDINARY_APPLE_PUSH_PRODUCTION_INPUTS['reference_changes']:
        return raw
    delta = ordinary_apple_push_production_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    import base64
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(set(change) == {'before', 'after', 'previous_bytes_b64'} and change['before'] != change['after']
            and digest(raw) == change['after'] and digest(previous) == change['before'])
    return previous


def read_before_ordinary_paired_enrollment(name):
    raw = read_before_ordinary_apple_push_production(name)
    if name not in ORDINARY_PAIRED_ENROLLMENT_CHANGES | ORDINARY_PAIRED_ENROLLMENT_REFERENCES:
        return raw
    delta = ordinary_paired_enrollment_delta()
    return restore_pinned_dependency_input(raw, delta['changes'].get(name) or delta['reference_changes'][name])


def read_before_neutral_paired_runtime(name):
    raw = read_before_ordinary_activitykit_runtime(name)
    if name != NEUTRAL_PAIRED_RUNTIME_SOURCE:
        return raw
    return restore_pinned_dependency_input(raw, neutral_paired_runtime_delta()['changes'][name])


def read_before_host_wake_dispatch_consent(name):
    raw = read_before_neutral_paired_runtime(name)
    if name not in HOST_WAKE_DISPATCH_CONSENT_SOURCES | HOST_WAKE_DISPATCH_CONSENT_REFERENCES:
        return raw
    delta = host_wake_dispatch_consent_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    return restore_pinned_dependency_input(raw, change)


def read_before_ask_dj_credential_fence(name):
    raw = read_before_host_wake_dispatch_consent(name)
    if name not in APPLE_PUSH_ROUTING_FILES:
        return raw
    return restore_pinned_dependency_input(raw, ask_dj_credential_fence_delta()['changes'][name])


def read_before_live_activity_relay(name):
    raw = read_before_ask_dj_credential_fence(name)
    if name != LIVE_ACTIVITY_RELAY_SOURCE:
        return raw
    return restore_pinned_dependency_input(raw, live_activity_relay_delta()['changes'][name])


def read_before_native_widget_testflight(name):
    raw = read_before_live_activity_relay(name)
    if name not in NATIVE_WIDGET_TESTFLIGHT_SOURCES:
        return raw
    return restore_pinned_dependency_input(raw, native_widget_testflight_delta()['changes'][name])


def read_before_foundation_push_locale(name):
    raw = read_before_native_widget_testflight(name)
    if name == HOST_WAKE_INTENT_DISPATCH_SOURCE:
        raw = restore_pinned_dependency_input(raw, host_wake_intent_dispatch_delta()['changes'][name])
    layer = foundation_push_locale_delta()
    change = layer['changes'].get(name) or layer['reference_changes'].get(name)
    return restore_pinned_dependency_input(raw, change) if change else raw


def read_before_private_moment_api_binding(name):
    raw = read_before_foundation_push_locale(name)
    if name not in PRIVATE_MOMENT_API_BINDING_SOURCES | PRIVATE_MOMENT_API_BINDING_REFERENCES:
        return raw
    delta = private_moment_api_binding_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    return restore_pinned_dependency_input(raw, change)


def read_before_host_wake_consent_effect(name):
    raw = read_before_private_moment_api_binding(name)
    if name not in HOST_WAKE_CONSENT_EFFECT_SOURCES | HOST_WAKE_CONSENT_EFFECT_REFERENCES:
        return raw
    delta = host_wake_consent_effect_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    return restore_pinned_dependency_input(raw, change)


def read_before_ordinary_push_capability(name):
    raw = read_before_host_wake_consent_effect(name)
    if name not in ORDINARY_PUSH_CAPABILITY_SOURCES | ORDINARY_PUSH_CAPABILITY_REFERENCES:
        return raw
    import base64
    delta = ordinary_push_capability_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and digest(previous) == change['before']
            and change['before'] != change['after'])
    return previous


def read_before_ordinary_push_revocation(name):
    raw = read_before_ordinary_push_capability(name)
    if name not in ORDINARY_PUSH_REVOCATION_SOURCES | ORDINARY_PUSH_REVOCATION_REFERENCES:
        return raw
    import base64
    delta = ordinary_push_revocation_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    if name == 'package-lock.json':
        return restore_pinned_dependency_input(raw, change)
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and digest(previous) == change['before']
            and change['before'] != change['after'])
    return previous


def read_before_apple_push_delivery(name):
    raw = read_before_ordinary_push_revocation(name)
    if name not in APPLE_PUSH_DELIVERY_SOURCES | APPLE_PUSH_DELIVERY_REFERENCES:
        return raw
    import base64
    delta = apple_push_delivery_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and digest(previous) == change['before']
            and change['before'] != change['after'])
    return previous


def read_before_watch_widget_installation(name):
    raw = read_before_apple_push_delivery(name)
    if name not in WATCH_WIDGET_INSTALLATION_SOURCES:
        return raw
    import base64
    change = watch_widget_installation_delta()['changes'][name]
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and digest(previous) == change['before']
            and change['before'] != change['after'])
    return previous


def wrangler_4164_previous_bytes(name):
    raw = supported_builds_previous_bytes(name, apple_push_routing_previous_bytes(
        name, widget_admission_previous_bytes(name, read_before_watch_widget_installation(name))))
    if name not in WRANGLER_4160_SOURCES | WRANGLER_4164_REFERENCES:
        return raw
    delta = wrangler_4164_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    return restore_pinned_dependency_input(raw, change)


def restore_pinned_dependency_input(raw, change):
    require(set(change) == {'before', 'after', 'revert'} and change['before'] != change['after']
            and digest(raw) == change['after'] and isinstance(change['revert'], list) and change['revert'])
    previous_offset = len(raw) + 1
    for edit in reversed(change['revert']):
        require(set(edit) == {'offset', 'remove', 'restore'} and type(edit['offset']) is int
                and type(edit['remove']) is int and isinstance(edit['restore'], str))
        offset, count = edit['offset'], edit['remove']
        require(0 <= offset < previous_offset and 0 <= count
                and offset + count <= min(previous_offset, len(raw)))
        raw = raw[:offset] + edit['restore'].encode('utf-8') + raw[offset + count:]
        previous_offset = offset
    require(digest(raw) == change['before'])
    return raw


WIDGET_CONTROLLER_POLICY = 'deployment/host-wake/approved-project-release-controllers.json'
WIDGET_CONTROLLER_DELTA = 'docs/rendezvous/widget-controller-policy-delta-v1.json'
WIDGET_CONTROLLER_PIN = 'e043fef0e2ed1043304bf1f6a6022174882b6d51ef7398fec1d6383fa81addf4'
SOURCE_PROVENANCE['widget_controller_delta_sha256'] = WIDGET_CONTROLLER_PIN


def widget_controller_delta():
    delta = pinned_working_proof(WIDGET_CONTROLLER_DELTA, WIDGET_CONTROLLER_PIN)
    require(delta['schema_version'] == 1 and delta['activation_allowed'] is False)
    require(delta['base_source'] == 'e883423b7619518ea7242c9ea53335b6bd422e1a' and delta['changes'] == {})
    require(set(delta['reference_changes']) == {WIDGET_CONTROLLER_POLICY, 'scripts/test_rendezvous_deployment_plan.py'})
    return delta


MOMENT_COPY_PATH = 'docs/rendezvous/moment-notification-copy-source-delta-v1.json'
MOMENT_COPY_PIN = '8f754435c199e173ce27aebebc8dd996b9bfcf5cff4a08c7fc5051cf4fa1cb7f'
MOMENT_COPY_REFERENCES = ('qualification/watch-moment/source-manifest.json', 'src/watch-moment/payload.ts', 'src/watch-moment/wire.ts', 'scripts/test_rendezvous_deployment_plan.py')
MOMENT_COPY_ADDITIONS = ('src/watch-moment/title-catalogue.ts', 'test/watch-moment.spec.ts')
SOURCE_PROVENANCE['moment_notification_copy_delta_sha256'] = MOMENT_COPY_PIN


def moment_copy_delta():
    delta = pinned_working_proof(MOMENT_COPY_PATH, MOMENT_COPY_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'reference_changes', 'reference_additions'}
            and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_MOMENT_NOTIFICATION_COPY_SOURCE_ONLY'
            and delta['base_source'] == '6274944022c6a09eed32dd9eccd3eb8de0d647cc'
            and delta['activation_allowed'] is False
            and set(delta['reference_changes']) == set(MOMENT_COPY_REFERENCES)
            and set(delta['reference_additions']) == set(MOMENT_COPY_ADDITIONS))
    return delta


DJ_CONTRIBUTION_DELTA = 'docs/rendezvous/dj-contribution-title-source-delta-v1.json'
DJ_CONTRIBUTION_PIN = '70b8893c1eaa728fa450469a1e1db8e0a648aef22e69bd4ecc9e13185587884c'
DJ_CONTRIBUTION_REFERENCES = frozenset(('qualification/watch-moment/source-manifest.json', 'src/watch-moment/title-catalogue.ts', 'test/watch-moment.spec.ts', 'scripts/test_rendezvous_deployment_plan.py', 'src/watch-moment/payload.ts'))
SOURCE_PROVENANCE['dj_contribution_title_delta_sha256'] = DJ_CONTRIBUTION_PIN


def dj_contribution_delta():
    delta = pinned_working_proof(DJ_CONTRIBUTION_DELTA, DJ_CONTRIBUTION_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed', 'reference_changes'}
            and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_DJ_CONTRIBUTION_TITLE_SOURCE_ONLY'
            and delta['base_source'] == '4e2756557ad90e4cfa2c23b0a67f572e8ce4edc9'
            and delta['activation_allowed'] is False
            and set(delta['reference_changes']) == DJ_CONTRIBUTION_REFERENCES)
    return delta['reference_changes']


def restore_pinned_moment_copy_input(raw, change):
    import base64

    require(set(change) == {'before', 'after', 'previous_bytes_b64'}
            and digest(raw) == change['after'] and change['before'] != change['after'])
    previous = base64.b64decode(change['previous_bytes_b64'], validate=True)
    require(digest(previous) == change['before']
            and base64.b64encode(previous).decode('ascii') == change['previous_bytes_b64'])
    return previous


APPLE_PUSH_RETRY_PATH = 'docs/rendezvous/apple-push-retry-source-delta-v1.json'
APPLE_PUSH_RETRY_PIN = 'b0816e3e2c2d65b631ec4447080952efcbdcd64d09bc44a90e54f3b8ae406a33'
APPLE_PUSH_RETRY_INPUTS = {
    'changes': frozenset(('src/apns.ts', 'src/handlers/push.ts', 'src/live-activity/ordinary-update.ts',
                          'src/ordinary-alerts/ask-dj-outbound.ts', 'src/watch-moment/outbound-proof.ts')),
    'reference_changes': frozenset(('qualification/watch-moment/source-manifest.json',
                                   'scripts/test_rendezvous_deployment_plan.py', 'src/watch-moment/service.ts',
                                   'src/watch-moment/store.ts', 'test/moment-outbound-proof.spec.ts',
                                   'test/ordinary-activitykit-target.spec.ts', 'test/ordinary-activitykit-update-runtime.spec.ts')),
    'reference_additions': frozenset(('migrations/0048_ordinary_ask_dj_transient_retries.sql', 'test/index.spec.ts')),
}
APPLE_PUSH_RETRY_MAP = '53669394b009fdbc2834ff1a0d8f157a511ffb0764e8dcee9c1fa0081ce5911a'
SOURCE_PROVENANCE.update(apple_push_retry_delta_sha256=APPLE_PUSH_RETRY_PIN,
                         apple_push_retry_source_map_sha256=APPLE_PUSH_RETRY_MAP)


MAC_ALERT_MEASUREMENT_PATH = 'docs/rendezvous/mac-alert-measurement-source-delta-v1.json'
MAC_ALERT_MEASUREMENT_PIN = '33d380f3e5c7c9d863f5d52ed3597dc1792ebdbedd56f22b94ea7f99e304fd35'
MAC_ALERT_MEASUREMENT_MAP = 'cb3ff4e9a304278896e3ab932779af924989bb4ecd55a609168065c52de645fe'
MAC_ALERT_MEASUREMENT_INPUTS = {
    'changes': frozenset(('src/native-push/paired-transport.ts',)),
    'reference_changes': frozenset(('scripts/test_rendezvous_deployment_plan.py',
                                   'src/native-push/project-release-catalog.ts',
                                   'test/apple-project-release-catalog.spec.ts', 'test/moment-outbound-proof.spec.ts')),
}
SOURCE_PROVENANCE.update(mac_alert_measurement_delta_sha256=MAC_ALERT_MEASUREMENT_PIN,
                         mac_alert_measurement_source_map_sha256=MAC_ALERT_MEASUREMENT_MAP)


def mac_alert_measurement_delta():
    delta = pinned_working_proof(MAC_ALERT_MEASUREMENT_PATH, MAC_ALERT_MEASUREMENT_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256', *MAC_ALERT_MEASUREMENT_INPUTS}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_MAC_ALERT_MEASUREMENT_SOURCE_ONLY'
            and delta['base_source'] == 'b5bfc1090ee8fc2313dc205f20cc6f1a5ae3a58b'
            and delta['activation_allowed'] is False
            and delta['baseline_source_map_sha256'] == APPLE_PUSH_RETRY_MAP
            and delta['effective_source_map_sha256'] == MAC_ALERT_MEASUREMENT_MAP
            and all(type(delta[role]) is dict and set(delta[role]) == names
                    for role, names in MAC_ALERT_MEASUREMENT_INPUTS.items()))
    return delta


APPLE_PUSH_CONTINUITY_PATH = 'docs/rendezvous/apple-push-continuity-source-delta-v1.json'
APPLE_PUSH_CONTINUITY_PIN = 'c576b5fbf0d505a4ccc6a1f9e3f2ee6bcdbb4538a83c6081638af40dc1ef85a7'
APPLE_PUSH_CONTINUITY_MAP = '1fd1e66edba001e311a6649fa7586b0a7fd338f107d5762dce22cbfc34e20ef6'
APPLE_PUSH_CONTINUITY_INPUTS = {
    'changes': frozenset((
        'src/host-wake-receiving/ordinary-issuer.ts', 'src/host-wake-receiving/ordinary-native-role.ts',
        'src/host-wake-receiving/ordinary-origin.ts', 'src/host-wake-receiving/ordinary-paired-witness.ts',
        'src/host-wake-receiving/ordinary-runtime.ts',
        'src/host-wake-receiving/ordinary-target.ts', 'src/host-wake-receiving/ordinary-wake.ts',
        'src/live-activity/ordinary-dispatch-support.ts', 'src/live-activity/ordinary-end.ts',
        'src/live-activity/ordinary-update.ts',
    )),
    'source_additions': frozenset(('src/host-wake-receiving/ordinary-cover-distribution.ts',
                                   'src/watch-lifecycle/owned-moment-channel.ts')),
    'reference_changes': frozenset(('qualification/watch-moment/restore/native-channel.case.ts',
                                    'scripts/test_rendezvous_deployment_plan.py',
                                    'test/ordinary-activitykit-target.spec.ts',
                                    'test/ordinary-activitykit-update-runtime.spec.ts')),
    'reference_additions': frozenset(('qualification/cross-runtime/run-current.sh',
                                      'qualification/cross-runtime/run-watch-positive.sh',
                                      'test/ordinary-host-wake-witness.spec.ts',
                                      'migrations/0049_ordinary_host_wake_apple_status.sql')),
}
SOURCE_PROVENANCE.update(apple_push_continuity_delta_sha256=APPLE_PUSH_CONTINUITY_PIN,
                         apple_push_continuity_source_map_sha256=APPLE_PUSH_CONTINUITY_MAP)


def apple_push_continuity_delta():
    delta = pinned_working_proof(APPLE_PUSH_CONTINUITY_PATH, APPLE_PUSH_CONTINUITY_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256', *APPLE_PUSH_CONTINUITY_INPUTS}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_APPLE_PUSH_CONTINUITY_SOURCE_ONLY'
            and delta['base_source'] == '3ab684adff082f83ff47cc3bbfb2f8a6f4fe3f0b'
            and delta['activation_allowed'] is False
            and delta['baseline_source_map_sha256'] == MAC_ALERT_MEASUREMENT_MAP
            and delta['effective_source_map_sha256'] == APPLE_PUSH_CONTINUITY_MAP
            and all(type(delta[role]) is dict and set(delta[role]) == names
                    for role, names in APPLE_PUSH_CONTINUITY_INPUTS.items()))
    return delta


MAC_FULL_SECURITY_ACL_PATH = 'docs/rendezvous/mac-full-security-acl-source-delta-v1.json'
MAC_FULL_SECURITY_ACL_PIN = '160f239c38f9b1a7fffecc8646e303ae2eb3293e380ceb1fa36bb581a951156a'
MAC_FULL_SECURITY_ACL_MAP = '50c87beb16d72368739ff7592da6ffc560c666cf99d82664d9ccb24669c0ca64'
MAC_FULL_SECURITY_ACL_SOURCE = 'coordinator/host-app-wake-receiving/native-apple-evidence.mjs'
MAC_FULL_SECURITY_ACL_REFERENCES = ('coordinator/host-app-wake-receiving/runtime/source-inputs.json', 'scripts/test_rendezvous_deployment_plan.py')
SOURCE_PROVENANCE.update(mac_full_security_acl_delta_sha256=MAC_FULL_SECURITY_ACL_PIN,
                         mac_full_security_acl_source_map_sha256=MAC_FULL_SECURITY_ACL_MAP)


def mac_full_security_acl_delta():
    delta = pinned_working_proof(MAC_FULL_SECURITY_ACL_PATH, MAC_FULL_SECURITY_ACL_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256',
                           'changes', 'reference_changes'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'MAC_FULL_SECURITY_ACL_SOURCE_ONLY'
            and delta['base_source'] == '0e4e995855afdb25ba23e28dd2e5c73eb71050f5'
            and delta['activation_allowed'] is False
            and delta['baseline_source_map_sha256'] == APPLE_PUSH_CONTINUITY_MAP
            and delta['effective_source_map_sha256'] == MAC_FULL_SECURITY_ACL_MAP
            and set(delta['changes']) == {MAC_FULL_SECURITY_ACL_SOURCE}
            and set(delta['reference_changes']) == set(MAC_FULL_SECURITY_ACL_REFERENCES))
    return delta


ACTIVITYKIT_ARTWORK_CLOCK_PATH = 'docs/rendezvous/activitykit-artwork-clock-source-delta-v1.json'
ACTIVITYKIT_ARTWORK_CLOCK_PIN = '332816e738dadaa08d3241468e1d94eefb254d411dc8b9999b1693f05ff5cf1a'
ACTIVITYKIT_ARTWORK_CLOCK_MAP = '33d9ad05b584b9a9cdf4f8be851ed8c5cc55dfe5a561567483d861b88d581814'
ACTIVITYKIT_ARTWORK_CLOCK_SOURCE = 'src/live-activity/ordinary-update.ts'
ACTIVITYKIT_ARTWORK_CLOCK_REFERENCES = ('scripts/test_rendezvous_deployment_plan.py', 'test/ordinary-activitykit-target.spec.ts', 'test/ordinary-activitykit-update-runtime.spec.ts')
SOURCE_PROVENANCE.update(activitykit_artwork_clock_delta_sha256=ACTIVITYKIT_ARTWORK_CLOCK_PIN,
                         activitykit_artwork_clock_source_map_sha256=ACTIVITYKIT_ARTWORK_CLOCK_MAP)


def activitykit_artwork_clock_delta():
    delta = pinned_working_proof(ACTIVITYKIT_ARTWORK_CLOCK_PATH, ACTIVITYKIT_ARTWORK_CLOCK_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256',
                           'changes', 'reference_changes'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'ACTIVITYKIT_ARTWORK_CLOCK_SOURCE_ONLY'
            and delta['base_source'] == '0457460130b90af90935ff8b509c1f2cd3f01c1b'
            and delta['activation_allowed'] is False
            and delta['baseline_source_map_sha256'] == MAC_FULL_SECURITY_ACL_MAP
            and delta['effective_source_map_sha256'] == ACTIVITYKIT_ARTWORK_CLOCK_MAP
            and set(delta['changes']) == {ACTIVITYKIT_ARTWORK_CLOCK_SOURCE}
            and set(delta['reference_changes']) == set(ACTIVITYKIT_ARTWORK_CLOCK_REFERENCES))
    return delta


CATALOG_READER_ACTION_PATH = 'docs/rendezvous/catalog-reader-action-source-delta-v1.json'
CATALOG_READER_ACTION_PIN = 'f4321fbd6e4e8001fdfa50e2aa8e5db13402cfdcefe798194e0f46c16bfb0473'
CATALOG_READER_ACTION_REFERENCES = ('.github/workflows/ingest-project-release.yml', 'scripts/test_rendezvous_deployment_plan.py')
CATALOG_READER_ACTION_WORKFLOWS = ('.github/workflows/ingest-ordinary-host-wake-distributions.yml', '.github/workflows/project-release-catalog-canary.yml')
SOURCE_PROVENANCE['catalog_reader_action_delta_sha256'] = CATALOG_READER_ACTION_PIN


def catalog_reader_action_delta():
    delta = pinned_working_proof(CATALOG_READER_ACTION_PATH, CATALOG_READER_ACTION_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'reference_changes', 'other_changes'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == 'CATALOG_READER_ACTION_SOURCE_ONLY'
            and delta['base_source'] == 'f9e099430dc4b62c08992cb4dc8cd37fafd9f918'
            and delta['activation_allowed'] is False
            and set(delta['reference_changes']) == set(CATALOG_READER_ACTION_REFERENCES)
            and set(delta['other_changes']) == set(CATALOG_READER_ACTION_WORKFLOWS))
    return delta


WRANGLER_41770_TOOLCHAIN_PATH = 'docs/rendezvous/wrangler-41770-toolchain-source-delta-v1.json'
WRANGLER_41770_TOOLCHAIN_PIN = 'e5b491c6e3de22abff686b1cfcefbb661bbfe0dbeb0d48c869b94e8f61e9203e'
WRANGLER_41770_TOOLCHAIN_PROVENANCE = 'qualification/rendezvous/compatible-runtime-dependency-provenance-v15.json'
WRANGLER_41770_TOOLCHAIN_SOURCES = ('package.json', 'package-lock.json', 'scripts/qualify_rendezvous_product_build.mjs')
WRANGLER_41770_TOOLCHAIN_REFERENCES = ('coordinator/host-app-wake-receiving/runtime/source-inputs.json', 'coordinator/host-app-wake/source-manifest.json', 'coordinator/installation-principal/source-manifest.json', 'coordinator/installation-registry/source-manifest.json', 'coordinator/principal-possession/source-manifest.json', 'coordinator/rich-delivery/source-manifest.json', 'coordinator/rich-session/source-manifest.json', 'coordinator/worker-do/source-manifest.json', 'qualification/watch-moment/source-manifest.json', 'scripts/test_rendezvous_deployment_plan.py')
WRANGLER_41770_TOOLCHAIN_SCOPE = 'EXACT_WRANGLER_41770_TOOLCHAIN_REFRESH_NOT_ACTIVATION'
SOURCE_PROVENANCE['wrangler_41770_toolchain_delta_sha256'] = WRANGLER_41770_TOOLCHAIN_PIN


def wrangler_41770_toolchain_delta():
    delta = pinned_working_proof(WRANGLER_41770_TOOLCHAIN_PATH, WRANGLER_41770_TOOLCHAIN_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256',
                           'changes', 'reference_changes', 'reference_additions'}
            and type(delta['schema_version']) is int and delta['schema_version'] == 1
            and delta['scope'] == WRANGLER_41770_TOOLCHAIN_SCOPE
            and delta['base_source'] == '27a2fcba33f018d79b56a74565598cb5b3cb6e9e'
            and delta['activation_allowed'] is False
            and set(delta['changes']) == set(WRANGLER_41770_TOOLCHAIN_SOURCES)
            and set(delta['reference_changes']) == set(WRANGLER_41770_TOOLCHAIN_REFERENCES)
            and set(delta['reference_additions']) == {WRANGLER_41770_TOOLCHAIN_PROVENANCE})
    return delta


def read_before_wrangler_41770_toolchain(name):
    raw = safe_path(name).read_bytes()
    if name not in WRANGLER_41770_TOOLCHAIN_SOURCES + WRANGLER_41770_TOOLCHAIN_REFERENCES:
        return raw
    delta = wrangler_41770_toolchain_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    return restore_pinned_dependency_input(raw, change)


def read_before_catalog_reader_action(name):
    raw = read_before_wrangler_41770_toolchain(name)
    if name not in CATALOG_READER_ACTION_REFERENCES + CATALOG_READER_ACTION_WORKFLOWS:
        return raw
    delta = catalog_reader_action_delta()
    change = delta['reference_changes'].get(name) or delta['other_changes'][name]
    return restore_pinned_dependency_input(raw, change)


def read_before_activitykit_artwork_clock(name, delta=None):
    raw = read_before_catalog_reader_action(name)
    if name not in (ACTIVITYKIT_ARTWORK_CLOCK_SOURCE, *ACTIVITYKIT_ARTWORK_CLOCK_REFERENCES):
        return raw
    delta = delta if delta is not None else activitykit_artwork_clock_delta()
    return restore_pinned_dependency_input(raw, delta['changes'].get(name) or delta['reference_changes'][name])


def read_before_mac_full_security_acl(name, delta=None):
    raw = read_before_activitykit_artwork_clock(name)
    if name not in (MAC_FULL_SECURITY_ACL_SOURCE, *MAC_FULL_SECURITY_ACL_REFERENCES):
        return raw
    delta = delta if delta is not None else mac_full_security_acl_delta()
    return restore_pinned_dependency_input(raw, delta['changes'].get(name) or delta['reference_changes'][name])


def read_before_apple_push_continuity(name, delta=None):
    raw = read_before_mac_full_security_acl(name)
    if name not in APPLE_PUSH_CONTINUITY_INPUTS['changes'] and name not in APPLE_PUSH_CONTINUITY_INPUTS['reference_changes']:
        return raw
    delta = delta if delta is not None else apple_push_continuity_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    return restore_pinned_dependency_input(raw, change)


def read_before_mac_alert_measurement(name, delta=None):
    raw = read_before_apple_push_continuity(name)
    if not any(name in names for names in MAC_ALERT_MEASUREMENT_INPUTS.values()):
        return raw
    delta = delta if delta is not None else mac_alert_measurement_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    return restore_pinned_dependency_input(raw, change)


def apple_push_retry_delta():
    delta = pinned_working_proof(APPLE_PUSH_RETRY_PATH, APPLE_PUSH_RETRY_PIN)
    require(set(delta) == {'schema_version', 'scope', 'base_source', 'activation_allowed',
                           'baseline_source_map_sha256', 'effective_source_map_sha256', *APPLE_PUSH_RETRY_INPUTS}
            and delta['schema_version'] == 1
            and delta['scope'] == 'EXACT_APPLE_PUSH_RETRY_SOURCE_ONLY'
            and delta['base_source'] == '73ebb45a929b0de07d30a2e70f919253fdbbaf58'
            and delta['activation_allowed'] is False
            and delta['effective_source_map_sha256'] == APPLE_PUSH_RETRY_MAP
            and all(set(delta[role]) == names for role, names in APPLE_PUSH_RETRY_INPUTS.items()))
    return delta


def read_before_apple_push_retry(name, delta=None):
    raw = read_before_mac_alert_measurement(name)
    if name not in APPLE_PUSH_RETRY_INPUTS['changes'] and name not in APPLE_PUSH_RETRY_INPUTS['reference_changes']:
        return raw
    delta = delta if delta is not None else apple_push_retry_delta()
    change = delta['changes'].get(name) or delta['reference_changes'][name]
    return restore_pinned_dependency_input(raw, change)


def read_before_dj_contribution(name):
    raw = read_before_apple_push_retry(name)
    if name not in DJ_CONTRIBUTION_REFERENCES:
        return raw
    return restore_pinned_moment_copy_input(raw, dj_contribution_delta()[name])


def read_before_moment_copy(name):
    raw = read_before_dj_contribution(name)
    if name not in MOMENT_COPY_REFERENCES:
        return raw
    return restore_pinned_moment_copy_input(raw, moment_copy_delta()['reference_changes'][name])


def before_widget_controller(name):
    raw = read_before_moment_copy(name)
    if name not in (WIDGET_CONTROLLER_POLICY, 'scripts/test_rendezvous_deployment_plan.py'):
        return raw
    return restore_pinned_dependency_input(raw, widget_controller_delta()['reference_changes'][name])


def baseline():
    sources, refs = baseline_before_wrangler_4164()
    delta = wrangler_4164_delta()
    require(delta['baseline_source_map_sha256'] == source_map_digest(sources))
    for target, changes in ((sources, delta['changes']), (refs, delta['reference_changes'])):
        for name, change in changes.items():
            require(target[name] == change['before'] == digest(wrangler_4164_previous_bytes(name)))
            target[name] = change['after']
    require(delta['effective_source_map_sha256'] == source_map_digest(sources) == WRANGLER_4164_SOURCE_MAP_SHA256)
    old = pinned_working_proof(WRANGLER_4164_PREVIOUS_PROVENANCE, WRANGLER_4164_PREVIOUS_PROVENANCE_SHA256)
    new_pin = delta['reference_additions'][WRANGLER_4164_PROVENANCE]
    new = pinned_working_proof(WRANGLER_4164_PROVENANCE, new_pin)
    require(new['scope'] == delta['scope'] and new['previous_provenance_sha256'] == WRANGLER_4164_PREVIOUS_PROVENANCE_SHA256
            and new['previous_lock_sha256'] == old['dependency_lock_sha256'] == delta['changes']['package-lock.json']['before']
            and new['dependency_lock_sha256'] == sources['package-lock.json']
            and new['installed_inputs_sha256'] == old['installed_inputs_sha256']
            and new['installed_changes'] == {} and new['unchanged_installed_inputs'] == 50
            and new['real_native_or_production_effect'] is False)
    require(WRANGLER_4164_PROVENANCE not in refs and WRANGLER_4164_DELTA_PATH not in refs)
    require(WRANGLER_4164_PREVIOUS_PROVENANCE not in refs)
    refs[WRANGLER_4164_PREVIOUS_PROVENANCE] = WRANGLER_4164_PREVIOUS_PROVENANCE_SHA256
    refs[WRANGLER_4164_PROVENANCE] = new_pin
    refs[WRANGLER_4164_DELTA_PATH] = WRANGLER_4164_DELTA_SHA256
    supported = supported_builds_delta()
    for target, changes in ((sources, supported['changes']), (refs, supported['reference_changes'])):
        for name, change in changes.items():
            require(target[name] == change['before'])
            target[name] = change['after']
    require(source_map_digest(sources) == SUPPORTED_BUILDS_SOURCE_MAP)
    refs[SUPPORTED_BUILDS_DELTA_PATH] = SUPPORTED_BUILDS_DELTA_PIN
    push = apple_push_routing_delta()
    for name, change in push['changes'].items():
        previous = private_ask_dj_reply_previous_bytes(name, read_before_watch_widget_installation(name))
        require(sources[name] == change['before'] == digest(apple_push_routing_previous_bytes(name, previous)))
        sources[name] = change['after']
    require(source_map_digest(sources) == APPLE_PUSH_ROUTING_MAP)
    require(APPLE_PUSH_ROUTING_REFERENCE not in refs and APPLE_PUSH_ROUTING_REFERENCE not in sources)
    refs.update(push['reference_additions'])
    refs[APPLE_PUSH_ROUTING_PATH] = APPLE_PUSH_ROUTING_PIN
    widget = widget_admission_delta()
    for hashes, changes in ((sources, widget['changes']), (refs, widget['reference_changes'])):
        for name, change in changes.items():
            require(hashes[name] == change['before']
                    == digest(widget_admission_previous_bytes(name, read_before_watch_widget_installation(name))))
            hashes[name] = change['after']
    require(source_map_digest(sources) == WIDGET_ADMISSION_MAP)
    refs[WIDGET_ADMISSION_PATH] = WIDGET_ADMISSION_PIN
    rotation = alert_rotation_delta()
    for hashes, changes in ((sources, rotation['changes']), (refs, rotation['reference_changes'])):
        for name, change in changes.items():
            require(hashes[name] == change['before']
                    == digest(alert_rotation_previous_bytes(name, read_before_watch_widget_installation(name))))
            hashes[name] = change['after']
    require(source_map_digest(sources) == ALERT_ROTATION_MAP)
    refs[ALERT_ROTATION_PATH] = ALERT_ROTATION_PIN
    mac = mac_widget_delta()
    for hashes, changes in ((sources, mac['changes']), (refs, mac['reference_changes'])):
        for name, change in changes.items():
            require(hashes[name] == change['before']
                    == digest(mac_widget_previous_bytes(name, read_before_watch_widget_installation(name))))
            hashes[name] = change['after']
    require(source_map_digest(sources) == MAC_WIDGET_MAP)
    refs[MAC_WIDGET_PATH] = MAC_WIDGET_PIN
    dependency = npm_dependency_delta()
    for hashes, changes in ((sources, dependency['changes']), (refs, dependency['reference_changes'])):
        for name, change in changes.items():
            require(hashes[name] == change['before']
                    == digest(npm_dependency_previous_bytes(name, read_before_watch_widget_installation(name))))
            hashes[name] = change['after']
    require(source_map_digest(sources) == NPM_DEPENDENCY_MAP)
    dependency_pin = dependency['reference_additions'][NPM_DEPENDENCY_PROVENANCE]
    current = pinned_working_proof(NPM_DEPENDENCY_PROVENANCE, dependency_pin)
    previous_inputs = new['installed_inputs_sha256']
    current_inputs = current['installed_inputs_sha256']
    require(current['previous_provenance_sha256'] == new_pin
            and current['previous_lock_sha256'] == new['dependency_lock_sha256']
            and current['dependency_lock_sha256'] == sources['package-lock.json']
            and current['scope'] == NPM_DEPENDENCY_SCOPE
            and current['real_native_or_production_effect'] is False
            and set(current_inputs) == set(previous_inputs))
    changes = {path: {'before': pin, 'after': current_inputs[path]}
               for path, pin in previous_inputs.items() if current_inputs[path] != pin}
    require(set(changes) == {'node_modules/asn1js/build/index.js'}
            and changes == current['installed_changes']
            and current['unchanged_installed_inputs'] == len(current_inputs) - len(changes))
    refs[NPM_DEPENDENCY_PROVENANCE] = dependency_pin
    refs[NPM_DEPENDENCY_DELTA] = NPM_DEPENDENCY_PIN
    private_reply = private_ask_dj_reply_delta()
    for hashes, changes in ((sources, private_reply['changes']), (refs, private_reply['reference_changes'])):
        for name, change in changes.items():
            require(hashes[name] == change['before']
                    == digest(private_ask_dj_reply_previous_bytes(
                         name, apple_moment_platform_previous_bytes(name, read_before_watch_widget_installation(name)))))
            hashes[name] = change['after']
    require(source_map_digest(sources) == PRIVATE_ASK_DJ_REPLY_MAP)
    refs[PRIVATE_ASK_DJ_REPLY_DELTA] = PRIVATE_ASK_DJ_REPLY_PIN
    name = APPLE_MOMENT_PLATFORM_REFERENCE
    change = apple_moment_platform_delta()['reference_changes'][name]
    require(refs[name] == change['before']
            == digest(apple_moment_platform_previous_bytes(name, read_before_watch_widget_installation(name))))
    refs[name] = change['after']
    refs[APPLE_MOMENT_PLATFORM_PATH] = APPLE_MOMENT_PLATFORM_PIN
    delta = watch_widget_installation_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for name, change in delta['changes'].items():
        require(sources[name] == change['before'] == digest(read_before_watch_widget_installation(name)))
        sources[name] = change['after']
    require(source_map_digest(sources) == WATCH_WIDGET_INSTALLATION_MAP)
    refs[WATCH_WIDGET_INSTALLATION_PATH] = WATCH_WIDGET_INSTALLATION_PIN
    delivery = apple_push_delivery_delta()
    for hashes, changes in ((sources, delivery['changes']), (refs, delivery['reference_changes'])):
        for name, change in changes.items():
            require(hashes[name] == change['before'] == digest(read_before_apple_push_delivery(name)))
            hashes[name] = change['after']
    require(source_map_digest(sources) == APPLE_PUSH_DELIVERY_MAP
            and not APPLE_PUSH_DELIVERY_ADDITIONS.intersection(sources.keys() | refs.keys()))
    refs.update(delivery['reference_additions'])
    refs[APPLE_PUSH_DELIVERY_PATH] = APPLE_PUSH_DELIVERY_PIN
    revocation = ordinary_push_revocation_delta()
    for hashes, changes in ((sources, revocation['changes']), (refs, revocation['reference_changes'])):
        for name, change in changes.items():
            require(hashes[name] == change['before'] == digest(read_before_ordinary_push_revocation(name)))
            hashes[name] = change['after']
    require(source_map_digest(sources) == ORDINARY_PUSH_REVOCATION_MAP
            and not ORDINARY_PUSH_REVOCATION_ADDITIONS.intersection(sources.keys() | refs.keys()))
    refs.update(revocation['reference_additions'])
    refs[ORDINARY_PUSH_REVOCATION_PATH] = ORDINARY_PUSH_REVOCATION_PIN
    capability = ordinary_push_capability_delta()
    for hashes, changes in ((sources, capability['changes']), (refs, capability['reference_changes'])):
        for name, change in changes.items():
            require(hashes[name] == change['before'] == digest(read_before_ordinary_push_capability(name)))
            hashes[name] = change['after']
    require(source_map_digest(sources) == ORDINARY_PUSH_CAPABILITY_MAP
            and not ORDINARY_PUSH_CAPABILITY_ADDITIONS.intersection(sources.keys() | refs.keys()))
    refs.update(capability['reference_additions'])
    refs[ORDINARY_PUSH_CAPABILITY_PATH] = ORDINARY_PUSH_CAPABILITY_PIN
    consent = host_wake_consent_effect_delta()
    for hashes, changes in ((sources, consent['changes']), (refs, consent['reference_changes'])):
        for name, change in changes.items():
            require(hashes[name] == change['before'] == digest(read_before_host_wake_consent_effect(name)))
            hashes[name] = change['after']
    require(source_map_digest(sources) == HOST_WAKE_CONSENT_EFFECT_MAP)
    refs[HOST_WAKE_CONSENT_EFFECT_PATH] = HOST_WAKE_CONSENT_EFFECT_PIN
    private_moment = private_moment_api_binding_delta()
    for hashes, changes in ((sources, private_moment['changes']), (refs, private_moment['reference_changes'])):
        for name, change in changes.items():
            require(hashes[name] == change['before'] == digest(read_before_private_moment_api_binding(name)))
            hashes[name] = change['after']
    require(source_map_digest(sources) == PRIVATE_MOMENT_API_BINDING_MAP)
    refs[PRIVATE_MOMENT_API_BINDING_PATH] = PRIVATE_MOMENT_API_BINDING_PIN
    locale = foundation_push_locale_delta()
    for hashes, changes in ((sources, locale['changes']), (refs, locale['reference_changes'])):
        for name, change in changes.items():
            require(hashes[name] == change['before'] == digest(read_before_foundation_push_locale(name)))
            hashes[name] = change['after']
    require(source_map_digest(sources) == FOUNDATION_PUSH_LOCALE_MAP)
    refs[FOUNDATION_PUSH_LOCALE_PATH] = FOUNDATION_PUSH_LOCALE_PIN
    name = HOST_WAKE_INTENT_DISPATCH_SOURCE
    change = host_wake_intent_dispatch_delta()['changes'][name]
    require(sources[name] == change['before'] == digest(read_before_foundation_push_locale(name)))
    sources[name] = change['after']
    require(source_map_digest(sources) == HOST_WAKE_INTENT_DISPATCH_MAP)
    refs[HOST_WAKE_INTENT_DISPATCH_PATH] = HOST_WAKE_INTENT_DISPATCH_PIN
    for name, change in native_widget_testflight_delta()['changes'].items():
        require(sources[name] == change['before'] == digest(read_before_native_widget_testflight(name)))
        sources[name] = change['after']
    require(source_map_digest(sources) == NATIVE_WIDGET_TESTFLIGHT_MAP)
    refs[NATIVE_WIDGET_TESTFLIGHT_PATH] = NATIVE_WIDGET_TESTFLIGHT_PIN
    name = LIVE_ACTIVITY_RELAY_SOURCE
    change = live_activity_relay_delta()['changes'][name]
    require(sources[name] == change['before'] == digest(read_before_live_activity_relay(name)))
    sources[name] = change['after']
    require(source_map_digest(sources) == LIVE_ACTIVITY_RELAY_MAP)
    refs[LIVE_ACTIVITY_RELAY_PATH] = LIVE_ACTIVITY_RELAY_PIN
    for name, change in ask_dj_credential_fence_delta()['changes'].items():
        require(sources[name] == change['before'] == digest(read_before_ask_dj_credential_fence(name)))
        sources[name] = change['after']
    require(source_map_digest(sources) == ASK_DJ_CREDENTIAL_FENCE_MAP)
    refs[ASK_DJ_CREDENTIAL_FENCE_PATH] = ASK_DJ_CREDENTIAL_FENCE_PIN
    dispatch_consent = host_wake_dispatch_consent_delta()
    for mapping, changes in ((sources, dispatch_consent['changes']), (refs, dispatch_consent['reference_changes'])):
        for name, change in changes.items():
            require(mapping[name] == change['before'] == digest(read_before_host_wake_dispatch_consent(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == HOST_WAKE_DISPATCH_CONSENT_MAP)
    refs[HOST_WAKE_DISPATCH_CONSENT_PATH] = HOST_WAKE_DISPATCH_CONSENT_PIN
    neutral = neutral_paired_runtime_delta()
    name = NEUTRAL_PAIRED_RUNTIME_SOURCE
    change = neutral['changes'][name]
    require(sources[name] == change['before'] == digest(read_before_neutral_paired_runtime(name)))
    sources[name] = change['after']
    for mapping, additions in ((sources, neutral['source_additions']), (refs, neutral['reference_additions'])):
        for name, pin in additions.items():
            require(name not in mapping and digest(read_before_ordinary_host_wake_target_policy(name)) == pin)
            mapping[name] = pin
    require(source_map_digest(sources) == NEUTRAL_PAIRED_RUNTIME_MAP)
    refs[NEUTRAL_PAIRED_RUNTIME_PATH] = NEUTRAL_PAIRED_RUNTIME_PIN
    activity = ordinary_activitykit_runtime_delta()
    name = ORDINARY_ACTIVITYKIT_RUNTIME_SOURCE
    change = activity['changes'][name]
    require(sources[name] == change['before'] == digest(read_before_ordinary_activitykit_runtime(name)))
    sources[name] = change['after']
    for mapping, additions in ((sources, activity['source_additions']), (refs, activity['reference_additions'])):
        for name, pin in additions.items():
            require(name not in mapping and digest(read_before_ordinary_apple_push_production(name)) == pin)
            mapping[name] = pin
    require(source_map_digest(sources) == ORDINARY_ACTIVITYKIT_RUNTIME_MAP)
    refs[ORDINARY_ACTIVITYKIT_RUNTIME_PATH] = ORDINARY_ACTIVITYKIT_RUNTIME_PIN
    host_wake = ordinary_host_wake_runtime_delta()
    name = ORDINARY_HOST_WAKE_RUNTIME_SOURCE
    change = host_wake['changes'][name]
    require(sources[name] == change['before'] == digest(read_before_ordinary_host_wake_runtime(name)))
    sources[name] = change['after']
    for mapping, additions in ((sources, host_wake['source_additions']), (refs, host_wake['reference_additions'])):
        for name, pin in additions.items():
            require(name not in mapping and digest(read_before_ordinary_host_wake_origin(name)) == pin)
            mapping[name] = pin
    require(source_map_digest(sources) == ORDINARY_HOST_WAKE_RUNTIME_MAP)
    refs[ORDINARY_HOST_WAKE_RUNTIME_PATH] = ORDINARY_HOST_WAKE_RUNTIME_PIN
    portable_moments = portable_moments_runtime_delta()
    name = PORTABLE_MOMENTS_RUNTIME_SOURCE
    change = portable_moments['changes'][name]
    require(sources[name] == change['before'] == digest(read_before_portable_moments_runtime(name)))
    sources[name] = change['after']
    for mapping, additions in ((sources, portable_moments['source_additions']), (refs, portable_moments['reference_additions'])):
        for name, pin in additions.items():
            require(name not in mapping and digest(read_before_ordinary_alert_delivery(name)) == pin)
            mapping[name] = pin
    require(source_map_digest(sources) == PORTABLE_MOMENTS_RUNTIME_MAP)
    refs[PORTABLE_MOMENTS_RUNTIME_PATH] = PORTABLE_MOMENTS_RUNTIME_PIN
    ordinary_alerts = ordinary_alert_runtime_delta()
    name = ORDINARY_ALERT_RUNTIME_SOURCE
    change = ordinary_alerts['changes'][name]
    require(sources[name] == change['before'] == digest(read_before_ordinary_alert_runtime(name)))
    sources[name] = change['after']
    for mapping, additions in ((sources, ordinary_alerts['source_additions']), (refs, ordinary_alerts['reference_additions'])):
        for name, pin in additions.items():
            require(name not in mapping and digest(read_before_ordinary_alert_rotation(name)) == pin)
            mapping[name] = pin
    require(source_map_digest(sources) == ORDINARY_ALERT_RUNTIME_MAP)
    refs[ORDINARY_ALERT_RUNTIME_PATH] = ORDINARY_ALERT_RUNTIME_PIN
    rotation = ordinary_alert_rotation_delta()
    name = ORDINARY_ALERT_ROTATION_SOURCE
    change = rotation['changes'][name]
    require(sources[name] == change['before'] == digest(read_before_ordinary_alert_rotation(name)))
    sources[name] = change['after']
    for name, pin in rotation['reference_additions'].items():
        require(name not in refs and digest(safe_path(name).read_bytes()) == pin)
        refs[name] = pin
    require(source_map_digest(sources) == ORDINARY_ALERT_ROTATION_MAP)
    refs[ORDINARY_ALERT_ROTATION_PATH] = ORDINARY_ALERT_ROTATION_PIN
    origin = ordinary_host_wake_origin_delta()
    for name, change in origin['changes'].items():
        require(sources[name] == change['before'] == digest(read_before_ordinary_host_wake_origin(name)))
        sources[name] = change['after']
    for mapping, additions in ((sources, origin['source_additions']), (refs, origin['reference_additions'])):
        for name, pin in additions.items():
            require(name not in mapping and digest(read_before_ordinary_apple_push_production(name)) == pin)
            mapping[name] = pin
    require(source_map_digest(sources) == ORDINARY_HOST_WAKE_ORIGIN_MAP)
    refs[ORDINARY_HOST_WAKE_ORIGIN_PATH] = ORDINARY_HOST_WAKE_ORIGIN_PIN
    delivery = ordinary_alert_delivery_delta()
    for name, change in delivery['changes'].items():
        require(sources[name] == change['before'] == digest(read_before_ordinary_alert_delivery(name)))
        sources[name] = change['after']
    for name, pin in delivery['source_additions'].items():
        require(name not in sources and digest(read_before_ordinary_ask_dj_outbound(name)) == pin)
        sources[name] = pin
    require(source_map_digest(sources) == ORDINARY_ALERT_DELIVERY_MAP)
    refs[ORDINARY_ALERT_DELIVERY_PATH] = ORDINARY_ALERT_DELIVERY_PIN
    reacquisition = ordinary_alert_reacquisition_delta()
    name = ORDINARY_ALERT_REACQUISITION_SOURCE
    change = reacquisition['changes'][name]
    require(sources[name] == change['before'] == digest(read_before_ordinary_alert_reacquisition(name)))
    sources[name] = change['after']
    require(source_map_digest(sources) == ORDINARY_ALERT_REACQUISITION_MAP)
    refs[ORDINARY_ALERT_REACQUISITION_PATH] = ORDINARY_ALERT_REACQUISITION_PIN
    target_policy = ordinary_host_wake_target_policy_delta()
    for name, change in target_policy['changes'].items():
        require(sources[name] == change['before'] == digest(read_before_ordinary_host_wake_target_policy(name)))
        sources[name] = change['after']
    require(source_map_digest(sources) == ORDINARY_HOST_WAKE_TARGET_POLICY_MAP)
    refs[ORDINARY_HOST_WAKE_TARGET_POLICY_PATH] = ORDINARY_HOST_WAKE_TARGET_POLICY_PIN
    ask_dj_outbound = ordinary_ask_dj_outbound_delta()
    for name, change in ask_dj_outbound['changes'].items():
        require(sources[name] == change['before'] == digest(read_before_ordinary_ask_dj_outbound(name)))
        sources[name] = change['after']
    for mapping, additions in ((sources, ask_dj_outbound['source_additions']), (refs, ask_dj_outbound['reference_additions'])):
        for name, pin in additions.items():
            require(name not in mapping and digest(read_before_ordinary_paired_enrollment(name)) == pin)
            mapping[name] = pin
    require(source_map_digest(sources) == ORDINARY_ASK_DJ_OUTBOUND_MAP)
    refs[ORDINARY_ASK_DJ_OUTBOUND_PATH] = ORDINARY_ASK_DJ_OUTBOUND_PIN
    enrollment = ordinary_paired_enrollment_delta()
    for mapping, changes in ((sources, enrollment['changes']), (refs, enrollment['reference_changes'])):
        for name, change in changes.items():
            require(mapping[name] == change['before'] == digest(read_before_ordinary_paired_enrollment(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == ORDINARY_PAIRED_ENROLLMENT_MAP)
    refs[ORDINARY_PAIRED_ENROLLMENT_PATH] = ORDINARY_PAIRED_ENROLLMENT_PIN
    production = ordinary_apple_push_production_delta()
    for mapping, changes, additions in ((sources, production['changes'], production['source_additions']),
                                        (refs, production['reference_changes'], production['reference_additions'])):
        for name, change in changes.items():
            require(mapping[name] == change['before'] == digest(read_before_ordinary_apple_push_production(name)))
            mapping[name] = change['after']
        for name, pin in additions.items():
            require(name not in mapping and digest(read_before_apple_push_worker_redirect(name)) == pin)
            mapping[name] = pin
    require(source_map_digest(sources) == ORDINARY_APPLE_PUSH_PRODUCTION_MAP)
    refs[ORDINARY_APPLE_PUSH_PRODUCTION_PATH] = ORDINARY_APPLE_PUSH_PRODUCTION_PIN
    redirect = apple_push_worker_redirect_delta()
    for mapping, changes in ((sources, redirect['changes']), (refs, redirect['reference_changes'])):
        for name, change in changes.items():
            require(mapping[name] == change['before'] == digest(read_before_apple_push_worker_redirect(name)))
            mapping[name] = change['after']
    for name, pin in redirect['source_additions'].items():
        require(name not in sources and digest(safe_path(name).read_bytes()) == pin)
        sources[name] = pin
    require(source_map_digest(sources) == APPLE_PUSH_WORKER_REDIRECT_MAP)
    refs[APPLE_PUSH_WORKER_REDIRECT_PATH] = APPLE_PUSH_WORKER_REDIRECT_PIN
    expiry = paired_transport_expiry_delta()
    name = PAIRED_TRANSPORT_EXPIRY_SOURCE
    change = expiry['changes'][name]
    require(sources[name] == change['before'] == digest(read_before_paired_transport_expiry(name)))
    sources[name] = change['after']
    require(source_map_digest(sources) == PAIRED_TRANSPORT_EXPIRY_MAP)
    refs[PAIRED_TRANSPORT_EXPIRY_PATH] = PAIRED_TRANSPORT_EXPIRY_PIN
    workflow = runtime_dependency_lower_chain_delta()
    for mapping, changes in ((sources, workflow['changes']), (refs, workflow['reference_changes'])):
        for name, change in changes.items():
            require(mapping[name] == change['before'] == digest(read_before_runtime_dependency_lower_chain(name)))
            mapping[name] = change['after']
    for name in workflow['other_changes']:
        read_before_runtime_dependency_lower_chain(name)
    require(source_map_digest(sources) == RUNTIME_DEPENDENCY_LOWER_CHAIN_MAP)
    provenance_path = 'qualification/rendezvous/compatible-runtime-dependency-provenance-v11.json'
    predecessor_path = 'qualification/rendezvous/compatible-runtime-dependency-provenance-v10.json'
    previous = pinned_working_proof(predecessor_path, refs[predecessor_path])
    current = pinned_working_proof(provenance_path, workflow['provenance_sha256'])
    require(set(current) == set(previous) and current['scope'] == workflow['scope']
            and current['previous_provenance_sha256'] == refs[predecessor_path]
            and current['previous_lock_sha256'] == previous['dependency_lock_sha256']
            and current['dependency_lock_sha256'] == sources['package-lock.json']
            and current['real_native_or_production_effect'] is False
            and set(current['installed_inputs_sha256']) == set(previous['installed_inputs_sha256']))
    changed = {path: {'before': pin, 'after': current['installed_inputs_sha256'][path]}
               for path, pin in previous['installed_inputs_sha256'].items()
               if current['installed_inputs_sha256'][path] != pin}
    require(len(changed) == 8 and all(path.startswith('node_modules/cbor/lib/') for path in changed)
            and changed == current['installed_changes']
            and current['unchanged_installed_inputs'] == len(current['installed_inputs_sha256']) - len(changed))
    lock = decode(read_before_vite_toolchain('package-lock.json'))['packages']
    require([p['path'] for p in current['packages']] == [p['path'] for p in previous['packages']])
    for package in current['packages']:
        require(package['version'] == lock[package['path']]['version']
                and package['integrity'] == lock[package['path']]['integrity'])
    refs[provenance_path] = workflow['provenance_sha256']
    refs[RUNTIME_DEPENDENCY_LOWER_CHAIN_PATH] = RUNTIME_DEPENDENCY_LOWER_CHAIN_PIN
    renewal = paired_transport_renewal_delta()
    for mapping, changes in ((sources, renewal['changes']), (refs, renewal['reference_changes'])):
        for name, change in changes.items():
            require(mapping[name] == change['before'] == digest(read_before_paired_transport_renewal(name)))
            mapping[name] = change['after']
    for name, pin in renewal['source_additions'].items():
        require(name not in sources and digest(read_before_paired_transport_renewal(name)) == pin)
        sources[name] = pin
    require(source_map_digest(sources) == PAIRED_TRANSPORT_RENEWAL_MAP)
    refs[PAIRED_TRANSPORT_RENEWAL_PATH] = PAIRED_TRANSPORT_RENEWAL_PIN
    action_refresh = workflow_action_dependency_delta()
    for mapping, changes in ((sources, action_refresh['changes']), (refs, action_refresh['reference_changes'])):
        for name, change in changes.items():
            require(mapping[name] == change['before'] == digest(read_before_workflow_pin_refresh(name)))
            mapping[name] = change['after']
    for name in action_refresh['other_changes']:
        read_before_workflow_pin_refresh(name)
    require(source_map_digest(sources) == WORKFLOW_ACTION_DEPENDENCY_MAP)
    refs[WORKFLOW_ACTION_DEPENDENCY_PATH] = WORKFLOW_ACTION_DEPENDENCY_PIN
    shared_alert = shared_alert_provider_delta()
    for mapping, changes in ((sources, shared_alert['changes']), (refs, shared_alert['reference_changes'])):
        for name, change in changes.items():
            require(mapping[name] == change['before'] == digest(read_before_shared_alert_provider(name)))
            mapping[name] = change['after']
    for name, pin in shared_alert['source_additions'].items():
        require(name not in sources and name not in refs and digest(read_before_ordinary_mac_mini_profile(name)) == pin)
        sources[name] = pin
    for name, pin in shared_alert['reference_additions'].items():
        require(name not in refs and name not in sources and digest(read_before_ordinary_mac_mini_profile(name)) == pin)
        refs[name] = pin
    require(source_map_digest(sources) == SHARED_ALERT_PROVIDER_MAP)
    refs[SHARED_ALERT_PROVIDER_PATH] = SHARED_ALERT_PROVIDER_PIN
    for name, change in watch_moment_owner_reference_delta()['reference_changes'].items():
        require(refs[name] == change['before'] == digest(read_before_watch_moment_owner_reference(name)))
        refs[name] = change['after']
    for name in WATCH_MOMENT_OWNER_HISTORY:
        read_before_watch_moment_owner_reference(name)
    refs[WATCH_MOMENT_OWNER_REFERENCE_PATH] = WATCH_MOMENT_OWNER_REFERENCE_PIN
    profile = ordinary_mac_mini_profile_delta()
    for role, mapping in (('changes', sources), ('reference_changes', refs)):
        for name, change in profile[role].items():
            require(mapping[name] == change['before'] == digest(read_before_ordinary_mac_mini_profile(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == MAC_MINI_PROFILE_MAP)
    refs[MAC_MINI_PROFILE_PATH] = MAC_MINI_PROFILE_PIN

    retirement = ordinary_mac_exception_retirement_delta()
    for role, mapping in (('changes', sources), ('reference_changes', refs)):
        for name, change in retirement[role].items():
            require(mapping[name] == change['before'] == digest(read_before_ordinary_mac_exception_retirement(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == MAC_EXCEPTION_RETIREMENT_MAP)
    refs[MAC_EXCEPTION_RETIREMENT_PATH] = MAC_EXCEPTION_RETIREMENT_PIN
    integrated = integrated_five_push_delta()
    for role, mapping in (('changes', sources), ('reference_changes', refs)):
        for name, change in integrated[role].items():
            require(mapping[name] == change['before'] == digest(read_before_integrated_five_push(name, integrated)))
            mapping[name] = change['after']
    for name, change in integrated['historical_changes'].items():
        require(name not in sources and name not in refs
                and digest(read_before_integrated_five_push(name, integrated)) == change['before'])
        refs[name] = change['after']
    for role, mapping in (('source_additions', sources), ('reference_additions', refs)):
        for name, pin in integrated[role].items():
            require(name not in sources and name not in refs and digest(read_before_apple_project_intake(name)) == pin)
            mapping[name] = pin
    require(source_map_digest(sources) == integrated['effective_source_map_sha256'])
    refs[INTEGRATED_FIVE_PUSH_PATH] = INTEGRATED_FIVE_PUSH_PIN
    forward = apple_project_intake_delta()
    require(source_map_digest(sources) == forward['baseline_source_map_sha256'])
    for role, mapping in (('changes', sources), ('reference_changes', refs)):
        for name, change in forward[role].items():
            require(mapping[name] == change['before'] == digest(read_before_apple_project_intake(name, forward)))
            mapping[name] = change['after']
    for role, mapping in (('source_additions', sources), ('reference_additions', refs)):
        for name, pin in forward[role].items():
            require(name not in sources and name not in refs and digest(read_before_mobile_widget(name)) == pin)
            mapping[name] = pin
    require(source_map_digest(sources) == forward['effective_source_map_sha256'])
    refs[APPLE_PROJECT_INTAKE_PATH] = APPLE_PROJECT_INTAKE_PIN
    retention = intake_history_retention_delta()
    for name in INTAKE_HISTORY_RETENTION_REFERENCES:
        change = retention['reference_changes'][name]
        require(refs[name] == change['before'] == digest(read_before_intake_history_retention(name)))
        refs[name] = change['after']
    refs[INTAKE_HISTORY_RETENTION_PATH] = INTAKE_HISTORY_RETENTION_PIN
    watch = watch_actor_ack_delta()
    require(source_map_digest(sources) == watch['baseline_source_map_sha256'])
    for role, mapping in (('changes', sources), ('reference_changes', refs)):
        for name, change in watch[role].items():
            require(mapping[name] == change['before'] == digest(read_before_watch_actor_ack(name, watch)))
            mapping[name] = change['after']
    for role, mapping in (('source_additions', sources), ('reference_additions', refs)):
        for name, pin in watch[role].items():
            require(name not in sources and name not in refs and digest(read_before_watch_receipt_reader(name)) == pin)
            mapping[name] = pin
    require(source_map_digest(sources) == watch['effective_source_map_sha256'])
    refs[WATCH_ACTOR_ACK_PATH] = WATCH_ACTOR_ACK_PIN
    watch = watch_receipt_reader_delta()
    require(source_map_digest(sources) == watch['baseline_source_map_sha256'])
    for role, mapping in (('changes', sources), ('reference_changes', refs)):
        for name, change in watch[role].items():
            require(mapping[name] == change['before'] == digest(read_before_watch_receipt_reader(name, watch)))
            mapping[name] = change['after']
    for role, mapping in (('source_additions', sources), ('reference_additions', refs)):
        for name, pin in watch[role].items():
            require(name not in sources and name not in refs and digest(safe_path(name).read_bytes()) == pin)
            mapping[name] = pin
    require(source_map_digest(sources) == watch['effective_source_map_sha256'])
    refs[WATCH_RECEIPT_READER_PATH] = WATCH_RECEIPT_READER_PIN
    for name in API_RELEASE_VERSION_REFERENCES:
        require(refs[name] == digest(read_before_api_release_version_input(name)))
        refs[name] = digest(read_before_composition_minute_fixture(name))
    refs[API_RELEASE_VERSION_INPUT_PATH] = API_RELEASE_VERSION_INPUT_PIN
    fixture = composition_minute_fixture_delta()
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in fixture[group].items():
            require(mapping[name] == change['before'] == digest(read_before_composition_minute_fixture(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == COMPOSITION_MINUTE_FIXTURE_MAP)
    refs[COMPOSITION_MINUTE_FIXTURE_PATH] = COMPOSITION_MINUTE_FIXTURE_PIN
    device_test = device_test_push_delta()
    require(source_map_digest(sources) == device_test['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in device_test[group].items():
            require(mapping[name] == change['before'] == digest(read_before_device_test_push(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == device_test['effective_source_map_sha256'])
    refs[DEVICE_TEST_PUSH_PATH] = DEVICE_TEST_PUSH_PIN
    broker = broker_custody_delta()
    for mapping, changed, added in ((sources, 'changes', 'source_additions'),
                                    (refs, 'reference_changes', 'reference_additions')):
        for name, change in broker[changed].items():
            require(mapping[name] == change['before'] == digest(read_before_broker_custody(name)))
            mapping[name] = change['after']
        for name, pin in broker[added].items():
            require(name not in sources and name not in refs and digest(safe_path(name).read_bytes()) == pin)
            mapping[name] = pin
    require(source_map_digest(sources) == broker['effective_source_map_sha256'])
    refs[BROKER_CUSTODY_PATH] = BROKER_CUSTODY_PIN
    recipient = ask_recipient_delta()
    require(source_map_digest(sources) == recipient['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in recipient[group].items():
            require(mapping[name] == change['before'] == digest(read_before_ask_recipient(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == recipient['effective_source_map_sha256'])
    refs[ASK_RECIPIENT_PATH] = ASK_RECIPIENT_PIN
    widget = mobile_widget_delta()
    require(source_map_digest(sources) == widget['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in widget[group].items():
            require(mapping[name] == change['before'] == digest(read_before_mobile_widget(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == widget['effective_source_map_sha256'])
    refs[MOBILE_WIDGET_PATH] = MOBILE_WIDGET_PIN
    for name, value in widget['reference_additions'].items():
        require(name not in refs and name not in sources and digest(safe_path(name).read_bytes()) == value)
        refs[name] = value
    native_watch = internal_watch_delta()
    require(source_map_digest(sources) == native_watch['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in native_watch[group].items():
            require(mapping[name] == change['before'] == digest(read_before_internal_watch(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == native_watch['effective_source_map_sha256'])
    refs[INTERNAL_WATCH_PATH] = INTERNAL_WATCH_PIN
    for name, value in native_watch['reference_additions'].items():
        require(name not in refs and name not in sources and digest(safe_path(name).read_bytes()) == value)
        refs[name] = value
    project = mobile_project_release_delta()
    require(source_map_digest(sources) == project['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in project[group].items():
            require(mapping[name] == change['before'] == digest(read_before_mobile_project_release(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == project['effective_source_map_sha256'])
    refs[MOBILE_PROJECT_RELEASE_PATH] = MOBILE_PROJECT_RELEASE_PIN
    for name, value in project['reference_additions'].items():
        require(name not in refs and name not in sources and digest(before_widget_controller(name)) == value)
        refs[name] = value
    diagnostics = native_push_diagnostics_delta()
    require(source_map_digest(sources) == diagnostics['baseline_source_map_sha256'])
    for name, change in diagnostics['changes'].items():
        require(sources[name] == change['before'] == digest(read_before_native_push_diagnostics(name)))
        sources[name] = change['after']
    for name, value in diagnostics['source_additions'].items():
        require(name not in sources and name not in refs and digest(read_before_relay_registration_reason(name)) == value)
        sources[name] = value
    require(source_map_digest(sources) == diagnostics['effective_source_map_sha256'])
    for name, change in diagnostics['reference_changes'].items():
        require(refs[name] == change['before'] == digest(read_before_native_push_diagnostics(name)))
        refs[name] = change['after']
    refs[NATIVE_PUSH_DIAGNOSTICS_PATH] = NATIVE_PUSH_DIAGNOSTICS_PIN
    reason = relay_registration_reason_delta()
    require(source_map_digest(sources) == reason['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in reason[group].items():
            require(mapping[name] == change['before'] == digest(read_before_relay_registration_reason(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == reason['effective_source_map_sha256'])
    refs[RELAY_REGISTRATION_REASON_PATH] = RELAY_REGISTRATION_REASON_PIN
    vite = vite_toolchain_delta()
    require(source_map_digest(sources) == vite['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in vite[group].items():
            require(mapping[name] == change['before'] == digest(read_before_vite_toolchain(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == vite['effective_source_map_sha256'])
    previous_path = 'qualification/rendezvous/compatible-runtime-dependency-provenance-v11.json'
    previous = pinned_working_proof(previous_path, refs[previous_path])
    provenance_pin = vite['reference_additions'][VITE_TOOLCHAIN_PROVENANCE]
    current = pinned_working_proof(VITE_TOOLCHAIN_PROVENANCE, provenance_pin)
    require(current['scope'] == VITE_TOOLCHAIN_SCOPE
            and current['previous_provenance_sha256'] == refs[previous_path]
            and current['previous_lock_sha256'] == previous['dependency_lock_sha256'] == vite['changes']['package-lock.json']['before']
            and current['dependency_lock_sha256'] == sources['package-lock.json']
            and current['packages'] == previous['packages']
            and current['installed_inputs_sha256'] == previous['installed_inputs_sha256']
            and current['installed_changes'] == {} and current['unchanged_installed_inputs'] == 50
            and current['real_native_or_production_effect'] is False)
    refs[VITE_TOOLCHAIN_PROVENANCE] = provenance_pin
    refs[VITE_TOOLCHAIN_PATH] = VITE_TOOLCHAIN_PIN
    wrangler = wrangler_toolchain_delta()
    require(source_map_digest(sources) == wrangler['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in wrangler[group].items():
            require(mapping[name] == change['before'] == digest(read_before_wrangler_toolchain(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == wrangler['effective_source_map_sha256'])
    next_pin = wrangler['reference_additions'][WRANGLER_TOOLCHAIN_PROVENANCE]
    upgraded = pinned_working_proof(WRANGLER_TOOLCHAIN_PROVENANCE, next_pin)
    before_packages = {p['path']: p for p in current['packages']}
    after_packages = {p['path']: p for p in upgraded['packages']}
    require(set(before_packages) == set(after_packages)
            and {name for name in before_packages if before_packages[name] != after_packages[name]} == {
                'node_modules/wrangler',
                'node_modules/wrangler/node_modules/miniflare',
                'node_modules/wrangler/node_modules/workerd',
            }
            and upgraded['scope'] == WRANGLER_TOOLCHAIN_SCOPE
            and upgraded['previous_provenance_sha256'] == provenance_pin
            and upgraded['previous_lock_sha256'] == current['dependency_lock_sha256'] == wrangler['changes']['package-lock.json']['before']
            and upgraded['dependency_lock_sha256'] == sources['package-lock.json']
            and upgraded['installed_inputs_sha256'] == current['installed_inputs_sha256']
            and upgraded['installed_changes'] == {} and upgraded['unchanged_installed_inputs'] == 50
            and upgraded['real_native_or_production_effect'] is False)
    lock = decode(read_before_wrangler_41731_toolchain('package-lock.json'))['packages']
    for name, package in after_packages.items():
        require(package['version'] == lock[name]['version']
                and package['integrity'] == lock[name]['integrity'])
    refs[WRANGLER_TOOLCHAIN_PROVENANCE] = next_pin
    refs[WRANGLER_TOOLCHAIN_PATH] = WRANGLER_TOOLCHAIN_PIN
    prior_wrangler, previous_wrangler_pin = upgraded, next_pin
    wrangler = wrangler_41731_toolchain_delta()
    require(source_map_digest(sources) == wrangler['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in wrangler[group].items():
            require(mapping[name] == change['before'] == digest(read_before_wrangler_41731_toolchain(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == wrangler['effective_source_map_sha256'])
    next_pin = wrangler['reference_additions'][WRANGLER_41731_TOOLCHAIN_PROVENANCE]
    latest = pinned_working_proof(WRANGLER_41731_TOOLCHAIN_PROVENANCE, next_pin)
    before_packages = {p['path']: p for p in prior_wrangler['packages']}
    after_packages = {p['path']: p for p in latest['packages']}
    require(set(before_packages) == set(after_packages)
            and {name for name in before_packages if before_packages[name] != after_packages[name]} == {
                'node_modules/@types/node',
                'node_modules/wrangler',
                'node_modules/wrangler/node_modules/miniflare',
                'node_modules/wrangler/node_modules/workerd',
            }
            and latest['scope'] == WRANGLER_41731_TOOLCHAIN_SCOPE
            and latest['previous_provenance_sha256'] == previous_wrangler_pin
            and latest['previous_lock_sha256'] == prior_wrangler['dependency_lock_sha256'] == wrangler['changes']['package-lock.json']['before']
            and latest['dependency_lock_sha256'] == sources['package-lock.json']
            and latest['installed_inputs_sha256'] == prior_wrangler['installed_inputs_sha256']
            and latest['installed_changes'] == {} and latest['unchanged_installed_inputs'] == 50
            and latest['real_native_or_production_effect'] is False)
    lock = decode(read_before_wrangler_41770_toolchain('package-lock.json'))['packages']
    for name, package in after_packages.items():
        require(package['version'] == lock[name]['version']
                and package['integrity'] == lock[name]['integrity'])
    refs[WRANGLER_41731_TOOLCHAIN_PROVENANCE] = next_pin
    refs[WRANGLER_41731_TOOLCHAIN_PATH] = WRANGLER_41731_TOOLCHAIN_PIN
    delta = relay_renewal_failure_phases_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in delta[group].items():
            require(mapping[name] == change['before'] == digest(read_before_relay_renewal_failure_phases(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256'])
    refs[RELAY_RENEWAL_FAILURE_PHASES_PATH] = RELAY_RENEWAL_FAILURE_PHASES_PIN
    delta = watch_widget_receipt_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in delta[group].items():
            require(mapping[name] == change['before'] == digest(read_before_watch_widget_receipt(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256'])
    refs[WATCH_WIDGET_RECEIPT_PATH] = WATCH_WIDGET_RECEIPT_PIN
    delta = expired_apple_evidence_recovery_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in delta[group].items():
            require(mapping[name] == change['before'] == digest(read_before_expired_apple_evidence_recovery(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256'])
    refs[EXPIRED_APPLE_EVIDENCE_RECOVERY_PATH] = EXPIRED_APPLE_EVIDENCE_RECOVERY_PIN
    delta = widget_first_key_successor_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in delta[group].items():
            require(mapping[name] == change['before'] == digest(read_before_widget_first_key_successor(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256'])
    refs[WIDGET_FIRST_KEY_SUCCESSOR_PATH] = WIDGET_FIRST_KEY_SUCCESSOR_PIN
    delta = apple_status_retry_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in delta[group].items():
            require(mapping[name] == change['before'] == digest(read_before_apple_status_retry(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256'])
    refs[APPLE_STATUS_RETRY_PATH] = APPLE_STATUS_RETRY_PIN
    delta = mac_widget_cdhash_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in delta[group].items():
            require(mapping[name] == change['before'] == digest(read_before_mac_widget_cdhash(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256'])
    refs[MAC_WIDGET_CDHASH_PATH] = MAC_WIDGET_CDHASH_PIN
    for name, change in widget_controller_delta()['reference_changes'].items():
        require(refs[name] == change['before'] == digest(before_widget_controller(name)))
        refs[name] = change['after']
    refs[WIDGET_CONTROLLER_DELTA] = WIDGET_CONTROLLER_PIN
    delta = moment_copy_delta()
    for name, change in delta['reference_changes'].items():
        require(refs[name] == change['before'] == digest(read_before_moment_copy(name)))
        refs[name] = change['after']
    for name, value in delta['reference_additions'].items():
        require(name not in sources and name not in refs and digest(read_before_dj_contribution(name)) == value)
        refs[name] = value
    refs[MOMENT_COPY_PATH] = MOMENT_COPY_PIN
    for name, change in dj_contribution_delta().items():
        require(refs[name] == change['before'] == digest(read_before_dj_contribution(name)))
        refs[name] = change['after']
    refs[DJ_CONTRIBUTION_DELTA] = DJ_CONTRIBUTION_PIN
    delta = apple_push_retry_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in delta[group].items():
            require(mapping[name] == change['before'] == digest(read_before_apple_push_retry(name, delta)))
            mapping[name] = change['after']
    for name, pin in delta['reference_additions'].items():
        require(name not in sources and name not in refs and digest(safe_path(name).read_bytes()) == pin)
        refs[name] = pin
    require(source_map_digest(sources) == delta['effective_source_map_sha256'])
    refs[APPLE_PUSH_RETRY_PATH] = APPLE_PUSH_RETRY_PIN
    delta = mac_alert_measurement_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in delta[group].items():
            require(mapping[name] == change['before'] == digest(read_before_mac_alert_measurement(name, delta)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256'])
    refs[MAC_ALERT_MEASUREMENT_PATH] = MAC_ALERT_MEASUREMENT_PIN
    delta = apple_push_continuity_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for mapping, changed, added in ((sources, 'changes', 'source_additions'),
                                    (refs, 'reference_changes', 'reference_additions')):
        for name, change in delta[changed].items():
            require(mapping[name] == change['before'] == digest(read_before_apple_push_continuity(name, delta)))
            mapping[name] = change['after']
        for name, pin in delta[added].items():
            require(name not in sources and name not in refs and digest(safe_path(name).read_bytes()) == pin)
            mapping[name] = pin
    require(source_map_digest(sources) == delta['effective_source_map_sha256'])
    refs[APPLE_PUSH_CONTINUITY_PATH] = APPLE_PUSH_CONTINUITY_PIN
    delta = mac_full_security_acl_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in delta[group].items():
            require(mapping[name] == change['before'] == digest(read_before_mac_full_security_acl(name, delta)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256'])
    refs[MAC_FULL_SECURITY_ACL_PATH] = MAC_FULL_SECURITY_ACL_PIN
    delta = activitykit_artwork_clock_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in delta[group].items():
            require(mapping[name] == change['before'] == digest(read_before_activitykit_artwork_clock(name, delta)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256'])
    refs[ACTIVITYKIT_ARTWORK_CLOCK_PATH] = ACTIVITYKIT_ARTWORK_CLOCK_PIN
    delta = catalog_reader_action_delta()
    for name, change in delta['reference_changes'].items():
        require(refs[name] == change['before'] == digest(read_before_catalog_reader_action(name)))
        refs[name] = change['after']
    for name in delta['other_changes']:
        read_before_catalog_reader_action(name)
    refs[CATALOG_READER_ACTION_PATH] = CATALOG_READER_ACTION_PIN
    delta = wrangler_41770_toolchain_delta()
    require(source_map_digest(sources) == delta['baseline_source_map_sha256'])
    for mapping, group in ((sources, 'changes'), (refs, 'reference_changes')):
        for name, change in delta[group].items():
            require(mapping[name] == change['before'] == digest(read_before_wrangler_41770_toolchain(name)))
            mapping[name] = change['after']
    require(source_map_digest(sources) == delta['effective_source_map_sha256'])
    latest_pin = delta['reference_additions'][WRANGLER_41770_TOOLCHAIN_PROVENANCE]
    prior_toolchain_pin = refs[WRANGLER_41731_TOOLCHAIN_PROVENANCE]
    latest = pinned_working_proof(WRANGLER_41770_TOOLCHAIN_PROVENANCE, latest_pin)
    before_packages = {item['path']: item for item in pinned_working_proof(
        WRANGLER_41731_TOOLCHAIN_PROVENANCE, prior_toolchain_pin)['packages']}
    after_packages = {item['path']: item for item in latest['packages']}
    expected_upgrades = {'node_modules/wrangler': '4.177.0', 'node_modules/wrangler/node_modules/miniflare': '5.20261217.1', 'node_modules/wrangler/node_modules/workerd': '1.20261217.1', 'node_modules/typescript': '7.1.2'}
    require(set(after_packages) == set(before_packages) | {'node_modules/typescript'}
            and {name for name, item in after_packages.items()
                 if item != before_packages.get(name)} == set(expected_upgrades)
            and latest['scope'] == WRANGLER_41770_TOOLCHAIN_SCOPE
            and latest['previous_provenance_sha256'] == prior_toolchain_pin
            and latest['previous_lock_sha256'] == delta['changes']['package-lock.json']['before']
            and latest['dependency_lock_sha256'] == sources['package-lock.json']
            and latest['installed_inputs_sha256'] == pinned_working_proof(
                WRANGLER_41731_TOOLCHAIN_PROVENANCE, prior_toolchain_pin)['installed_inputs_sha256']
            and latest['installed_changes'] == {} and latest['unchanged_installed_inputs'] == 50
            and latest['real_native_or_production_effect'] is False)
    lock = decode(safe_path('package-lock.json').read_bytes())['packages']
    for name, package in after_packages.items():
        require(package['version'] == lock[name]['version']
                and package['integrity'] == lock[name]['integrity']
                and (name not in expected_upgrades or package['version'] == expected_upgrades[name]))
    refs[WRANGLER_41770_TOOLCHAIN_PROVENANCE] = latest_pin
    refs[WRANGLER_41770_TOOLCHAIN_PATH] = WRANGLER_41770_TOOLCHAIN_PIN
    return sources, refs


def validate(plan):
    expected = {'schema_version', 'kind', 'status', 'supplying_source_sha', 'source_provenance',
                'profile', 'wire', 'worker', 'service_origin', 'browser_origin',
                'compatibility_date', 'activation_allowed', 'public_entrypoint',
                'central_manifest_id', 'artifact_id', 'artifact_sha256', 'approval',
                'account_id', 'account_plan', 'bindings', 'migration', 'secret_names',
                'gates', 'source_hashes', 'reference_hashes', 'proposed_configuration'}
    require(isinstance(plan, dict) and set(plan) == expected)
    constants = {'schema_version': 1, 'kind': 'rendezvous_deployment_preparation',
                 'status': 'NOT_AUTHORIZED', 'supplying_source_sha': SUPPLYING_SHA,
                 'profile': '0.4.0-draft', 'wire': 'djc-rendezvous/1',
                 'worker': 'djconnect-api', 'service_origin': 'https://api.djconnect.dev',
                 'browser_origin': 'https://vibecast.tv', 'compatibility_date': '2026-06-20'}
    for key, value in constants.items():
        require(type(plan[key]) is type(value) and plan[key] == value)
    integrated = integrated_five_push_delta()
    provenance = dict(SOURCE_PROVENANCE, integrated_five_push_delta_sha256=INTEGRATED_FIVE_PUSH_PIN,
                      integrated_five_push_source_map_sha256=integrated['effective_source_map_sha256'],
                      apple_project_intake_history_retention_delta_sha256=INTAKE_HISTORY_RETENTION_PIN,
                      apple_project_intake_delta_sha256=APPLE_PROJECT_INTAKE_PIN,
                      apple_project_intake_source_map_sha256=APPLE_PROJECT_INTAKE_MAP,
                      watch_actor_ack_delta_sha256=WATCH_ACTOR_ACK_PIN,
                      watch_actor_ack_source_map_sha256=WATCH_ACTOR_ACK_MAP,
                      watch_receipt_reader_delta_sha256=WATCH_RECEIPT_READER_PIN,
                      watch_receipt_reader_source_map_sha256=WATCH_RECEIPT_READER_MAP)
    require(plan['source_provenance'] == provenance)
    require(plan['activation_allowed'] is False)
    for key in ('public_entrypoint', 'central_manifest_id', 'artifact_id',
                'artifact_sha256', 'approval', 'account_id', 'account_plan'):
        require(plan[key] is None)
    require(plan['bindings'] == BINDINGS)
    require(plan['migration'] == {'proposed_tag': 'djc-rendezvous-sqlite-v1',
                                 'status': 'PROPOSED_COLLISION_UNVERIFIED',
                                 'new_sqlite_classes': sorted(BINDINGS.values())})
    require(plan['secret_names'] == ['RENDEZVOUS_IP_HASH_KEY', 'RECEIPT_ACTIVE_KEY',
                                     'RECEIPT_PREVIOUS_KEY'])
    require(plan['proposed_configuration'] == PROPOSED_CONFIGURATION)
    require(plan['gates'] == {name: 'OPEN' for name in GATES})
    sources, references = baseline()
    require(plan['source_hashes'] == sources and plan['reference_hashes'] == references)
    for path, expected_hash in {**sources, **references}.items():
        require(digest(safe_path(path).read_bytes()) == expected_hash)
    return {'status': SUCCESS, 'activation_allowed': False,
            'supplying_source_sha': SUPPLYING_SHA, 'source_provenance': provenance,
            'open_gate_count': len(GATES),
            'qualification_workflow_delta': pinned_working_proof(
                WORKFLOW_DELTA_PATH, WORKFLOW_DELTA_SHA256)['changes']}


def main():
    # No execute/deploy/approve mode. This output cannot be a dispatch receipt.
    try:
        require(len(sys.argv) == 1)
        raw = safe_path('docs/rendezvous/deployment-preparation-v1.json').read_bytes()
        result = validate(decode(raw))
    except Exception:
        print(json.dumps({'status': 'PREPARATION_INVALID_NOT_AUTHORIZED',
                          'activation_allowed': False}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
