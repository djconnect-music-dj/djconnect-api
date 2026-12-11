import './native-widget-source-delta.check.mjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,writeFileSync,mkdirSync,chmodSync,symlinkSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';

// Isolate the JS checks by mocking only the Python precheck. This is a test
// fixture, not an authorization or an evidence-producing workflow.
test('JS source transition rejects each tampered pinned file', {timeout: 90000}, () => {
  const source = fileURLToPath(new URL('../..', import.meta.url));
  const lab = mkdtempSync(join(tmpdir(), 'djc-api-delta-js-'));
  const checkout = join(lab, 'source'), bin = join(lab, 'bin');
  const run = (cmd,args,opts={}) => spawnSync(cmd,args,{encoding:'utf8',...opts});
  const git = (args) => {const x=run('git',args,{cwd:checkout});assert.equal(x.status,0,x.stderr);};
  try {
    let x=run('git',['clone','--quiet','--shared',source,checkout]);assert.equal(x.status,0,x.stderr);
    symlinkSync(join(source,'node_modules'),join(checkout,'node_modules'));
    writeFileSync(join(checkout,'.git/info/exclude'),'\n/node_modules\n',{flag:'a'});
    const baseline=run('python3',['scripts/validate_rendezvous_deployment_plan.py'],{cwd:checkout});assert.equal(baseline.status,0,baseline.stderr);
    assert.equal(JSON.parse(baseline.stdout).activation_allowed,false);
    mkdirSync(bin);const preparation=join(bin,'preparation.json');writeFileSync(preparation,baseline.stdout);
    writeFileSync(join(bin,'python3'),'#!/bin/sh\ncat "$DJC_TEST_PREPARATION"\n');chmodSync(join(bin,'python3'),0o755);
    const env={...process.env,PATH:`${bin}:${process.env.PATH}`,DJC_TEST_PREPARATION:preparation};
    const check=()=>run(process.execPath,['--input-type=module','-e','import {sourceSnapshot} from "./qualification/rendezvous/local-native-runtime.mjs"; await sourceSnapshot();'],{cwd:checkout,env});
    x=check();assert.equal(x.status,0,x.stderr);
    const deltaPath='docs/rendezvous/api-4-1-org-policy-source-delta-v1.json';
    const delta=JSON.parse(readFileSync(join(checkout,deltaPath),'utf8'));
    const manifestPath='docs/rendezvous/api-4-1-manifest-refresh-delta-v1.json';
    const manifests=JSON.parse(readFileSync(join(checkout,manifestPath),'utf8'));
    const toolchainPath='docs/rendezvous/wrangler-4164-toolchain-source-delta-v1.json';
    const toolchain=JSON.parse(readFileSync(join(checkout,toolchainPath),'utf8'));
    const nativePath='docs/rendezvous/installation-native-widget-source-delta-v1.json',native=JSON.parse(readFileSync(join(checkout,nativePath),'utf8'));
    const alertPath='docs/rendezvous/ordinary-alert-runtime-source-delta-v1.json';
    const alert=JSON.parse(readFileSync(join(checkout,alertPath),'utf8'));
    const alertFiles=[alertPath,...Object.keys(alert.changes),...Object.keys(alert.source_additions),...Object.keys(alert.reference_additions)];
    const rotationPath='docs/rendezvous/ordinary-alert-recipient-rotation-source-delta-v1.json';
    const rotation=JSON.parse(readFileSync(join(checkout,rotationPath),'utf8'));
    alertFiles.push(rotationPath,...Object.keys(rotation.changes),...Object.keys(rotation.reference_additions));
    const originPath='docs/rendezvous/ordinary-host-wake-origin-source-delta-v1.json';
    const origin=JSON.parse(readFileSync(join(checkout,originPath),'utf8'));
    alertFiles.push(originPath,...Object.keys(origin.changes),...Object.keys(origin.source_additions),...Object.keys(origin.reference_additions));
    const deliveryPath='docs/rendezvous/ordinary-alert-delivery-source-delta-v1.json';
    const delivery=JSON.parse(readFileSync(join(checkout,deliveryPath),'utf8'));
    alertFiles.push(deliveryPath,...Object.keys(delivery.changes),...Object.keys(delivery.source_additions));
    const reacquisitionPath='docs/rendezvous/ordinary-alert-recipient-reacquisition-source-delta-v1.json';
    const reacquisition=JSON.parse(readFileSync(join(checkout,reacquisitionPath),'utf8'));
    alertFiles.push(reacquisitionPath,...Object.keys(reacquisition.changes));
    const targetPolicyPath='docs/rendezvous/ordinary-host-wake-target-policy-source-delta-v1.json';
    const targetPolicy=JSON.parse(readFileSync(join(checkout,targetPolicyPath),'utf8'));
    alertFiles.push(targetPolicyPath,...Object.keys(targetPolicy.changes));
    const ordinaryAskDJPath='docs/rendezvous/ordinary-ask-dj-outbound-source-delta-v1.json';
    const ordinaryAskDJ=JSON.parse(readFileSync(join(checkout,ordinaryAskDJPath),'utf8'));
    alertFiles.push(ordinaryAskDJPath,...Object.keys(ordinaryAskDJ.changes),...Object.keys(ordinaryAskDJ.source_additions),...Object.keys(ordinaryAskDJ.reference_additions));
    const macProfilePath='docs/rendezvous/ordinary-mac-mini-40589-profile-source-delta-v1.json';
    const macProfile=JSON.parse(readFileSync(join(checkout,macProfilePath),'utf8'));
    alertFiles.push(macProfilePath,...Object.keys(macProfile.changes),...Object.keys(macProfile.reference_changes));
    alertFiles.push('docs/rendezvous/retire-device-specific-ordinary-macos-alerts-v1.json');
    const watchOwnerPath='docs/rendezvous/watch-moment-owner-reference-delta-v1.json';
    const watchOwner=JSON.parse(readFileSync(join(checkout,watchOwnerPath),'utf8'));
    alertFiles.push(watchOwnerPath,...Object.keys(watchOwner.reference_changes),...Object.keys(watchOwner.historical_changes));
    for(const file of new Set([...Object.keys(delta.workflow_changes),...Object.keys(delta.version_source_changes),...Object.keys(manifests.manifest_changes),deltaPath,manifestPath,'docs/rendezvous/api-canonical-workflow-pin-reset-v1.json',...Object.keys(native.changes),...Object.keys(native.additions),...Object.keys(native.reference_changes),...Object.keys(native.reference_additions),nativePath,'docs/rendezvous/native-widget-counter-integrity-source-delta-v1.json','docs/rendezvous/native-ack-key-bounds-source-delta-v1.json','docs/rendezvous/native-apple-identity-uniqueness-source-delta-v1.json','migrations/0018_native_installation_unique_apple_identity.sql','docs/rendezvous/native-ios40533-policy-source-delta-v1.json','docs/native-push/signed-ios-40533-policy-evidence.json',toolchainPath,...Object.keys(toolchain.reference_additions),...alertFiles])){
      const path=join(checkout,file),original=readFileSync(path);
      git(['update-index','--assume-unchanged','--',file]);
      try {
        writeFileSync(path,Buffer.concat([original,Buffer.from('\n')]));
        x=check();assert.notEqual(x.status,0,`${file} unexpectedly accepted`);
      } finally {
        writeFileSync(path,original);git(['update-index','--no-assume-unchanged','--',file]);
      }
    }
    x=check();assert.equal(x.status,0,x.stderr);
  } finally { rmSync(lab,{recursive:true,force:true}); }
});

test('integrated five-push source is exactly reversible and grants no authority', {timeout: 90000}, () => {
  const source = fileURLToPath(new URL('../..', import.meta.url));
  const lab = mkdtempSync(join(tmpdir(), 'djc-integrated-push-delta-'));
  const checkout = join(lab, 'source'), bin = join(lab, 'bin');
  const run = (cmd,args,opts={}) => spawnSync(cmd,args,{cwd:checkout,encoding:'utf8',...opts});
  const git = (args,opts={}) => {
    const x=run('git',args,opts);
    assert.equal(x.status,0,String(x.stderr));return x.stdout;
  };
  try {
    const x=spawnSync('git',['clone','--quiet','--shared',source,checkout],{encoding:'utf8'});
    assert.equal(x.status,0,x.stderr);
    symlinkSync(join(source,'node_modules'),join(checkout,'node_modules'));
    writeFileSync(join(checkout,'.git/info/exclude'),'\n/node_modules\n',{flag:'a'});
    const planPath='docs/rendezvous/deployment-preparation-v1.json';
    const deltaPath='docs/rendezvous/integrated-five-push-source-delta-v1.json';
    const delta=JSON.parse(readFileSync(join(checkout,deltaPath),'utf8'));
    const base='81ba4dbaba8dfc4fe590514464cddc8a9cf1d38f';
    assert.equal(delta.base_source,base);
    assert.equal(delta.production_effect_authorized,false);
    assert.equal(delta.migration_authorized,false);
    for (const role of ['changes','reference_changes','historical_changes']) {
      for (const [path, change] of Object.entries(delta[role])) {
        assert.deepEqual(Buffer.from(change.previous_bytes_b64,'base64'),
          git(['show',base+':'+path],{encoding:null}),path);
      }
    }
    const intakePath='docs/rendezvous/apple-project-intake-source-delta-v1.json';
    const intake=JSON.parse(readFileSync(join(checkout,intakePath),'utf8'));
    const intakeBase='3c90c96e66021cbaa5ace8a7d1d2753feec66b8a';
    assert.equal(intake.base_source,intakeBase);
    assert.equal(intake.baseline_source_map_sha256,delta.effective_source_map_sha256);
    assert.equal(intake.production_effect_authorized,false);
    assert.equal(intake.migration_authorized,false);
    for(const role of ['changes','reference_changes']){
      for(const [path,change] of Object.entries(intake[role])){
        assert.deepEqual(Buffer.from(change.previous_bytes_b64,'base64'),git(['show',intakeBase+':'+path],{encoding:null}),path);
      }
    }
    const watchPath='docs/rendezvous/watch-actor-ack-source-delta-v1.json';
    const watch=JSON.parse(readFileSync(join(checkout,watchPath),'utf8'));
    const watchBase='b3a8ae28b20100a97f53b3bf1abc2c9cb8d83177';
    assert.equal(watch.base_source,watchBase);
    assert.equal(watch.baseline_source_map_sha256,intake.effective_source_map_sha256);
    assert.equal(watch.production_effect_authorized,false);
    assert.equal(watch.migration_authorized,false);
    for(const role of ['changes','reference_changes']){
      for(const [path,change] of Object.entries(watch[role])){
        assert.deepEqual(Buffer.from(change.previous_bytes_b64,'base64'),git(['show',watchBase+':'+path],{encoding:null}),path);
      }
    }
    const readerPath='docs/rendezvous/watch-receipt-reader-source-delta-v1.json';
    const reader=JSON.parse(readFileSync(join(checkout,readerPath),'utf8'));
    const readerBase='89f8994bfd657c57a64a2bbbec323a1485cbe2ec';
    assert.equal(reader.base_source,readerBase);
    assert.equal(reader.baseline_source_map_sha256,watch.effective_source_map_sha256);
    assert.equal(reader.production_effect_authorized,false);
    assert.equal(reader.migration_authorized,false);
    for(const role of ['changes','reference_changes']){
      for(const [path,change] of Object.entries(reader[role])){
        assert.deepEqual(Buffer.from(change.previous_bytes_b64,'base64'),git(['show',readerBase+':'+path],{encoding:null}),path);
      }
    }
    const prepare=()=>run('python3',['scripts/validate_rendezvous_deployment_plan.py']);
    const prior=prepare();assert.equal(prior.status,0,prior.stderr);
    assert.equal(JSON.parse(prior.stdout).activation_allowed,false);
    assert.equal(JSON.parse(prior.stdout).open_gate_count,22);
    mkdirSync(bin);
    const preparation=join(bin,'preparation.json');writeFileSync(preparation,prior.stdout);
    writeFileSync(join(bin,'python3'),'#!/bin/sh\ncat "$DJC_TEST_PREPARATION"\n');
    chmodSync(join(bin,'python3'),0o755);
    const env={...process.env,PATH:`${bin}:${process.env.PATH}`,DJC_TEST_PREPARATION:preparation};
    const check=()=>run(process.execPath,['--input-type=module','-e',
      'import {sourceSnapshot} from "./qualification/rendezvous/local-native-runtime.mjs"; await sourceSnapshot();'],{env});
    assert.equal(check().status,0);
    const paths=[deltaPath,planPath,intakePath,watchPath,readerPath,
      ...['changes','reference_changes','source_additions','reference_additions'].map(role=>Object.keys(reader[role])[0]),
      ...['changes','reference_changes','source_additions','reference_additions'].map(role=>Object.keys(watch[role])[0]),...['changes','reference_changes','historical_changes','source_additions','reference_additions']
      .map(role=>Object.keys(delta[role])[0]).filter(Boolean),
      ...['changes','reference_changes','source_additions','reference_additions'].map(role=>Object.keys(intake[role])[0])];
    for(const path of paths){
      const pathname=join(checkout,path),original=readFileSync(pathname);
      git(['update-index','--assume-unchanged','--',path]);
      try {
        if(path===planPath){
          // Not a syntax-error test: a syntactically valid attempt to change the gate.
          const unauthorized=JSON.parse(original);
          unauthorized.activation_allowed=true;
          writeFileSync(pathname,JSON.stringify(unauthorized));
        }else{
          writeFileSync(pathname,Buffer.concat([original,Buffer.from('\n')]));
        }
        const rejected=prepare();
        assert.notEqual(rejected.status,0,path);
        assert.equal(JSON.parse(rejected.stdout).activation_allowed,false,path);
        assert.notEqual(check().status,0,path);
      }finally{
        writeFileSync(pathname,original);git(['update-index','--no-assume-unchanged','--',path]);
      }
    }
    assert.equal(prepare().status,0);
    assert.equal(check().status,0);
  } finally { rmSync(lab,{recursive:true,force:true}); }
});
