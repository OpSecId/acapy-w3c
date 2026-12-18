// Reference Ed25519Signature2020 signer and verifier, built on
// @digitalbazaar/ed25519-signature-2020 and jsonld-signatures as installed
// by w3c/vc-di-ed25519signature2020-test-suite. Signs with the VC DI EdDSA
// spec test key and created 2023-02-24T23:36:38Z.
//
//   SUITE=<suite checkout with node_modules> node reference.mjs sign <unsigned.json> <out.json>
//   SUITE=<suite checkout with node_modules> node reference.mjs verify <signed.json>
//
// Contexts come from w3c_vc_implementation/common/contexts in this repository.
import {createRequire} from 'node:module';
import {readFileSync, writeFileSync} from 'node:fs';
import {dirname, join} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const SUITE = process.env.SUITE;
if(!SUITE) throw new Error('set SUITE to the test suite checkout');
const CTX = join(HERE, '../../../common/contexts') + '/';
const KEYPAIR = join(HERE, '../vc-di-eddsa/keyPair.json');
const require = createRequire(join(SUITE, 'package.json'));
const load = async name => import(pathToFileURL(require.resolve(name)).href);

const jsigs = (await load('jsonld-signatures')).default;
const {AssertionProofPurpose} = jsigs.purposes;
const {Ed25519Signature2020} = await load('@digitalbazaar/ed25519-signature-2020');
const {Ed25519VerificationKey2020} = await load('@digitalbazaar/ed25519-verification-key-2020');
const {base58btc} = {base58btc: await load('base58-universal')};

const contexts = {
  'https://www.w3.org/2018/credentials/v1': 'credentials-v1.jsonld',
  'https://www.w3.org/ns/credentials/v2': 'credentials-v2.jsonld',
  'https://www.w3.org/ns/credentials/examples/v2': 'credentials-examples-v2.jsonld',
  'https://w3id.org/security/suites/ed25519-2020/v1': 'ed25519-signature-2020-v1.jsonld',
  'https://www.w3.org/ns/did/v1': 'did-v1.jsonld',
};

const pair = JSON.parse(readFileSync(KEYPAIR, 'utf8'));
// privateKeyMultibase: ed25519-priv multicodec (0x8026) + 32-byte seed
const seed = base58btc.decode(pair.privateKeyMultibase.slice(1)).slice(2);
const did = `did:key:${pair.publicKeyMultibase}`;
const key = await Ed25519VerificationKey2020.generate({seed, controller: did, id: `${did}#${pair.publicKeyMultibase}`});
if(key.fingerprint() !== pair.publicKeyMultibase) throw new Error('seed does not give the public key');

const didDocument = {
  '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/suites/ed25519-2020/v1'],
  id: did,
  verificationMethod: [key.export({publicKey: true, includeContext: false})],
  assertionMethod: [key.id], authentication: [key.id],
};

const documentLoader = async url => {
  if(contexts[url]) {
    return {contextUrl: null, documentUrl: url, document: JSON.parse(readFileSync(CTX + contexts[url], 'utf8'))};
  }
  if(url.startsWith(did)) {
    const document = url === did ? didDocument : {'@context': 'https://w3id.org/security/suites/ed25519-2020/v1', ...didDocument.verificationMethod[0]};
    return {contextUrl: null, documentUrl: url, document};
  }
  throw new Error(`no document for ${url}`);
};

const [command, input, output] = process.argv.slice(2);
const document = JSON.parse(readFileSync(input, 'utf8'));
if(command === 'sign') {
  const suite = new Ed25519Signature2020({key, date: '2023-02-24T23:36:38Z'});
  const signed = await jsigs.sign(document, {suite, purpose: new AssertionProofPurpose(), documentLoader});
  writeFileSync(output, JSON.stringify(signed, null, 2) + '\n');
  console.log('signed', output);
} else {
  const suite = new Ed25519Signature2020();
  const result = await jsigs.verify(document, {suite, purpose: new AssertionProofPurpose(), documentLoader});
  console.log(JSON.stringify({verified: result.verified, error: result.error?.errors?.map(e => e.message) || result.error?.message || result.results?.map(r => r.error?.message)}));
}
