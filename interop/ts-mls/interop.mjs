import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import * as mls from "ts-mls";

const [suiteName, dir] = process.argv.slice(2);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const put = (name, bytes) => {
  const p = path.join(dir, name);
  fs.writeFileSync(p + ".tmp", bytes);
  fs.renameSync(p + ".tmp", p);
};
const get = async (name) => {
  const p = path.join(dir, name);
  for (let i = 0; i < 1200; i++) {
    if (fs.existsSync(p)) return new Uint8Array(fs.readFileSync(p));
    if (fs.existsSync(path.join(dir, "erl_failed"))) throw new Error("the other side failed");
    await sleep(50);
  }
  throw new Error("timeout waiting for " + name);
};
const hex = (b) => Buffer.from(b).toString("hex");
const text = (s) => new TextEncoder().encode(s);
const same = (a, b, what) => {
  if (hex(a) !== hex(b)) throw new Error(what + " differs: " + hex(a) + " vs " + hex(b));
  console.log("ts-mls ok: " + what);
};

const base = await mls.getCiphersuiteImpl(suiteName);
// ts-mls 2.0.0 writes ECDSA public keys as compressed points; RFC 9420 5.1.1
// asks for uncompressed ones and fuin refuses the others.
const curveName = { P256: "p256", P384: "p384", P521: "p521" }[suiteName.split("_").pop()];
const curve = curveName && (await import("@noble/curves/nist.js"))[curveName];
const impl = !curve
  ? base
  : {
      ...base,
      signature: {
        ...base.signature,
        async keygen() {
          const k = await base.signature.keygen();
          if (k.publicKey[0] === 4) throw new Error("ts-mls writes uncompressed keys now: drop this rewrite");
          return { signKey: k.signKey, publicKey: curve.Point.fromBytes(k.publicKey).toBytes(false) };
        },
      },
    };
if (curve) console.log("ts-mls note: signature keys rewritten as uncompressed points");

const psk = text("a pre-shared key");
const context = {
  cipherSuite: impl,
  authService: mls.unsafeTestingAuthenticationService,
  externalPsks: { [mls.bytesToBase64(text("shared"))]: psk },
};
const member = (name, cipherSuite = impl) =>
  mls.generateKeyPackage({
    credential: { credentialType: mls.defaultCredentialTypes.basic, identity: text(name) },
    cipherSuite,
  });
const wire = (m) => mls.encode(mls.mlsMessageEncoder, m);
const keyPackage = (kp) =>
  wire({ keyPackage: kp.publicPackage, wireformat: mls.wireformats.mls_key_package, version: mls.protocolVersions.mls10 });
const message = (bytes) => {
  const m = mls.decode(mls.mlsMessageDecoder, bytes);
  if (!m) throw new Error("ts-mls cannot decode a message from fuin");
  return m;
};
const auth = (state) => state.keySchedule.epochAuthenticator;
const read = async (state, name, expected) => {
  const r = await mls.processMessage({ context, state, message: message(await get(name)) });
  if (r.kind !== "applicationMessage") throw new Error(name + " is not an application message");
  same(r.message, text(expected), name + " plaintext from fuin");
  return r.newState;
};
const apply = async (state, name) => {
  const r = await mls.processMessage({ context, state, message: message(await get(name)) });
  if (r.kind !== "newState" || r.actionTaken !== "accept") throw new Error(name + " was not accepted");
  console.log("ts-mls ok: accepted " + name);
  return r.newState;
};
const say = async (state, name, data) => {
  const r = await mls.createApplicationMessage({ context, state, message: text(data) });
  put(name, wire(r.message));
  return r.newState;
};

async function fuinCreates() {
  if (curve) put("a0_compressed_kp", keyPackage(await member("mallory", base)));
  const bob = await member("bob");
  put("a1_bob_kp", keyPackage(bob));
  const welcome = message(await get("a2_welcome"));
  let bobState = await mls.joinGroup({ context, welcome: welcome.welcome, keyPackage: bob.publicPackage, privateKeys: bob.privatePackage });
  same(auth(bobState), await get("a2_auth"), "A epoch 1, joined from fuin's Welcome");
  bobState = await read(bobState, "a2_msg", "hello from fuin");
  bobState = await say(bobState, "a3_msg", "hello from ts-mls");
  let c = await mls.createCommit({ context, state: bobState });
  bobState = c.newState;
  put("a3_commit", wire(c.commit));
  put("a3_auth", auth(bobState));
  bobState = await say(bobState, "a3_msg2", "second from ts-mls");

  bobState = await apply(bobState, "a4_commit");
  same(auth(bobState), await get("a4_auth"), "A epoch 3, fuin's commit as PublicMessage");
  bobState = await read(bobState, "a4_msg", "third from fuin");

  const carol = await member("carol");
  const addCarol = await mls.processKeyPackage({ context, state: bobState, keyPackage: carol.publicPackage });
  c = await mls.createCommit({ context, state: bobState, extraProposals: [addCarol], ratchetTreeExtension: true });
  bobState = c.newState;
  let carolState = await mls.joinGroup({ context, welcome: c.welcome.welcome, keyPackage: carol.publicPackage, privateKeys: carol.privatePackage });
  put("a5_commit", wire(c.commit));
  put("a5_auth", auth(bobState));
  carolState = await say(carolState, "a5_msg", "hello from carol");

  bobState = await apply(bobState, "a6_commit");
  same(auth(bobState), await get("a6_auth"), "A epoch 5, fuin removed carol");
  bobState = await read(bobState, "a6_msg", "after carol");

  bobState = await apply(bobState, "a7_proposal");
  c = await mls.createCommit({ context, state: bobState });
  bobState = c.newState;
  put("a7_commit", wire(c.commit));
  put("a7_auth", auth(bobState));
  bobState = await read(bobState, "a7_msg", "with a new leaf key");

  bobState = await apply(bobState, "a8_commit");
  same(auth(bobState), await get("a8_auth"), "A epoch 7, fuin's commit with an external PSK");
  await read(bobState, "a8_msg", "after the psk");
}

async function tsMlsCreates() {
  const fuinKp = message(await get("b1_fuin_kp")).keyPackage;
  const dave = await member("dave");
  let daveState = await mls.createGroup({ context, groupId: text("ts-mls group"), keyPackage: dave.publicPackage, privateKeyPackage: dave.privatePackage });
  const addFuin = await mls.processKeyPackage({ context, state: daveState, keyPackage: fuinKp });
  let c = await mls.createCommit({ context, state: daveState, extraProposals: [addFuin], ratchetTreeExtension: true });
  daveState = c.newState;
  put("b2_welcome", wire(c.welcome));
  put("b2_auth", auth(daveState));
  daveState = await say(daveState, "b2_msg", "welcome to ts-mls");
  daveState = await read(daveState, "b3_msg", "thanks from fuin");
  daveState = await apply(daveState, "b3_commit");
  same(auth(daveState), await get("b3_auth"), "B epoch 2, fuin's commit as PrivateMessage");
  daveState = await read(daveState, "b3_msg2", "fuin in epoch two");
  c = await mls.createCommit({ context, state: daveState, wireAsPublicMessage: true });
  daveState = c.newState;
  put("b4_commit", wire(c.commit));
  put("b4_auth", auth(daveState));
  await say(daveState, "b4_msg", "last from ts-mls");
}

// The same with X.509 credentials. fuin's half is the authority: it signs a
// certificate for the key of each member and hands ts-mls its keys. ts-mls
// leaves the certificates to its caller too, so this is what checks them: the
// first certificate is signed by the root and holds the signature key of the
// leaf.
async function certified() {
  const root = new crypto.X509Certificate(await get("c0_root"));
  const rootBytes = new Uint8Array(root.raw);
  let checked = 0;
  const subjectKey = (cert) => {
    const jwk = cert.publicKey.export({ format: "jwk" });
    const part = (v) => Buffer.from(v, "base64url");
    return jwk.kty === "OKP" ? part(jwk.x) : Buffer.concat([Buffer.from([4]), part(jwk.x), part(jwk.y)]);
  };
  const scheme = { Ed25519: "Ed25519", Ed448: "Ed448", P256: "P-256", P384: "P-384", P521: "P-521" }[suiteName.split("_").pop()];
  const judged = ({ credential, signaturePublicKey, oldCredential }) => {
    if (oldCredential && oldCredential.credential.credentialType !== credential.credentialType) return "a credential of another type than before";
    if (credential.credentialType === mls.defaultCredentialTypes.basic) return undefined;
    if (credential.credentialType !== mls.defaultCredentialTypes.x509) return "an unknown credential type";
    const [first, last, ...more] = credential.certificates;
    if (!first || !last || more.length > 0) return "not a certificate and the root";
    if (hex(last) !== hex(rootBytes)) return "another root";
    const cert = new crypto.X509Certificate(first);
    if (!cert.checkIssued(root) || !cert.verify(root.publicKey)) return "not signed by the root";
    const now = Date.now();
    if (now < Date.parse(cert.validFrom) || now > Date.parse(cert.validTo)) return "outside its validity";
    if (cert.publicKey.export({ format: "jwk" }).crv !== scheme) return "a key of another scheme";
    if (hex(subjectKey(cert)) !== hex(signaturePublicKey)) return "the certificate holds another key";
    checked++;
    return undefined;
  };
  const pki = {
    ...context,
    authService: {
      batchSize: 32,
      async validateCredentialBatch(batches) {
        for (const item of batches.flat()) {
          const fault = judged(item);
          if (fault) return { kind: "error", error: fault };
        }
        return { kind: "ok" };
      },
    },
  };
  const holder = async (name) =>
    mls.generateKeyPackageWithKey({
      credential: {
        credentialType: mls.defaultCredentialTypes.x509,
        certificates: [await get("c0_" + name + "_cert"), rootBytes],
      },
      signatureKeyPair: { signKey: await get("c0_" + name + "_key"), publicKey: await get("c0_" + name + "_pub") },
      cipherSuite: impl,
    });
  const credentialOf = (state, leaf) => mls.getCredentialFromLeafIndex(state.ratchetTree, leaf);
  const take = async (state, name) => {
    const r = await mls.processMessage({ context: pki, state, message: message(await get(name)) });
    if (r.kind !== "newState" || r.actionTaken !== "accept") throw new Error(name + " was not accepted");
    console.log("ts-mls ok: accepted " + name);
    return r.newState;
  };
  const hear = async (state, name, expected) => {
    const r = await mls.processMessage({ context: pki, state, message: message(await get(name)) });
    if (r.kind !== "applicationMessage") throw new Error(name + " is not an application message");
    same(r.message, text(expected), name + " plaintext from fuin");
    return r.newState;
  };
  const tell = async (state, name, data) => {
    const r = await mls.createApplicationMessage({ context: pki, state, message: text(data) });
    put(name, wire(r.message));
    return r.newState;
  };

  const frank = await holder("frank");
  put("c1_frank_kp", keyPackage(frank));
  put("c1_grace_kp", keyPackage(await member("grace")));
  const narrow = await mls.generateKeyPackage({
    credential: { credentialType: mls.defaultCredentialTypes.basic, identity: text("narrow") },
    capabilities: { ...mls.defaultCapabilities(), credentials: [mls.defaultCredentialTypes.basic] },
    cipherSuite: impl,
  });
  put("c1_narrow_kp", keyPackage(narrow));
  const welcome = message(await get("c2_welcome"));
  let frankState = await mls.joinGroup({ context: pki, welcome: welcome.welcome, keyPackage: frank.publicPackage, privateKeys: frank.privatePackage });
  same(auth(frankState), await get("c2_auth"), "C epoch 1, joined from fuin's Welcome with X.509 credentials");
  const erin = credentialOf(frankState, 0);
  if (erin.credentialType !== mls.defaultCredentialTypes.x509) throw new Error("erin's credential is not X.509");
  same(erin.certificates[0], await get("c0_erin_cert"), "erin's certificate in the tree");
  if (checked < 2) throw new Error("the certificates in the Welcome were not checked: " + checked);
  frankState = await hear(frankState, "c2_msg", "hello from erin");
  frankState = await tell(frankState, "c3_msg", "hello from frank");
  let c = await mls.createCommit({ context: pki, state: frankState });
  frankState = c.newState;
  put("c3_commit", wire(c.commit));
  put("c3_auth", auth(frankState));
  frankState = await take(frankState, "c4_commit");
  same(auth(frankState), await get("c4_auth"), "C epoch 3, fuin removed grace");
  await hear(frankState, "c4_msg", "after grace");

  const before = checked;
  const ivanKp = message(await get("c5_ivan_kp")).keyPackage;
  const heidi = await holder("heidi");
  let heidiState = await mls.createGroup({ context: pki, groupId: text("ts-mls x509 group"), keyPackage: heidi.publicPackage, privateKeyPackage: heidi.privatePackage });
  const addIvan = await mls.processKeyPackage({ context: pki, state: heidiState, keyPackage: ivanKp });
  c = await mls.createCommit({ context: pki, state: heidiState, extraProposals: [addIvan], ratchetTreeExtension: true });
  heidiState = c.newState;
  if (checked === before) throw new Error("fuin's certificate was not checked");
  put("c6_welcome", wire(c.welcome));
  put("c6_auth", auth(heidiState));
  heidiState = await tell(heidiState, "c6_msg", "welcome from heidi");
  heidiState = await hear(heidiState, "c7_msg", "thanks from ivan");
  heidiState = await take(heidiState, "c7_commit");
  same(auth(heidiState), await get("c7_auth"), "D epoch 2, fuin's commit");
  c = await mls.createCommit({ context: pki, state: heidiState, wireAsPublicMessage: true });
  heidiState = c.newState;
  put("c8_commit", wire(c.commit));
  put("c8_auth", auth(heidiState));
  await tell(heidiState, "c8_msg", "last from heidi");
  // Two in the tree of fuin's Welcome, the leaf of each commit from fuin, and
  // fuin's key package when it is taken and again when it is committed.
  if (checked !== 6) throw new Error("X.509 credentials checked: " + checked + ", not 6");
  console.log("ts-mls ok: " + checked + " X.509 credentials checked against the root");
}

try {
  await fuinCreates();
  await tsMlsCreates();
  await certified();
  await get("erl_done");
  console.log("ts-mls ok: done");
} catch (e) {
  put("ts_failed", new Uint8Array());
  throw e;
}
