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

try {
  await fuinCreates();
  await tsMlsCreates();
  await get("erl_done");
  console.log("ts-mls ok: done");
} catch (e) {
  put("ts_failed", new Uint8Array());
  throw e;
}
