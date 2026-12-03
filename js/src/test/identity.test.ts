import { describe, it } from 'node:test';
import assert from 'node:assert';
import { Identity } from '../identity.js';
import { UnsupportedSuiteError, InvalidKeyConfigError } from '../errors.js';

describe('Identity', () => {
  it('requires MLKEM768-X25519 regardless of config order (SPEC 3.2)', async () => {
    const x25519 = await Identity.generate(0x0020);
    const hybrid = await Identity.generate();
    const hybridPk = await hybrid.getPublicKeyHex();
    assert.strictEqual(hybridPk.length, 2 * 1216);
    const cat = (a: Uint8Array, b: Uint8Array) => new Uint8Array([...a, ...b]);
    const x = await x25519.marshalConfig();
    const h = await hybrid.marshalConfig();
    assert.strictEqual(h[1] << 8 | h[2], 0x647a);
    for (const data of [cat(x, h), cat(h, x), h]) {
      const chosen = await Identity.unmarshalPublicConfig(data);
      assert.strictEqual(await chosen.getPublicKeyHex(), hybridPk);
      assert.strictEqual(chosen.kemId, 0x647a);
    }
    // X25519-only bodies are rejected: the hybrid is required (SPEC 3.2)
    const unknown = new Uint8Array([0, 0x00, 0x10, ...new Uint8Array(65)]);
    for (const data of [x, cat(x, unknown), cat(unknown, x), cat(unknown, h)]) {
      await assert.rejects(Identity.unmarshalPublicConfig(data), UnsupportedSuiteError);
    }
    // an out-of-range ML-KEM coefficient is not a valid key
    const bad = new Uint8Array(h); bad.fill(0xff, 3, 3 + 1216);
    await assert.rejects(Identity.unmarshalPublicConfig(bad), InvalidKeyConfigError);
  });

  it('should generate a new identity', async () => {
    const identity = await Identity.generate();
    
    assert(identity.getPublicKey().type === 'public', 'Public key should have type "public"');
    assert(identity.getPrivateKey().type === 'private', 'Private key should have type "private"');
    const publicKeyHex = await identity.getPublicKeyHex();
    assert(publicKeyHex.length > 0, 'Public key hex should not be empty');
  });

  it('should serialize and deserialize identity', async () => {
    const original = await Identity.generate();
    const json = await original.toJSON();
    const restored = await Identity.fromJSON(json);
    
    const originalHex = await original.getPublicKeyHex();
    const restoredHex = await restored.getPublicKeyHex();
    assert(originalHex === restoredHex, 'Public keys should match');
    assert(original.getPrivateKey().type === 'private', 'Private key should have type "private"');
    assert(restored.getPrivateKey().type === 'private', 'Private key should have type "private"');
    assert.strictEqual(restored.kemId, 0x647a);
    // fromJSON runs the ML-KEM coefficient check like fromPublicKeyBytes
    const data = JSON.parse(json);
    data.publicKey = Array(1216).fill(0xff);
    await assert.rejects(Identity.fromJSON(JSON.stringify(data)), InvalidKeyConfigError);
  });

  it('should reject generating an identity for an unknown KEM', async () => {
    await assert.rejects(Identity.generate(0x0010), UnsupportedSuiteError);
  });

  it('should marshal configuration', async () => {
    const identity = await Identity.generate();
    const config = await identity.marshalConfig();
    
    assert(config.length > 0, 'Config should not be empty');
    assert(config[0] === 0, 'Key ID should be 0');
    assert(config[1] === 0x64, 'KEM ID high byte should be 0x64');
    assert(config[2] === 0x7a, 'KEM ID low byte should be 0x7a');
  });

  it('should unmarshal public configuration', async () => {
    const identity = await Identity.generate();
    const config = await identity.marshalConfig();
    const restored = await Identity.unmarshalPublicConfig(config);
    
    const originalHex = await identity.getPublicKeyHex();
    const restoredHex = await restored.getPublicKeyHex();
    assert(restoredHex === originalHex, 'Public keys should match');
  });

  it('should reject a config advertising a non-X25519 KEM', async () => {
    const config = await (await Identity.generate(0x0020)).marshalConfig();
    config[2] = 0x10; // DHKEM(P-256)
    await assert.rejects(Identity.unmarshalPublicConfig(config), UnsupportedSuiteError);
    // A config too short to hold a KEM id is malformed, not an unsupported suite.
    await assert.rejects(Identity.unmarshalPublicConfig(config.slice(0, 2)), InvalidKeyConfigError);
    await assert.rejects(Identity.unmarshalPublicConfig(new Uint8Array(0)), InvalidKeyConfigError);
  });

  it('should reject a config advertising more than one cipher suite', async () => {
    const config = await (await Identity.generate(0x0020)).marshalConfig();
    const two = new Uint8Array(config.length + 4);
    two.set(config);
    two[36] = 8; // suites length: two entries
    two.set([0x00, 0x01, 0x00, 0x02], config.length);
    await assert.rejects(Identity.unmarshalPublicConfig(two), UnsupportedSuiteError);
    // An empty list is malformed, not an unsupported suite.
    const none = new Uint8Array(config.slice(0, 37));
    none[36] = 0;
    await assert.rejects(Identity.unmarshalPublicConfig(none), InvalidKeyConfigError);
  });

  it('should reject a truncated or misaligned cipher-suites section', async () => {
    const config = await (await Identity.generate(0x0020)).marshalConfig();
    await assert.rejects(Identity.unmarshalPublicConfig(config.slice(0, -1)), InvalidKeyConfigError);
    const odd = new Uint8Array(config);
    odd[36] = 3; // suites length 3: not a multiple of 4
    await assert.rejects(Identity.unmarshalPublicConfig(odd), InvalidKeyConfigError);
  });
});
