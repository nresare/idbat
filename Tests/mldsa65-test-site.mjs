import assert from 'node:assert/strict';
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import { createServer } from 'node:http';

const port = Number(process.env.IDBAT_TEST_PORT ?? 8765);
assert(Number.isInteger(port) && port > 0 && port <= 65535, 'Invalid IDBAT_TEST_PORT.');
const rpId = 'localhost';
const origin = `http://${rpId}:${port}`;
const es384 = process.argv.includes('--es384');
const mlDSA87 = process.argv.includes('--mldsa87');
assert(!(es384 && mlDSA87), 'Select only one algorithm.');
const mlDSA = mlDSA87
    ? { id: -50, name: 'ML-DSA-87', keyType: 'ml-dsa-87', keySize: 2592 }
    : { id: -49, name: 'ML-DSA-65', keyType: 'ml-dsa-65', keySize: 1952 };
const algorithm = es384 ? -35 : mlDSA.id;
const algorithmName = es384 ? 'ES384' : mlDSA.name;
const offeredLabel = `${algorithmName} (${algorithm})`;
const sha256 = data => createHash('sha256').update(data).digest();
const encode = data => Buffer.from(data).toString('base64url');
const decode = data => Buffer.from(data, 'base64url');
const userId = encode(randomBytes(32));
const challenges = new Map();
let credential;

const page = `<!doctype html>
<meta charset="utf-8">
<title>idbat ${offeredLabel} test</title>
<h1>idbat ${offeredLabel} test</h1>
<button id="register">Register</button>
<button id="signin">Sign in</button>
<pre id="result" role="status"></pre>
<script>
const decode = value => Uint8Array.from(
    atob(value.replace(/-/g, '+').replace(/_/g, '/')), char => char.charCodeAt(0)
);
const encode = value => btoa(String.fromCharCode(...new Uint8Array(value)))
    .replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');

async function request(path, body) {
    const response = await fetch(path, body && {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error);
    return data;
}

async function run(action) {
    const result = document.querySelector('#result');
    const buttons = document.querySelectorAll('button');
    buttons.forEach(button => button.disabled = true);
    try {
        result.textContent = 'Waiting for the browser…';
        const options = await request('/options/' + action);
        options.challenge = decode(options.challenge);
        let passkey;
        if (action === 'register') {
            options.user.id = decode(options.user.id);
            passkey = await navigator.credentials.create({ publicKey: options });
        } else {
            options.allowCredentials[0].id = decode(options.allowCredentials[0].id);
            passkey = await navigator.credentials.get({ publicKey: options });
        }
        const response = passkey.response;
        const verified = await request('/finish/' + action, {
            id: encode(passkey.rawId),
            clientData: encode(response.clientDataJSON),
            authData: encode(action === 'register' ? response.getAuthenticatorData() : response.authenticatorData),
            signature: action === 'signin' ? encode(response.signature) : undefined
        });
        result.textContent = verified.message;
    } catch (error) {
        result.textContent = error.name + ': ' + error.message;
    } finally {
        buttons.forEach(button => button.disabled = false);
    }
}
document.querySelector('#register').onclick = () => run('register');
document.querySelector('#signin').onclick = () => run('signin');
</script>`;

function options(action) {
    if (action === 'signin') assert(credential, 'Register a passkey first.');
    const challenge = encode(randomBytes(32));
    challenges.set(action, challenge);
    if (action === 'register') {
        return {
            challenge,
            rp: { id: rpId, name: 'idbat local test' },
            user: { id: userId, name: 'idbat-test', displayName: 'idbat test' },
            pubKeyCredParams: [{ type: 'public-key', alg: algorithm }],
            authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
            attestation: 'none',
        };
    }
    return {
        challenge, rpId, userVerification: 'required',
        allowCredentials: [{ type: 'public-key', id: credential.id }],
    };
}

// This test site's COSE keys need only integer labels, integer values and byte strings.
function readCOSEKey(bytes) {
    let offset = 0;
    function readHead() {
        assert(offset < bytes.length, 'Truncated COSE key.');
        const head = bytes[offset++];
        const additional = head & 31;
        if (additional < 24) return [head >> 5, additional];
        assert(additional === 24 || additional === 25, 'Unsupported COSE item length.');
        const size = additional === 24 ? 1 : 2;
        assert(offset + size <= bytes.length, 'Truncated COSE item length.');
        const value = bytes.readUIntBE(offset, size);
        offset += size;
        return [head >> 5, value];
    }
    function integer(type, value) {
        assert(type === 0 || type === 1, 'Expected a COSE integer.');
        return type === 0 ? value : -1 - value;
    }
    const [type, count] = readHead();
    assert.equal(type, 5, 'Expected a COSE key map.');
    const fields = new Map();
    for (let index = 0; index < count; index++) {
        const label = integer(...readHead());
        assert(!fields.has(label), 'Duplicate COSE key label.');
        const [type, value] = readHead();
        if (type === 2) {
            assert(offset + value <= bytes.length, 'Truncated COSE byte string.');
            fields.set(label, bytes.subarray(offset, offset + value));
            offset += value;
        } else {
            fields.set(label, integer(type, value));
        }
    }
    assert.equal(offset, bytes.length, 'Unexpected data after COSE key.');
    return fields;
}

function importPublicKey(cose) {
    if (es384) {
        assert.equal(cose.get(1), 2, 'ES384 requires a COSE EC2 key.');
        assert.equal(cose.get(-1), 2, 'ES384 requires the P-384 curve.');
        assert(!cose.has(-4), 'An EC2 public key must not contain a private key.');
        const x = cose.get(-2);
        const y = cose.get(-3);
        assert([x, y].every(value => Buffer.isBuffer(value) && value.length === 48),
            'Expected two 48-byte P-384 coordinates.');
        return createPublicKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-384', x: encode(x), y: encode(y) } });
    }

    assert.equal(cose.get(1), 7, `${mlDSA.name} requires a COSE AKP key (key type 7).`);
    assert(!cose.has(-2), 'An AKP public key must not contain a private key.');
    const key = cose.get(-1);
    assert(Buffer.isBuffer(key) && key.length === mlDSA.keySize,
        `Expected a ${mlDSA.keySize}-byte ${mlDSA.name} public key.`);
    return createPublicKey({ key, format: 'raw-public', asymmetricKeyType: mlDSA.keyType });
}

function finish(action, { id, clientData, authData, signature }) {
    const challenge = challenges.get(action);
    challenges.delete(action);
    const clientBytes = decode(clientData);
    const client = JSON.parse(clientBytes);
    assert(challenge && client.challenge === challenge, 'Wrong or expired challenge.');
    assert.equal(client.origin, origin, 'Wrong origin.');
    assert.equal(client.type, action === 'register' ? 'webauthn.create' : 'webauthn.get');
    const data = decode(authData);
    assert(data.length >= 37 && data.subarray(0, 32).equals(sha256(rpId)), 'Wrong RP ID hash.');
    assert.equal(data[32] & 0x05, 0x05, 'User presence and verification are required.');

    if (action === 'register') {
        assert(data.length >= 55 && (data[32] & 0xc0) === 0x40, 'Expected an attested key without extensions.');
        const keyOffset = 55 + data.readUInt16BE(53);
        assert.equal(encode(data.subarray(55, keyOffset)), id, 'Wrong credential ID.');
        const cose = readCOSEKey(data.subarray(keyOffset));
        const returnedAlgorithm = cose.get(3);
        const algorithmLabel = returnedAlgorithm === -7 ? 'ES256 (-7)' : String(returnedAlgorithm);
        assert(returnedAlgorithm === algorithm, `The site offered only ${offeredLabel}, but the returned key uses ${algorithmLabel}.`);
        credential = { id, publicKey: importPublicKey(cose) };
        return { message: `Registered ${offeredLabel}.` };
    }

    assert(credential && credential.id === id, 'Unknown credential.');
    assert(verify(es384 ? 'sha384' : null, Buffer.concat([data, sha256(clientBytes)]),
        credential.publicKey, decode(signature)), `${algorithmName} signature verification failed.`);
    return { message: `Signed in. ${algorithmName} signature verified.` };
}

createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(page);
        return;
    }
    res.setHeader('Content-Type', 'application/json');
    try {
        const match = /^\/(options|finish)\/(register|signin)$/.exec(req.url);
        assert(match, 'Unknown route.');
        const [, stage, action] = match;
        if (req.method === 'GET' && stage === 'options') {
            res.end(JSON.stringify(options(action)));
        } else {
            assert(req.method === 'POST' && stage === 'finish', 'Wrong request method.');
            assert.equal(req.headers.origin, origin, 'Wrong request origin.');
            const chunks = [];
            for await (const chunk of req) chunks.push(chunk);
            res.end(JSON.stringify(finish(action, JSON.parse(Buffer.concat(chunks)))));
        }
    } catch (error) {
        res.writeHead(400).end(JSON.stringify({ error: error.message }));
    }
}).listen(port, '127.0.0.1', () => console.log(origin));
