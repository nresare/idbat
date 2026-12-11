import assert from 'node:assert/strict';
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import { createServer } from 'node:http';

const port = 8765;
const rpId = 'localhost';
const origin = `http://${rpId}:${port}`;
const es384Probe = process.argv.includes('--es384');
const algorithm = es384Probe ? -35 : -49;
const testLabel = es384Probe ? 'ES384 (-35) propagation probe' : 'ML-DSA-65 (-49) test';
const offeredLabel = es384Probe ? 'ES384 (-35)' : 'ML-DSA-65 (-49)';
const sha256 = data => createHash('sha256').update(data).digest();
const encode = data => Buffer.from(data).toString('base64url');
const decode = data => Buffer.from(data, 'base64url');
const userId = encode(randomBytes(32));
const challenges = new Map();
let credential;

const page = `<!doctype html>
<meta charset="utf-8">
<title>idbat ${testLabel}</title>
<h1>idbat ${testLabel}</h1>
<button id="register">Register</button>
${es384Probe ? '' : '<button id="signin">Sign in</button>'}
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
        result.textContent = 'Waiting for Safari…';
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
document.querySelector('#signin')?.addEventListener('click', () => run('signin'));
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
        if (es384Probe) {
            return { message: 'The returned key reports ES384 (-35). This probe only checks the algorithm identifier.' };
        }
        assert.equal(cose.get(1), 7, 'ML-DSA-65 requires a COSE AKP key (key type 7).');
        assert(!cose.has(-2), 'An AKP public key must not contain a private key.');
        const rawPublicKey = cose.get(-1);
        assert(Buffer.isBuffer(rawPublicKey) && rawPublicKey.length === 1952,
            'Expected a 1952-byte ML-DSA-65 public key.');
        const publicKey = createPublicKey({
            key: rawPublicKey, format: 'raw-public', asymmetricKeyType: 'ml-dsa-65',
        });
        credential = { id, publicKey };
        return { message: 'Registered ML-DSA-65 (COSE -49).' };
    }

    assert(credential && credential.id === id, 'Unknown credential.');
    assert(verify(null, Buffer.concat([data, sha256(clientBytes)]), credential.publicKey, decode(signature)),
        'ML-DSA-65 signature verification failed.');
    return { message: 'Signed in. ML-DSA-65 signature verified.' };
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
