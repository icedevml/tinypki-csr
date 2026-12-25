import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {createPrivateKey, X509Certificate} from "node:crypto";
import {readFileSync} from "node:fs";
import test from "node:test";
import vm from "node:vm";

import * as asn1js from "asn1js";

import * as lib from "../dist/index.js";
import {enroll, KEY_ALGORITHMS, makePKCS12, openssl, PASSWORD, toFile} from "./helpers.mjs";

const ENCRYPTION = {
    "3des": "pbeWithSHA1And3-KeyTripleDES-CBC, Iteration 50000",
    "aes128": "PBES2, PBKDF2, AES-128-CBC, Iteration 50000, PRF hmacWithSHA1",
    "aes192": "PBES2, PBKDF2, AES-192-CBC, Iteration 50000, PRF hmacWithSHA1",
    "aes256": "PBES2, PBKDF2, AES-256-CBC, Iteration 50000, PRF hmacWithSHA1",
};

const readPKCS12 = (file, password, ...options) =>
    openssl("pkcs12", "-legacy", "-in", toFile(file), "-passin", `pass:${password}`, "-nodes", ...options);

const certificates = (pem) => pem.match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g)
    .map((cert) => new X509Certificate(cert).fingerprint256);

function assertContains(file, {certChainPEM, privKeyDERB64}, password = PASSWORD) {
    const content = readPKCS12(file, password);
    assert.deepEqual(certificates(content), certificates(certChainPEM));

    const key = createPrivateKey(content.match(/-----BEGIN PRIVATE KEY-----[^-]+-----END PRIVATE KEY-----/)[0]);
    const expected = createPrivateKey({key: Buffer.from(privKeyDERB64, "base64"), format: "der", type: "pkcs8"});
    assert.ok(key.equals(expected));
}

for (const [name, algorithm] of Object.entries(KEY_ALGORITHMS)) {
    test(`PKCS#12: ${name}`, async () => {
        const enrolled = await enroll(lib, algorithm);

        for (const [pkcs12Algorithm, description] of Object.entries(ENCRYPTION)) {
            const file = await makePKCS12(lib, enrolled, {pkcs12Algorithm});
            assertContains(file, enrolled);

            // OpenSSL describes the file in stderr
            const {stderr} = spawnSync("openssl", ["pkcs12", "-legacy", "-in", toFile(file), "-passin", `pass:${PASSWORD}`,
                "-info", "-noout"], {encoding: "utf8"});
            assert.match(stderr, /MAC: sha1, Iteration 50000/);
            assert.ok(stderr.includes(`Shrouded Keybag: ${description}`), stderr);
        }
    });
}

test("PKCS#12: 3DES unless asked for something else", async () => {
    const enrolled = await enroll(lib, KEY_ALGORITHMS["ecdsa-p256"]);
    const files = [await makePKCS12(lib, enrolled), await makePKCS12(lib, enrolled, {pkcs12Algorithm: "3des"})];
    assert.deepEqual(structure(files[0]), structure(files[1]));
});

test("PKCS#12: passwords of various lengths and scripts", async () => {
    const enrolled = await enroll(lib, KEY_ALGORITHMS["ecdsa-p256"]);

    // 31 and 32 characters: right below and above the block size of the key derivation
    for (const password of ["", "a", "x".repeat(31), "x".repeat(32), "x".repeat(100), "zażółć gęślą jaźń", "密码🔑"]) {
        const file = await makePKCS12(lib, enrolled, {pkcs12Password: password, allowWeakPassword: true});
        assertContains(file, enrolled, password);
    }
});

test("PKCS#12: a wrong password doesn't open the file", async () => {
    const file = await makePKCS12(lib, await enroll(lib, KEY_ALGORITHMS["ecdsa-p256"]));
    assert.throws(() => readPKCS12(file, "wrong"), /invalid password|mac verify/i);
});

/** How a file is built: everything except for random values, what's calculated from them, and the iterations */
function structure(der) {
    const describe = (block) => {
        const {tagClass, tagNumber} = block.idBlock;
        const tag = `${tagClass}:${tagNumber}`;

        if (block instanceof asn1js.ObjectIdentifier) {
            return block.getValue();
        }

        if (block instanceof asn1js.OctetString) {
            // the layers of PKCS#12 are wrapped in octet strings
            const content = new Uint8Array(block.getValue());
            const nested = content.length > 32 && content[0] === 0x30 ? asn1js.fromBER(content) : null;
            return nested && nested.offset === content.length ? [tag, describe(nested.result)] : `${tag} ${content.length} B`;
        }

        return Array.isArray(block.valueBlock.value) ? [tag, ...block.valueBlock.value.map(describe)] : tag;
    };

    return describe(asn1js.fromBER(new Uint8Array(der)).result);
}

// written with node-forge by version 2.0.0, with two certificates and the password from helpers.mjs
for (const pkcs12Algorithm of ["3des", "aes256"]) {
    test(`PKCS#12: the layout is the same as in version 2.0.0 (${pkcs12Algorithm})`, async () => {
        const reference = readFileSync(new URL(`fixtures/v2.0.0-${pkcs12Algorithm}.p12`, import.meta.url));
        const pem = readPKCS12(reference, PASSWORD);
        const file = await makePKCS12(lib, {
            algorithm: KEY_ALGORITHMS["ecdsa-p256"],
            certChainPEM: pem,
            privKeyDERB64: pem.match(/-----BEGIN PRIVATE KEY-----([^-]+)-----END/)[1],
        }, {pkcs12Algorithm});

        assert.deepEqual(structure(file), structure(reference));

        // the certificate and the key are tied together with the same identifier
        const localKeyIds = (content) => readPKCS12(content, PASSWORD).match(/localKeyID: .+/g);
        assert.equal(localKeyIds(file).length, 2);
        assert.deepEqual(localKeyIds(file), localKeyIds(reference));
    });
}

test("PKCS#12: refuses a certificate of another key", async () => {
    for (const algorithm of Object.values(KEY_ALGORITHMS)) {
        const [first, second] = [await enroll(lib, algorithm), await enroll(lib, algorithm)];
        await assert.rejects(makePKCS12(lib, {...first, certChainPEM: second.certChainPEM}), /different private key/);
    }

    // the right certificate, but not in the first place
    const enrolled = await enroll(lib, KEY_ALGORITHMS["ecdsa-p256"]);
    const reversed = enrolled.certChainPEM.match(/-----BEGIN[^-]+-----[^-]+-----END[^-]+-----/g).reverse().join("\n");
    await assert.rejects(makePKCS12(lib, {...enrolled, certChainPEM: reversed}), /different private key/);
});

test("PKCS#12: refuses anything but certificates", async () => {
    const enrolled = await enroll(lib, KEY_ALGORITHMS["ecdsa-p256"]);
    const pem = (body) => `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`;

    for (const certChainPEM of ["", "<html>error</html>", "-----BEGIN CERTIFICATE-----\nMAA=",
        enrolled.certChainPEM + "-----BEGIN CERTIFICATE-----\nMAA="]) {
        await assert.rejects(makePKCS12(lib, {...enrolled, certChainPEM}), /must contain at least one certificate/);
    }

    for (const body of ["", "AAAA", "MAA=", "!!!"]) {
        await assert.rejects(makePKCS12(lib, {...enrolled, certChainPEM: pem(body)}), /number 1 in certChainPEM is invalid/);
        await assert.rejects(makePKCS12(lib, {...enrolled, certChainPEM: enrolled.certChainPEM + pem(body)}),
            /number 3 in certChainPEM is invalid/);
    }
});

test("PKCS#12: refuses weak and missing passwords", async () => {
    const enrolled = await enroll(lib, KEY_ALGORITHMS["ecdsa-p256"]);

    for (const pkcs12Password of ["", "elevenchars", null, undefined]) {
        await assert.rejects(makePKCS12(lib, enrolled, {pkcs12Password}), /at least 12 characters/);
    }

    await assert.rejects(makePKCS12(lib, enrolled, {pkcs12Password: null, allowWeakPassword: true}), /must be a string/);
});

test("the single-file bundle works on its own, without Node.js", async () => {
    const sandbox = {crypto, btoa, atob, TextEncoder, TextDecoder, console};
    sandbox.window = sandbox.self = sandbox;
    vm.runInNewContext(readFileSync(new URL("../dist/tinypki-csr.js", import.meta.url), "utf8"), sandbox);
    const enrolled = await enroll(sandbox.TinyPKICSR, KEY_ALGORITHMS["ecdsa-p256"]);
    assertContains(await makePKCS12(sandbox.TinyPKICSR, enrolled), enrolled);
});
