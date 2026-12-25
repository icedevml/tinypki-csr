import {execFileSync} from "node:child_process";
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";

export const PASSWORD = "abcdefgh1234";

const publicExponent = new Uint8Array([1, 0, 1]);
const rsa = (name, modulusLength, hash, saltLength) => ({name, modulusLength, hash, saltLength, publicExponent});

export const KEY_ALGORITHMS = {
    "ecdsa-p256": {name: "ECDSA", namedCurve: "P-256", hash: "SHA-256"},
    "ecdsa-p384": {name: "ECDSA", namedCurve: "P-384", hash: "SHA-384"},
    "ed25519": {name: "Ed25519"},
    "rsa-2048": rsa("RSASSA-PKCS1-v1_5", 2048, "SHA-256", 32),
    "rsa-pss-2048": rsa("RSA-PSS", 2048, "SHA-256", 32),
};

export const work = mkdtempSync(join(tmpdir(), "tinypki-csr-"));
process.on("exit", () => rmSync(work, {recursive: true, force: true}));

let files = 0;

export function toFile(content) {
    const path = join(work, String(files++));
    writeFileSync(path, content);
    return path;
}

export const openssl = (...args) => execFileSync("openssl", args, {encoding: "utf8", stdio: ["ignore", "pipe", "pipe"]});

let ca = null;

/** Issues a certificate with a CA made by OpenSSL, like a real one would. Returns the chain, leaf first. */
export function issue(csr) {
    if (!ca) {
        ca = {key: join(work, "ca.key"), cert: join(work, "ca.crt")};
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
            "-subj", "/CN=tinypki-csr test CA", "-keyout", ca.key, "-out", ca.cert);
    }

    const leaf = openssl("x509", "-req", "-in", toFile(csr), "-CA", ca.cert, "-CAkey", ca.key, "-days", "1",
        "-copy_extensions", "copy");
    return leaf + readFileSync(ca.cert, "utf8");
}

/** The whole way of a certificate: key pair, CSR, issuing */
export async function enroll(lib, algorithm, {cn = "Zażółć, O=x", sans = ["dns:a.example"]} = {}) {
    const keys = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);
    const csr = await lib.generateCSR({
        subjectName: cn ? [{CN: [cn]}] : [], subjectAltNames: sans, keys, algorithm,
    });
    return {algorithm, csr, privKeyDERB64: await lib.exportKeyDERB64(keys.privateKey), certChainPEM: issue(csr)};
}

export const makePKCS12 = async (lib, {csr: _, ...enrolled}, options = {}) =>
    Buffer.from(await lib.generatePKCS12({pkcs12Password: PASSWORD, ...enrolled, ...options}), "base64");
