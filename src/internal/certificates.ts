import {AsnConvert} from "@peculiar/asn1-schema";
import {Certificate, SubjectPublicKeyInfo} from "@peculiar/asn1-x509";

import {base64ToBuffer} from "../api/base64ToBuffer";
import type {Bytes} from "./legacyCrypto";

/** Reads all certificates, and makes sure that they really are certificates. */
export function parseCertificateChain(pemChain: string): { der: Bytes; certificate: Certificate }[] {
    const blocks = [...pemChain.matchAll(/-----BEGIN CERTIFICATE-----([^-]*)-----END CERTIFICATE-----/g)];

    if (blocks.length === 0 || blocks.length !== pemChain.split("-----BEGIN CERTIFICATE-----").length - 1) {
        throw new TypeError("Parameter certChainPEM must contain at least one certificate, and only complete ones, " +
            "in the PEM format.");
    }

    return blocks.map(([, body], i) => {
        try {
            const der = base64ToBuffer(body.replace(/\s+/g, ""));
            return {der, certificate: AsnConvert.parse(der, Certificate)};
        } catch (e) {
            throw new TypeError(`Certificate number ${i + 1} in certChainPEM is invalid: ${(e as Error).message}`);
        }
    });
}

async function getPublicKey(privateKey: Bytes, algorithm: KeyAlgorithm): Promise<Bytes> {
    const key = await crypto.subtle.importKey("pkcs8", privateKey, algorithm, true, ["sign"]);
    // a JWK is the only way from a private key to the public one
    const {kty, crv, x, y, n, e} = await crypto.subtle.exportKey("jwk", key);
    const publicKey = await crypto.subtle.importKey("jwk", {kty, crv, x, y, n, e}, algorithm, true, ["verify"]);
    const {subjectPublicKey} = AsnConvert.parse(await crypto.subtle.exportKey("spki", publicKey), SubjectPublicKeyInfo);
    return new Uint8Array(subjectPublicKey);
}

/** Without this, the mistake would only come out when the user tries to use the installed certificate. */
export async function checkKeyMatchesCertificate(privateKey: Bytes, algorithm: KeyAlgorithm, certificate: Certificate) {
    // the bits of the key only: algorithm identifiers may be written in different ways
    const expected = new Uint8Array(certificate.tbsCertificate.subjectPublicKeyInfo.subjectPublicKey);
    const actual = await getPublicKey(privateKey, algorithm);

    if (actual.length !== expected.length || actual.some((byte, i) => byte !== expected[i])) {
        throw new TypeError("The first certificate in certChainPEM was issued for a different private key.");
    }
}
