/**
 * Writes PKCS#12 files (RFC 7292). Their layout is deliberately plain, since they have to be accepted by as many
 * operating systems as possible: the certificates aren't encrypted, the key is in a PKCS8ShroudedKeyBag, both are tied
 * together with localKeyID, and the integrity is protected by HMAC-SHA-1.
 */
import {ContentInfo, id_data} from "@peculiar/asn1-cms";
import {
    AuthenticatedSafe, CertBag, id_certBag, id_pbeWithSHAAnd3_KeyTripleDES_CBC, id_pkcs8ShroudedKeyBag,
    id_x509Certificate, MacData, PFX, PKCS12Attribute, SafeBag, SafeContents,
} from "@peculiar/asn1-pfx";
import {EncryptedData, EncryptedPrivateKeyInfo} from "@peculiar/asn1-pkcs8";
import {AsnConvert, OctetString} from "@peculiar/asn1-schema";
import {AlgorithmIdentifier} from "@peculiar/asn1-x509";
import * as asn1js from "asn1js";

import {type Bytes, derivePKCS12Key, encryptTripleDES, KDF_IV, KDF_KEY, KDF_MAC} from "./legacyCrypto";

export type PKCS12Algorithm = "3des" | "aes128" | "aes192" | "aes256";

/**
 * Applied twice, for the key and for the integrity check. Windows (.NET) refuses files with more than 600,000 in total:
 * https://support.microsoft.com/en-us/topic/kb5025823-change-in-how-net-applications-import-x-509-certificates-bf81c936-af2b-446e-9f7a-016f4713b46b
 */
const ITERATIONS = 50_000;

const ID_SHA1 = "1.3.14.3.2.26";
const ID_LOCAL_KEY_ID = "1.2.840.113549.1.9.21";
const ID_PBES2 = "1.2.840.113549.1.5.13";
const ID_PBKDF2 = "1.2.840.113549.1.5.12";
const AES = {
    aes128: {oid: "2.16.840.1.101.3.4.1.2", length: 128},
    aes192: {oid: "2.16.840.1.101.3.4.1.22", length: 192},
    aes256: {oid: "2.16.840.1.101.3.4.1.42", length: 256},
};

const randomBytes = (length: number): Bytes => crypto.getRandomValues(new Uint8Array(length));
const octets = (data: Bytes) => AsnConvert.serialize(new OctetString(data));
const sequence = (...value: asn1js.AsnType[]) => new asn1js.Sequence({value});

const dataContent = (content: ArrayBuffer) =>
    new ContentInfo({contentType: id_data, content: octets(new Uint8Array(content))});

/** pbeWithSHAAnd3-KeyTripleDES-CBC */
function encryptWithTripleDES(privateKey: Bytes, password: string): EncryptedPrivateKeyInfo {
    const salt = randomBytes(8);
    const key = derivePKCS12Key(password, salt, KDF_KEY, ITERATIONS, 24);
    const iv = derivePKCS12Key(password, salt, KDF_IV, ITERATIONS, 8);

    return new EncryptedPrivateKeyInfo({
        encryptionAlgorithm: new AlgorithmIdentifier({
            algorithm: id_pbeWithSHAAnd3_KeyTripleDES_CBC,
            parameters: sequence(
                new asn1js.OctetString({valueHex: salt}),
                new asn1js.Integer({value: ITERATIONS}),
            ).toBER(),
        }),
        encryptedData: new EncryptedData(encryptTripleDES(key, iv, privateKey)),
    });
}

/** PBES2 with PBKDF2 (HMAC-SHA-1) and AES-CBC */
async function encryptWithAES(privateKey: Bytes, password: string, algorithm: keyof typeof AES): Promise<EncryptedPrivateKeyInfo> {
    const {oid, length} = AES[algorithm];
    const salt = randomBytes(8);
    const iv = randomBytes(16);

    const key = await crypto.subtle.deriveKey(
        {name: "PBKDF2", hash: "SHA-1", salt, iterations: ITERATIONS},
        await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]),
        {name: "AES-CBC", length}, false, ["encrypt"]);

    return new EncryptedPrivateKeyInfo({
        encryptionAlgorithm: new AlgorithmIdentifier({
            algorithm: ID_PBES2,
            parameters: sequence(
                sequence(
                    new asn1js.ObjectIdentifier({value: ID_PBKDF2}),
                    sequence(
                        new asn1js.OctetString({valueHex: salt}),
                        new asn1js.Integer({value: ITERATIONS}),
                    ),
                ),
                sequence(
                    new asn1js.ObjectIdentifier({value: oid}),
                    new asn1js.OctetString({valueHex: iv}),
                ),
            ).toBER(),
        }),
        encryptedData: new EncryptedData(await crypto.subtle.encrypt({name: "AES-CBC", iv}, key, privateKey)),
    });
}

async function createMac(content: ArrayBuffer, password: string): Promise<MacData> {
    const salt = randomBytes(8);
    const key = await crypto.subtle.importKey("raw", derivePKCS12Key(password, salt, KDF_MAC, ITERATIONS, 20),
        {name: "HMAC", hash: "SHA-1"}, false, ["sign"]);

    const macData = new MacData({macSalt: new OctetString(salt), iterations: ITERATIONS});
    macData.mac.digestAlgorithm = new AlgorithmIdentifier({algorithm: ID_SHA1, parameters: null});
    macData.mac.digest = new OctetString(await crypto.subtle.sign("HMAC", key, content));
    return macData;
}

/** The certificate of the private key has to be the first one. All inputs are DER-encoded. */
export async function encodePKCS12(privateKey: Bytes, certificates: Bytes[], password: string,
                                   algorithm: PKCS12Algorithm): Promise<Bytes> {
    const localKeyId = new PKCS12Attribute();
    // the constructor of @peculiar/asn1-pfx 3.2.0 ignores its parameters
    localKeyId.attrId = ID_LOCAL_KEY_ID;
    localKeyId.attrValues = [octets(new Uint8Array(await crypto.subtle.digest("SHA-1", certificates[0])))];
    const bagAttributes = [localKeyId];

    const certificateBags = certificates.map((certificate, i) => new SafeBag({
        bagId: id_certBag,
        bagValue: AsnConvert.serialize(new CertBag({certId: id_x509Certificate, certValue: octets(certificate)})),
        ...(i === 0 && {bagAttributes}),
    }));

    const keyBag = new SafeBag({
        bagId: id_pkcs8ShroudedKeyBag,
        bagValue: AsnConvert.serialize(algorithm === "3des"
            ? encryptWithTripleDES(privateKey, password)
            : await encryptWithAES(privateKey, password, algorithm)),
        bagAttributes,
    });

    const content = AsnConvert.serialize(new AuthenticatedSafe([
        dataContent(AsnConvert.serialize(new SafeContents(certificateBags))),
        dataContent(AsnConvert.serialize(new SafeContents([keyBag]))),
    ]));

    return new Uint8Array(AsnConvert.serialize(new PFX({
        version: 3,
        authSafe: dataContent(content),
        macData: await createMac(content, password),
    })));
}
