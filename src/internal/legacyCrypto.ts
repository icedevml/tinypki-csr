/**
 * What the traditional encryption of PKCS#12 needs and the Web Crypto API doesn't have: Triple DES, and SHA-1 that is
 * fast enough to be repeated tens of thousands of times. Only these two modules of node-forge are bundled.
 */
import forge from "node-forge/lib/forge";
import "node-forge/lib/des";
import "node-forge/lib/sha1";

export type Bytes = Uint8Array<ArrayBuffer>;

function toBinary(bytes: Bytes): string {
    let result = "";

    for (const byte of bytes) {
        result += String.fromCharCode(byte);
    }

    return result;
}

const fromBinary = (binary: string): Bytes => Uint8Array.from(binary, (char) => char.charCodeAt(0));

function repeatedSHA1(data: Bytes, times: number): Bytes {
    let hash = toBinary(data);

    for (let i = 0; i < times; i++) {
        const md = forge.md.sha1.create();
        md.update(hash);
        hash = md.digest().getBytes();
    }

    return fromBinary(hash);
}

export function encryptTripleDES(key: Bytes, iv: Bytes, data: Bytes): Bytes {
    const cipher = forge.cipher.createCipher("3DES-CBC", toBinary(key));
    cipher.start({iv: toBinary(iv)});
    cipher.update(forge.util.createBuffer(toBinary(data)));

    if (!cipher.finish()) {
        throw new Error("Unable to encrypt the private key.");
    }

    return fromBinary(cipher.output.getBytes());
}

/** The purpose of the derived bytes (RFC 7292, appendix B.3) */
export const KDF_KEY = 1;
export const KDF_IV = 2;
export const KDF_MAC = 3;

/** The key derivation function of PKCS#12 with SHA-1 (RFC 7292, appendix B.2) */
export function derivePKCS12Key(password: string, salt: Bytes, purpose: number, iterations: number, length: number): Bytes {
    const HASH_SIZE = 20;
    const BLOCK_SIZE = 64;

    // big-endian UTF-16 with a terminating zero
    const passwordBytes = new Uint8Array((password.length + 1) * 2);

    for (let i = 0; i < password.length; i++) {
        new DataView(passwordBytes.buffer).setUint16(i * 2, password.charCodeAt(i));
    }

    // repeated up to a multiple of the block size
    const fill = (data: Bytes) =>
        Uint8Array.from({length: BLOCK_SIZE * Math.ceil(data.length / BLOCK_SIZE)}, (_, i) => data[i % data.length]);

    const input = new Uint8Array([...fill(salt), ...fill(passwordBytes)]);
    const result = new Uint8Array(length);

    for (let offset = 0; offset < length; offset += HASH_SIZE) {
        const hash = repeatedSHA1(new Uint8Array([...new Uint8Array(BLOCK_SIZE).fill(purpose), ...input]), iterations);
        result.set(hash.subarray(0, length - offset), offset);

        // each block of the input = (block + hash repeated to the block's size + 1) mod 2^512
        for (let block = 0; block < input.length; block += BLOCK_SIZE) {
            let carry = 1;

            for (let i = BLOCK_SIZE - 1; i >= 0; i--) {
                carry += input[block + i] + hash[i % HASH_SIZE];
                input[block + i] = carry & 0xff;
                carry >>= 8;
            }
        }
    }

    return result;
}
