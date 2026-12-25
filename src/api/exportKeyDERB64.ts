import {bufferToBase64} from "../internal/bufferToBase64";

export async function exportKeyDERB64(key: CryptoKey): Promise<string> {
    return bufferToBase64(await crypto.subtle.exportKey("pkcs8", key));
}
