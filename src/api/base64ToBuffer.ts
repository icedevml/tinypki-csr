export function base64ToBuffer(dataB64: string): Uint8Array<ArrayBuffer> {
    return Uint8Array.from(atob(dataB64), (char) => char.charCodeAt(0));
}
