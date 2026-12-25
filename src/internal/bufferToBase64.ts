export function bufferToBase64(buffer: ArrayBuffer | Uint8Array): string {
    let binary = "";

    for (const byte of new Uint8Array(buffer)) {
        binary += String.fromCharCode(byte);
    }

    return btoa(binary);
}
