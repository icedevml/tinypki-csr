/** Only the parts of node-forge that are used; @types/node-forge doesn't cover its separate modules. */
declare module "node-forge/lib/forge" {
    interface ByteStringBuffer {
        getBytes(): string;
    }

    const forge: {
        util: { createBuffer(binary: string): ByteStringBuffer };
        md: { sha1: { create(): { update(binary: string): void; digest(): ByteStringBuffer } } };
        cipher: {
            createCipher(algorithm: "3DES-CBC", key: string): {
                output: ByteStringBuffer;
                start(options: { iv: string }): void;
                update(input: ByteStringBuffer): void;
                finish(): boolean;
            };
        };
    };
    export default forge;
}

declare module "node-forge/lib/des";
declare module "node-forge/lib/sha1";
