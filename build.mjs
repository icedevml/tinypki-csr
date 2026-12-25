import {build} from "esbuild";

const common = {
    entryPoints: ["src/index.ts"],
    bundle: true,
    platform: "browser",
    target: "es2020",
    sourcemap: true,
    // the notices of the bundled libraries have to stay with the code
    legalComments: "eof",
    logLevel: "info",
};

await Promise.all([
    // single-file JavaScript bundle for HTML5 web apps
    build({...common, outfile: "dist/tinypki-csr.js", format: "iife", globalName: "TinyPKICSR", minify: true}),
    // ESM library, the type declarations come from tsc
    build({...common, outfile: "dist/index.js", format: "esm"}),
]);
