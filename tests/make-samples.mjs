/** Writes PKCS#12 files for import tests in operating systems: node tests/make-samples.mjs <directory> */
import {mkdirSync, writeFileSync} from "node:fs";
import {join} from "node:path";

import * as lib from "../dist/index.js";
import {enroll, KEY_ALGORITHMS, makePKCS12, PASSWORD} from "./helpers.mjs";

const directory = process.argv[2];
mkdirSync(directory, {recursive: true});
writeFileSync(join(directory, "password.txt"), PASSWORD);

// the kinds of keys that certificate stores support
for (const name of ["ecdsa-p256", "ecdsa-p384", "rsa-2048"]) {
    const enrolled = await enroll(lib, KEY_ALGORITHMS[name], {cn: `tinypki-csr sample ${name}`});
    writeFileSync(join(directory, `${name}.p12`), await makePKCS12(lib, enrolled));
}
