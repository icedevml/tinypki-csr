import assert from "node:assert/strict";
import test from "node:test";

import * as lib from "../dist/index.js";
import {enroll, KEY_ALGORITHMS, openssl, toFile} from "./helpers.mjs";

for (const [name, algorithm] of Object.entries(KEY_ALGORITHMS)) {
    test(`CSR: ${name}`, async () => {
        const {csr} = await enroll(lib, algorithm, {
            cn: "Zażółć, O=x", sans: ["dns:a.example", "email:a@b.example", "ip:10.0.0.1", "ip:2001:db8::1", "url:https://x.example/"],
        });
        const text = openssl("req", "-in", toFile(csr), "-verify", "-noout", "-text", "-nameopt", "utf8,sep_multiline");

        // the comma mustn't start another attribute
        assert.match(text, /^\s*CN=Zażółć, O=x$/m);
        assert.match(text, /DNS:a\.example, email:a@b\.example, IP Address:10\.0\.0\.1, IP Address:2001:DB8:0:0:0:0:0:1, URI:https:\/\/x\.example\//);
    });
}

test("CSR: no extension for an empty list of alternative names", async () => {
    const {csr} = await enroll(lib, KEY_ALGORITHMS["ecdsa-p256"], {sans: []});
    const text = openssl("req", "-in", toFile(csr), "-verify", "-noout", "-text");
    assert.match(text, /Key Usage/);
    assert.doesNotMatch(text, /Alternative Name/);
});

for (const san of ["a.example", "other:a.example"]) {
    test(`CSR: refuses the alternative name ${san}`, () =>
        assert.rejects(enroll(lib, KEY_ALGORITHMS["ecdsa-p256"], {sans: [san]}), /Invalid subject alternative name/));
}
