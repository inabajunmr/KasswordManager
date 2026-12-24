import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import test from "node:test";
import {Script} from "node:vm";

const script = new Script(readFileSync(new URL("../webauthn-page.js", import.meta.url), "utf8"));

function page(managerFirst) {
  const calls = [];
  const container = {};
  for (const method of ["create", "get", "store", "preventSilentAccess"]) {
    container[method] = function (options) {
      assert.equal(this, container);
      calls.push("browser." + method);
      return options;
    };
  }
  const navigator = {credentials: container};
  function installManager() {
    for (const method of ["create", "get"]) {
      const fallback = container[method].bind(container);
      // Another manager captures the previous implementation for "use another device".
      Object.defineProperty(container, method, {
        configurable: false,
        get() {
          assert.equal(this, container);
          return function (options) {
            assert.equal(this, container);
            calls.push("manager." + method);
            return fallback(options);
          };
        },
      });
    }
  }
  const window = {
    isSecureContext: true,
    addEventListener(type, listener) { this.listener = listener; },
    postMessage({channel, id, method}, origin) {
      calls.push("kassword." + method);
      const data = {channel, id, direction: "from-extension", ...this.answer};
      this.listener({source: this, origin, data});
    },
  };
  if (managerFirst) installManager();
  script.runInNewContext({
    navigator, window, location: {origin: "https://example.test"}, PublicKeyCredential: {},
    crypto, DOMException, setTimeout, clearTimeout,
  });
  if (!managerFirst) installManager();
  return {credentials: navigator.credentials, window, calls};
}

for (const managerFirst of [true, false]) {
  const first = managerFirst ? "another password manager" : "KasswordManager";
  test(`Passkey routing when ${first} loads first`, async () => {
    const {credentials, window, calls} = page(managerFirst);
    const options = {publicKey: {}};
    window.answer = {error: "Canceled", name: "NotAllowedError"};
    await assert.rejects(credentials.create(options), {name: "NotAllowedError"});
    assert.deepEqual(calls.splice(0), managerFirst ? ["kassword.create"] : ["manager.create", "kassword.create"]);

    window.answer = {value: {fallback: true}};
    const order = managerFirst ? ["kassword", "manager", "browser"] : ["manager", "kassword", "browser"];
    for (const method of ["create", "get"]) {
      assert.equal(await credentials[method](options), options);
      assert.deepEqual(calls.splice(0), order.map((handler) => handler + "." + method));
    }

    const password = {password: true};
    assert.equal(await credentials.get(password), password);
    assert.equal(await credentials.store(password), password);
    await credentials.preventSilentAccess();
    assert.deepEqual(calls, ["manager.get", "browser.get", "browser.store", "browser.preventSilentAccess"]);
  });
}
