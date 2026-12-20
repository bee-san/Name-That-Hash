// Names hashes off the main thread, so the page stays responsive while the WebAssembly
// module loads and while a hash is identified.
import init, { identify, version } from "./pkg/name_that_hash.js";

const ready = init();

self.onmessage = async (event) => {
  await ready;
  const { id, text, extreme, base64, popular } = event.data;
  self.postMessage({ id, result: identify(text, extreme, base64, popular) });
};

ready.then(() => self.postMessage({ ready: true, version: version() }));
