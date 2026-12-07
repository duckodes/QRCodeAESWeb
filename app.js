const $ = (selector) => document.querySelector(selector);
const TARGET_URL = "https://duckodes.github.io/QRAESWeb";
const rows = [];
let wasm = null;
let cryptoEngine = "";

const statusBox = $("#status");
const qrContent = $("#qr-content");
const qrResult = $("#qr-result");
const qrCanvas = $("#qr-canvas");
$("#target-url").textContent = TARGET_URL;

function status(message, isError = false) {
  statusBox.textContent = message;
  statusBox.className = `status ${isError ? "error" : "success"}`;
}

function bytes(text) {
  return new TextEncoder().encode(text);
}

function decodeUtf8(buffer) {
  return new TextDecoder("utf-8", { fatal: true }).decode(buffer);
}

function base64Encode(data) {
  let binary = "";
  for (const value of data) binary += String.fromCharCode(value);
  return btoa(binary);
}

function base64Decode(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function joinBytes(...parts) {
  const result = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) { result.set(part, offset); offset += part.length; }
  return result;
}

async function deriveKeys(password, salt, iterations, length) {
  const material = await crypto.subtle.importKey("raw", bytes(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, material, length * 8));
}

async function encryptWithWebCrypto(plainText, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const derived = await deriveKeys(password, salt, 600000, 64);
  const aesKey = await crypto.subtle.importKey("raw", derived.subarray(0, 32), "AES-CBC", false, ["encrypt"]);
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv }, aesKey, bytes(plainText)));
  const macKey = await crypto.subtle.importKey("raw", derived.subarray(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const macInput = joinBytes(bytes("QR-AES-V2:"), salt, iv, cipher);
  const tag = new Uint8Array(await crypto.subtle.sign("HMAC", macKey, macInput));
  return JSON.stringify({ Version: 2, Kdf: "PBKDF2-SHA256", Iterations: 600000, Salt: base64Encode(salt), IV: base64Encode(iv), Cipher: base64Encode(cipher), Tag: base64Encode(tag) });
}

async function decryptWithWebCrypto(envelopeText, password) {
  const envelope = JSON.parse(envelopeText);
  const salt = base64Decode(envelope.Salt || "");
  const cipher = base64Decode(envelope.Cipher || "");
  const tag = base64Decode(envelope.Tag || "");
  if (salt.length !== 16 || !cipher.length || !tag.length) throw new Error("Invalid vault payload.");

  if (envelope.Version === 1) {
    const nonce = base64Decode(envelope.Nonce || "");
    if (nonce.length !== 12 || tag.length !== 16) throw new Error("Invalid legacy vault payload.");
    const key = await deriveKeys(password, salt, 100000, 32);
    const aesKey = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]);
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, tagLength: 128 }, aesKey, joinBytes(cipher, tag));
    return decodeUtf8(plain);
  }

  if (envelope.Version !== 2) throw new Error("Unsupported vault format.");
  const iv = base64Decode(envelope.IV || "");
  const iterations = Number(envelope.Iterations);
  if (iv.length !== 16 || tag.length !== 32 || cipher.length % 16 !== 0 || iterations < 100000 || iterations > 2000000) {
    throw new Error("Invalid vault payload.");
  }
  const derived = await deriveKeys(password, salt, iterations, 64);
  const macKey = await crypto.subtle.importKey("raw", derived.subarray(32), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const valid = await crypto.subtle.verify("HMAC", macKey, tag, joinBytes(bytes("QR-AES-V2:"), salt, iv, cipher));
  if (!valid) throw new Error("Vault authentication failed. Check the main password and make sure the QR code is intact.");
  const aesKey = await crypto.subtle.importKey("raw", derived.subarray(0, 32), "AES-CBC", false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt({ name: "AES-CBC", iv }, aesKey, cipher);
  return decodeUtf8(plain);
}

async function encryptVault(plainText, password) {
  if (wasm) {
    const random = crypto.getRandomValues(new Uint8Array(32));
    return callWasm(1, plainText, password, random);
  }
  return encryptWithWebCrypto(plainText, password);
}

async function decryptVault(envelope, password) {
  if (wasm) return callWasm(0, envelope, password);
  return decryptWithWebCrypto(envelope, password);
}

async function createWasm() {
  const { default: createModule } = await import("./qr_aes_wasm.mjs");
  return await createModule();
}

function callWasm(mode, input, password, random = new Uint8Array()) {
  if (!wasm) throw new Error("The WebAssembly crypto module is still loading.");
  const inputBytes = bytes(input);
  const passwordBytes = bytes(password);
  const inputPointer = wasm._alloc(inputBytes.length);
  const passwordPointer = wasm._alloc(passwordBytes.length);
  const randomPointer = random.length ? wasm._alloc(random.length) : 0;
  try {
    wasm.HEAPU8.set(inputBytes, inputPointer);
    wasm.HEAPU8.set(passwordBytes, passwordPointer);
    if (random.length) wasm.HEAPU8.set(random, randomPointer);

    const outputPointer = wasm._run(mode, inputPointer, inputBytes.length, passwordPointer, passwordBytes.length, randomPointer, random.length);
    const outputLength = wasm._output_length();
    const result = wasm.HEAPU8.slice(outputPointer, outputPointer + outputLength);
    wasm._free_output();
    const failed = result[0] !== 0;
    const message = decodeUtf8(result.subarray(1));
    result.fill(0);
    if (failed) throw new Error(message);
    return message;
  } finally {
    if (random.length) wasm._dealloc(randomPointer, random.length);
    wasm._dealloc(passwordPointer, passwordBytes.length);
    wasm._dealloc(inputPointer, inputBytes.length);
    inputBytes.fill(0);
    passwordBytes.fill(0);
    random.fill(0);
    input = "";
    password = "";
  }
}

function base64UrlEncode(value) {
  return base64Encode(bytes(value)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

function base64UrlDecode(value) {
  const standard = value.replaceAll("-", "+").replaceAll("_", "/");
  const padded = standard + "=".repeat((4 - standard.length % 4) % 4);
  const binary = atob(padded);
  const data = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  return decodeUtf8(data);
}

function readEnvelope(value) {
  const input = value.trim();
  if (!input) throw new Error("Select a QR image or paste QR content first.");
  if (input.startsWith("{")) return input;

  let encoded = "";
  if (input.startsWith("#vault=")) {
    encoded = input.slice(7);
  } else if (input.startsWith("vault=")) {
    encoded = input.slice(6);
  } else {
    try {
      const url = new URL(input);
      const fragment = new URLSearchParams(url.hash.slice(1));
      const query = new URLSearchParams(url.search);
      encoded = fragment.get("vault") || query.get("vault") || "";
    } catch {
      throw new Error("Paste a QR URL or encrypted vault payload.");
    }
  }
  if (!encoded) throw new Error("This QR code does not contain a supported vault link or payload.");
  return base64UrlDecode(decodeURIComponent(encoded));
}

function renderRows() {
  const tableBody = $("#account-rows");
  const table = $(".table-scroll");
  tableBody.replaceChildren();
  $("#empty-state").classList.toggle("hidden", rows.length !== 0);
  table.classList.toggle("has-rows", rows.length !== 0);
  $("#account-count").textContent = `${rows.length} account${rows.length === 1 ? "" : "s"}`;
  $("#export-button").disabled = rows.length === 0 || !cryptoEngine;
  $("#import-button").disabled = !cryptoEngine;

  rows.forEach((item, index) => {
    const row = document.createElement("tr");
    const values = [String(index + 1), item.Account, $("#reveal-secrets").checked ? item.Password : "********", $("#reveal-secrets").checked ? item.Note : "********"];
    for (const value of values) {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.append(cell);
    }
    const actionCell = document.createElement("td");
    actionCell.className = "row-actions";
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "text-button";
    remove.textContent = "Delete";
    remove.addEventListener("click", () => {
      if (!window.confirm(`Delete account '${item.Account}'?`)) return;
      rows.splice(index, 1);
      renderRows();
      status("Account deleted.");
    });
    actionCell.append(remove);
    row.append(actionCell);
    tableBody.append(row);
  });
}

function normalizeItems(value) {
  if (!Array.isArray(value)) throw new Error("The decrypted data is not a valid vault.");
  return value.map((item) => {
    if (!item || typeof item.Account !== "string" || typeof item.Password !== "string" || typeof item.Note !== "string") {
      throw new Error("The decrypted data is not a valid vault.");
    }
    return { Account: item.Account, Password: item.Password, Note: item.Note };
  });
}

$("#entry-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const account = $("#account").value;
  const password = $("#entry-password").value;
  const note = $("#entry-note").value;
  if (!account.trim()) { status("Account cannot be empty.", true); return; }

  const existing = rows.find((item) => item.Account === account);
  if (existing) {
    if (!window.confirm(`Account already exists: ${account}\nUpdate this account?`)) return;
    existing.Password = password;
    existing.Note = note;
    status("Account updated.");
  } else {
    rows.push({ Account: account, Password: password, Note: note });
    status("Account added.");
  }
  event.target.reset();
  renderRows();
});

$("#reveal-secrets").addEventListener("change", renderRows);

$("#export-button").addEventListener("click", async () => {
  const password = $("#export-password").value;
  if (!rows.length) { status("No data to export.", true); return; }
  if (!password) { status("Main password cannot be empty.", true); return; }
  if (typeof QRCode === "undefined") { status("QR generator could not be loaded. Check the internet connection and reload the page.", true); return; }

  try {
    const targetUrl = new URL(TARGET_URL);
    if (targetUrl.protocol !== "https:" && targetUrl.protocol !== "http:") throw new Error("TARGET_URL must be an HTTP or HTTPS URL.");
    let plainText = JSON.stringify(rows);
    const envelope = await encryptVault(plainText, password);
    plainText = "";
    targetUrl.hash = `vault=${base64UrlEncode(envelope)}`;
    qrCanvas.replaceChildren();
    new QRCode(qrCanvas, { text: targetUrl.href, width: 360, height: 360, colorDark: "#111827", colorLight: "#ffffff", correctLevel: QRCode.CorrectLevel.H });
    qrResult.classList.remove("hidden");
    $("#export-password").value = "";
    status("Exported encrypted QR code.");
  } catch (error) {
    status(`Export failed: ${error.message}`, true);
  }
});

$("#download-button").addEventListener("click", () => {
  const canvas = qrCanvas.querySelector("canvas");
  const image = qrCanvas.querySelector("img");
  const dataUrl = canvas?.toDataURL("image/png") || image?.src;
  if (!dataUrl) { status("QR code is not ready to download.", true); return; }
  const link = document.createElement("a");
  link.download = "vault.png";
  link.href = dataUrl;
  link.click();
});

$("#import-button").addEventListener("click", async () => {
  const password = $("#import-password").value;
  if (!password) { status("Main password cannot be empty.", true); return; }
  try {
    const envelope = readEnvelope(qrContent.value);
    let data = await decryptVault(envelope, password);
    const imported = normalizeItems(JSON.parse(data));
    data = "";
    rows.splice(0, rows.length, ...imported);
    $("#import-password").value = "";
    renderRows();
    status("Successfully decoded QR code.");
  } catch (error) {
    status(`Import failed: ${error.message}`, true);
  }
});

$("#qr-file").addEventListener("change", async (event) => {
  const file = event.target.files?.[0];
  if (!file) return;
  if (!("BarcodeDetector" in window)) {
    status("QR image scanning is not available in this browser. Paste the QR URL or content instead.", true);
    return;
  }
  try {
    const bitmap = await createImageBitmap(file);
    try {
      const detector = new BarcodeDetector({ formats: ["qr_code"] });
      const result = await detector.detect(bitmap);
      if (!result.length) throw new Error("No QR code found in the selected image.");
      qrContent.value = result[0].rawValue;
      status("QR code loaded. Enter the main password to import it.");
    } finally {
      bitmap.close();
    }
  } catch (error) {
    status(`Could not read QR image: ${error.message}`, true);
  }
});

const deepLink = window.location.hash;
if (deepLink.startsWith("#vault=")) {
  qrContent.value = deepLink;
  status("Vault QR link detected. Enter the main password to import it.");
}

createWasm().then((exports) => {
  wasm = exports;
  cryptoEngine = "WebAssembly";
  $(".runtime-badge").textContent = cryptoEngine;
  renderRows();
  status("WebAssembly crypto module ready.");
}).catch((error) => {
  if (!globalThis.crypto?.subtle) {
    status(`No local crypto engine is available: ${error.message}`, true);
    return;
  }
  cryptoEngine = "Web Crypto";
  $(".runtime-badge").textContent = "Web Crypto";
  renderRows();
  status(`WASM module not built yet; using browser Web Crypto. Run web/build-wasm.ps1 to enable the WASM module.`);
});

renderRows();

window.addEventListener("pagehide", () => {
  for (const item of rows) {
    item.Account = "";
    item.Password = "";
    item.Note = "";
  }
  rows.length = 0;
  document.querySelectorAll("input[type=password], input#account, textarea").forEach((field) => { field.value = ""; });
  qrCanvas.replaceChildren();
  qrResult.classList.add("hidden");
  qrContent.value = "";
  wasm?._wipe();
  renderRows();
});
