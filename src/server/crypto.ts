import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
} from "node:crypto";

export type MasterKeyInput = Buffer | string;

export interface CryptoOptions {
  masterKey?: MasterKeyInput;
}

const DEV_MASTER_KEY_SEED = "hookledger-local-dev-master-key-v1";
const ENVELOPE_VERSION = "v1";
const KEY_VERSION = "1";
const DEK_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;

function parseMasterKey(raw: string): Buffer {
  const trimmed = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, "hex");
  }

  if (/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) {
    const decoded = Buffer.from(trimmed, "base64");
    if (decoded.length === DEK_BYTES) {
      return decoded;
    }
  }

  throw new Error(
    "Invalid master key: expected a 32-byte base64 string or 64-character hex string",
  );
}

export function resolveMasterKey(masterKey?: MasterKeyInput): Buffer {
  if (Buffer.isBuffer(masterKey)) {
    if (masterKey.length !== DEK_BYTES) {
      throw new Error(`Invalid master key buffer length: expected ${DEK_BYTES} bytes`);
    }
    return masterKey;
  }

  if (typeof masterKey === "string") {
    return parseMasterKey(masterKey);
  }

  const envKey = process.env.HOOKLEDGER_MASTER_KEY_V1;
  if (envKey && envKey.trim().length > 0) {
    return parseMasterKey(envKey);
  }

  if (process.env.NODE_ENV === "production") {
    throw new Error("HOOKLEDGER_MASTER_KEY_V1 is required when NODE_ENV=production");
  }

  return createHash("sha256").update(DEV_MASTER_KEY_SEED, "utf8").digest();
}

function decodeBase64Strict(value: string, label: string): Buffer {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value)) {
    throw new Error(`Malformed base64 for ${label} in encrypted envelope`);
  }
  return Buffer.from(value, "base64");
}

export function encryptSecret(
  plaintext: string,
  aadContext: string,
  options?: CryptoOptions,
): string {
  const kek = resolveMasterKey(options?.masterKey);
  const dek = randomBytes(DEK_BYTES);

  try {
    const wrapIv = randomBytes(IV_BYTES);
    const wrapCipher = createCipheriv("aes-256-gcm", kek, wrapIv, {
      authTagLength: TAG_BYTES,
    });
    const wrappedDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
    const wrapTag = wrapCipher.getAuthTag();

    const iv = randomBytes(IV_BYTES);
    const dataCipher = createCipheriv("aes-256-gcm", dek, iv, {
      authTagLength: TAG_BYTES,
    });
    dataCipher.setAAD(Buffer.from(aadContext, "utf8"));
    const ciphertext = Buffer.concat([
      dataCipher.update(plaintext, "utf8"),
      dataCipher.final(),
    ]);
    const tag = dataCipher.getAuthTag();

    return [
      ENVELOPE_VERSION,
      KEY_VERSION,
      wrappedDek.toString("base64"),
      wrapIv.toString("base64"),
      wrapTag.toString("base64"),
      iv.toString("base64"),
      tag.toString("base64"),
      ciphertext.toString("base64"),
    ].join(":");
  } finally {
    dek.fill(0);
  }
}

export function decryptSecret(
  envelope: string,
  aadContext: string,
  options?: CryptoOptions,
): string {
  const parts = envelope.split(":");
  if (parts.length !== 8) {
    throw new Error("Invalid encrypted secret envelope format");
  }

  const [
    version,
    keyVersion,
    wrappedDekB64,
    wrapIvB64,
    wrapTagB64,
    ivB64,
    tagB64,
    ciphertextB64,
  ] = parts;

  if (version !== ENVELOPE_VERSION || keyVersion !== KEY_VERSION) {
    throw new Error(`Unsupported encrypted envelope version: ${version}:${keyVersion}`);
  }

  const wrappedDek = decodeBase64Strict(wrappedDekB64, "wrappedDek");
  const wrapIv = decodeBase64Strict(wrapIvB64, "wrapIv");
  const wrapTag = decodeBase64Strict(wrapTagB64, "wrapTag");
  const iv = decodeBase64Strict(ivB64, "iv");
  const tag = decodeBase64Strict(tagB64, "tag");
  const ciphertext = decodeBase64Strict(ciphertextB64, "ciphertext");

  if (
    wrappedDek.length !== DEK_BYTES ||
    wrapIv.length !== IV_BYTES ||
    wrapTag.length !== TAG_BYTES ||
    iv.length !== IV_BYTES ||
    tag.length !== TAG_BYTES
  ) {
    throw new Error("Invalid encrypted secret envelope field lengths");
  }

  const kek = resolveMasterKey(options?.masterKey);
  let dek: Buffer | null = null;

  try {
    const wrapDecipher = createDecipheriv("aes-256-gcm", kek, wrapIv, {
      authTagLength: TAG_BYTES,
    });
    wrapDecipher.setAuthTag(wrapTag);
    dek = Buffer.concat([wrapDecipher.update(wrappedDek), wrapDecipher.final()]);

    const dataDecipher = createDecipheriv("aes-256-gcm", dek, iv, {
      authTagLength: TAG_BYTES,
    });
    dataDecipher.setAuthTag(tag);
    dataDecipher.setAAD(Buffer.from(aadContext, "utf8"));
    const plaintextBuf = Buffer.concat([
      dataDecipher.update(ciphertext),
      dataDecipher.final(),
    ]);
    return plaintextBuf.toString("utf8");
  } finally {
    if (dek) {
      dek.fill(0);
    }
  }
}

export function getSecretLast4(secret: string): string {
  return secret.length >= 4 ? secret.slice(-4) : secret;
}

export function maskSecret(secret: string): string {
  if (!secret) {
    return "••••";
  }

  if (secret.startsWith("whsec_")) {
    const rest = secret.slice("whsec_".length);
    if (rest.length <= 4) {
      return "whsec_••••";
    }
    return `whsec_••••${secret.slice(-4)}`;
  }

  if (secret.length <= 4) {
    return "••••";
  }

  return `••••${secret.slice(-4)}`;
}
