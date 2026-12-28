/* DomainGate DGv2 WebCrypto Primitives — 100% parity with .NET RelayCrypto.cs & Kotlin RelayCrypto.kt */
(function (global) {
  'use strict';

  const ECIES_INFO_PREFIX = new TextEncoder().encode('DomainGate-ECIES-v2|');

  function utf8Bytes(str) {
    return new TextEncoder().encode(str || '');
  }

  function bytesToBase64(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let bin = '';
    for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
    return btoa(bin);
  }

  function base64ToBytes(b64) {
    const bin = atob(String(b64 || '').trim());
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToBase64Url(bytes) {
    return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function base64UrlToBytes(b64Url) {
    let s = String(b64Url || '').trim().replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4 !== 0) s += '=';
    return base64ToBytes(s);
  }

  function bytesToHex(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let hex = '';
    for (let i = 0; i < arr.length; i++) {
      hex += arr[i].toString(16).padStart(2, '0');
    }
    return hex;
  }

  function concatBytes(...arrays) {
    let total = 0;
    for (const a of arrays) total += a.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
      out.set(a, offset);
      offset += a.length;
    }
    return out;
  }

  function spkiDerToPem(spkiDerBytes) {
    const b64 = bytesToBase64(spkiDerBytes);
    const lines = b64.match(/.{1,64}/g) || [];
    return `-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----`;
  }

  function normalizeGuidNoHyphens(guid) {
    return String(guid || '').replace(/-/g, '').trim().toLowerCase();
  }

  function randomClientNonceHex() {
    const buf = new Uint8Array(16);
    crypto.getRandomValues(buf);
    return bytesToHex(buf);
  }

  async function sha256Bytes(utf8Text) {
    const digest = await crypto.subtle.digest('SHA-256', utf8Bytes(utf8Text));
    return new Uint8Array(digest);
  }

  async function sha256Hex(utf8Text) {
    return bytesToHex(await sha256Bytes(utf8Text));
  }

  async function computePublicKeyFingerprint(spkiDerBytes) {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', spkiDerBytes));
    const hex = bytesToHex(digest.slice(0, 16)).toUpperCase();
    const groups = hex.match(/.{1,4}/g) || [];
    return `SHA256:${groups.join('-')}`;
  }

  function buildApprovalPayloadV2(tenantId, challengeId, challengeNonce, matchNumber, approved, fraudReported) {
    const decision = approved ? 'APPROVE' : (fraudReported ? 'FRAUD' : 'DENY');
    return `DGv2|${String(tenantId).trim()}|${normalizeGuidNoHyphens(challengeId)}|${String(challengeNonce).trim()}|${String(matchNumber || '').trim()}|${decision}`;
  }

  async function buildServerResponseCanonical(tenantId, clientNonce, action, deviceId, statusCode, bodyJson) {
    const bodyHash = await sha256Hex(bodyJson || '');
    return `DGv2|RES|${String(tenantId).trim()}|${String(clientNonce).trim()}|${String(action).trim().toLowerCase()}|${String(deviceId || '').trim().toLowerCase()}|${statusCode}|${bodyHash}`;
  }

  /**
   * Converts WebCrypto's 64-byte IEEE P1363 (r || s) P-256 ECDSA signature into RFC 3279 ASN.1 DER.
   */
  function p1363ToDer(p1363) {
    if (p1363.length !== 64) throw new Error('Expected 64-byte P-256 P1363 signature.');
    const encodeInt = (raw) => {
      let i = 0;
      while (i < raw.length - 1 && raw[i] === 0) i++;
      let trimmed = raw.slice(i);
      if (trimmed[0] & 0x80) {
        const prefixed = new Uint8Array(trimmed.length + 1);
        prefixed[0] = 0x00;
        prefixed.set(trimmed, 1);
        trimmed = prefixed;
      }
      const out = new Uint8Array(2 + trimmed.length);
      out[0] = 0x02;
      out[1] = trimmed.length;
      out.set(trimmed, 2);
      return out;
    };
    const r = encodeInt(p1363.slice(0, 32));
    const s = encodeInt(p1363.slice(32, 64));
    const seq = new Uint8Array(2 + r.length + s.length);
    seq[0] = 0x30;
    seq[1] = r.length + s.length;
    seq.set(r, 2);
    seq.set(s, 2 + r.length);
    return seq;
  }

  /**
   * Converts an RFC 3279 ASN.1 DER P-256 ECDSA signature (from .NET server) into 64-byte IEEE P1363
   * required by WebCrypto SubtleCrypto.verify().
   */
  function derToP1363(der) {
    if (der.length === 64) return der;
    if (der.length < 8 || der[0] !== 0x30) throw new Error('Invalid ASN.1 DER signature sequence.');
    let offset = 2;
    if (der[1] & 0x80) {
      const lenBytes = der[1] & 0x7f;
      if (lenBytes === 0 || lenBytes > 2 || offset + lenBytes >= der.length) {
        throw new Error('Invalid DER length encoding.');
      }
      offset = 2 + lenBytes;
    }

    const readInt32 = () => {
      if (offset + 2 > der.length || der[offset] !== 0x02) throw new Error('Expected DER INTEGER.');
      const len = der[offset + 1];
      offset += 2;
      if (len === 0 || offset + len > der.length) throw new Error('Truncated DER INTEGER.');
      let slice = der.slice(offset, offset + len);
      offset += len;
      if (slice.length === 33 && slice[0] === 0x00) slice = slice.slice(1);
      if (slice.length > 32) throw new Error('DER INTEGER exceeds 32 bytes for P-256.');
      const padded = new Uint8Array(32);
      padded.set(slice, 32 - slice.length);
      return padded;
    };

    const r = readInt32();
    const s = readInt32();
    return concatBytes(r, s);
  }

  /**
   * Generates a non-extractable ECDH P-256 keypair stored in IndexedDB for ECIES challenge decryption.
   * Signing is performed by the device's hardware WebAuthn platform authenticator (Face ID / Touch ID /
   * fingerprint) and verified directly by the Domain Controller.
   */
  async function generateNonExtractableEncryptionKey() {
    const encPair = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits']
    );
    const encSpkiDer = new Uint8Array(await crypto.subtle.exportKey('spki', encPair.publicKey));
    return {
      encryptionPrivateKey: encPair.privateKey,
      encryptionPublicKeySpkiDer: encSpkiDer,
      encryptionPublicKeySpkiB64: bytesToBase64(encSpkiDer)
    };
  }

  /**
   * Extracts the SPKI PEM public key from a WebAuthn PublicKeyCredential created via
   * navigator.credentials.create() (supported in Safari 15+/iOS 16.4+, Chrome 70+, Edge, Firefox 119+).
   */
  function extractWebAuthnPublicKeySpkiPem(credential) {
    if (!credential || !credential.response || typeof credential.response.getPublicKey !== 'function') {
      throw new Error('This browser does not support WebAuthn public-key export (requires iOS 16.4+ Safari or Chrome/Edge).');
    }
    const spkiBuf = credential.response.getPublicKey();
    if (!spkiBuf || spkiBuf.byteLength === 0) {
      throw new Error('Device authenticator did not return a WebAuthn SPKI public key.');
    }
    return spkiDerToPem(new Uint8Array(spkiBuf));
  }

  /**
   * Legacy helper kept for compatibility tests; PWA v2.7.0+ uses hardware WebAuthn credentials for signing.
   */
  async function generateNonExtractableAccountKeys() {
    const signPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify']
    );
    const encPair = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits']
    );

    const signSpkiDer = new Uint8Array(await crypto.subtle.exportKey('spki', signPair.publicKey));
    const encSpkiDer = new Uint8Array(await crypto.subtle.exportKey('spki', encPair.publicKey));

    return {
      signingPrivateKey: signPair.privateKey,
      encryptionPrivateKey: encPair.privateKey,
      signingPublicKeySpkiPem: spkiDerToPem(signSpkiDer),
      encryptionPublicKeySpkiDer: encSpkiDer,
      encryptionPublicKeySpkiB64: bytesToBase64(encSpkiDer)
    };
  }

  async function signApprovalV2(signingPrivateKey, tenantId, challengeId, challengeNonce, matchNumber, approved, fraudReported) {
    const canonical = buildApprovalPayloadV2(tenantId, challengeId, challengeNonce, matchNumber, approved, fraudReported);
    const rawSig = new Uint8Array(await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      signingPrivateKey,
      utf8Bytes(canonical)
    ));
    return bytesToBase64(p1363ToDer(rawSig));
  }

  async function verifyServerResponseSignature(pinnedSpkiDerBytes, canonicalUtf8, sigDerBase64) {
    if (!pinnedSpkiDerBytes || !sigDerBase64) return false;
    try {
      const pubKey = await crypto.subtle.importKey(
        'spki',
        pinnedSpkiDerBytes,
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );
      const p1363Sig = derToP1363(base64ToBytes(sigDerBase64));
      return await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        pubKey,
        p1363Sig,
        utf8Bytes(canonicalUtf8)
      );
    } catch {
      return false;
    }
  }

  function buildPairingRequestAad(tenantId, clientNonce) {
    return `${String(tenantId).trim()}|PAIR|${String(clientNonce).trim()}`;
  }

  function buildPairingResponseBearerAad(tenantId, deviceId, clientNonce) {
    return `${String(tenantId).trim()}|PAIRRES|${normalizeGuidNoHyphens(deviceId)}|${String(clientNonce).trim()}`;
  }

  function verifyRegisteredPairKeyFingerprints(returnedSignFp, returnedEncFp, expectedSignFp, expectedEncFp) {
    if (!returnedEncFp || !expectedEncFp) return false;
    if (String(returnedEncFp).trim().toUpperCase() !== String(expectedEncFp).trim().toUpperCase()) return false;
    if (expectedSignFp) {
      if (!returnedSignFp) return false;
      if (String(returnedSignFp).trim().toUpperCase() !== String(expectedSignFp).trim().toUpperCase()) return false;
    }
    return true;
  }

  /**
   * End-to-end encrypts UTF-8 plaintext to DomainGate.Server's P-256 ECDH pairing key
   * using ephemeral P-256 ECDH -> HKDF-SHA256 -> AES-256-GCM (byte-for-byte parity with .NET RelayCrypto.EciesEncrypt).
   */
  async function eciesEncrypt(recipientSpkiDerBytes, plaintextUtf8, aadUtf8) {
    const epkPair = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits']
    );
    const epkSpkiDer = new Uint8Array(await crypto.subtle.exportKey('spki', epkPair.publicKey));

    const recipientPubKey = await crypto.subtle.importKey(
      'spki',
      recipientSpkiDerBytes,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );

    const sharedBits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: recipientPubKey },
      epkPair.privateKey,
      256
    );

    const hkdfBase = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
    const info = concatBytes(ECIES_INFO_PREFIX, epkSpkiDer, recipientSpkiDerBytes);
    const aesKey = await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info },
      hkdfBase,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt']
    );

    const nonce = new Uint8Array(12);
    crypto.getRandomValues(nonce);
    const combined = new Uint8Array(await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        additionalData: utf8Bytes(aadUtf8),
        tagLength: 128
      },
      aesKey,
      utf8Bytes(plaintextUtf8)
    ));

    if (combined.length < 16) throw new Error('Invalid AES-GCM encryption output.');
    const ciphertext = combined.slice(0, combined.length - 16);
    const tag = combined.slice(combined.length - 16);

    return {
      epkSpkiB64: bytesToBase64(epkSpkiDer),
      nonceB64: bytesToBase64(nonce),
      ciphertextB64: bytesToBase64(ciphertext),
      tagB64: bytesToBase64(tag)
    };
  }

  /**
   * Decrypts a DomainGate DGv2 P-256 ECIES envelope (ECDH -> HKDF-SHA256 -> AES-256-GCM).
   */
  async function eciesDecrypt(recipientPrivateKey, recipientSpkiDerBytes, envelope, aadUtf8) {
    const epkSpkiDer = base64ToBytes(envelope.epkSpkiB64);
    const nonce = base64ToBytes(envelope.nonceB64);
    const ciphertext = base64ToBytes(envelope.ciphertextB64);
    const tag = base64ToBytes(envelope.tagB64);

    if (nonce.length !== 12 || tag.length !== 16) {
      throw new Error('Invalid ECIES nonce or authentication tag length.');
    }

    const epkPubKey = await crypto.subtle.importKey(
      'spki',
      epkSpkiDer,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );

    const sharedBits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: epkPubKey },
      recipientPrivateKey,
      256
    );

    const hkdfBase = await crypto.subtle.importKey(
      'raw',
      sharedBits,
      'HKDF',
      false,
      ['deriveKey']
    );

    const info = concatBytes(ECIES_INFO_PREFIX, epkSpkiDer, recipientSpkiDerBytes);
    const aesKey = await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: new Uint8Array(0),
        info
      },
      hkdfBase,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );

    const combined = concatBytes(ciphertext, tag);
    const plainBuf = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        additionalData: utf8Bytes(aadUtf8),
        tagLength: 128
      },
      aesKey,
      combined
    );

    return new TextDecoder().decode(plainBuf);
  }

  function decodePairingQrUri(rawInput) {
    if (!rawInput || typeof rawInput !== 'string') return null;
    let trimmed = rawInput.trim();

    // Also unwrap HTTPS universal pairing link: https://<relay>/app/#pair=domaingate%3A%2F%2Fpair%3Fd%3D...
    const hashIdx = trimmed.indexOf('#pair=');
    if (hashIdx >= 0) {
      try {
        trimmed = decodeURIComponent(trimmed.slice(hashIdx + 6));
      } catch {
        return null;
      }
    }

    const prefix = 'domaingate://pair?d=';
    if (!trimmed.toLowerCase().startsWith(prefix)) return null;
    const b64Url = trimmed.slice(prefix.length);
    try {
      const jsonStr = new TextDecoder().decode(base64UrlToBytes(b64Url));
      const payload = JSON.parse(jsonStr);
      if (!payload || payload.v !== 2 || !payload.relayUrl || !payload.tenantId ||
          !payload.username || !payload.pairingCode || !payload.serverSignPubKeyB64 || !payload.serverKeyFingerprint) {
        return null;
      }
      return payload;
    } catch {
      return null;
    }
  }

  global.DGCrypto = {
    bytesToBase64,
    base64ToBytes,
    bytesToBase64Url,
    base64UrlToBytes,
    bytesToHex,
    spkiDerToPem,
    normalizeGuidNoHyphens,
    randomClientNonceHex,
    sha256Bytes,
    sha256Hex,
    computePublicKeyFingerprint,
    buildApprovalPayloadV2,
    buildServerResponseCanonical,
    p1363ToDer,
    derToP1363,
    generateNonExtractableEncryptionKey,
    extractWebAuthnPublicKeySpkiPem,
    generateNonExtractableAccountKeys,
    signApprovalV2,
    verifyServerResponseSignature,
    buildPairingRequestAad,
    buildPairingResponseBearerAad,
    verifyRegisteredPairKeyFingerprints,
    eciesEncrypt,
    eciesDecrypt,
    decodePairingQrUri
  };
})(window);
