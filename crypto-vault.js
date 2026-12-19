/**
 * crypto-vault.js — Envelope-encryption vault with hybrid asymmetric support.
 *
 * Two schemes coexist:
 *
 *   SYMMETRIC  (notes, old attachments)
 *     AES-GCM-256 with one shared data key. Encrypt + decrypt both need
 *     the vault unlocked.
 *
 *   ASYMMETRIC (new attachments)
 *     Per-file random AES-GCM-256 key encrypts the bytes; that key is
 *     wrapped with an RSA-OAEP-2048 public key. Encrypting needs only
 *     the public key (no unlock). Decrypting needs the private key,
 *     which is wrapped by the passphrase KEK (needs unlock).
 *
 * Blob formats:
 *   Symmetric:  [12: IV][ct+tag]
 *   Asymmetric: [8: "EXPVRSA1"][2: encKeyLen BE][encKey][12: IV][ct+tag]
 *
 * Decryption auto-detects by checking the first 8 bytes for the magic,
 * so existing symmetric blobs keep working.
 *
 * See the previous doc comment for the full API list; this version adds
 *   isAsymmetricReady(), encryptBytesAsym(), decryptBytesRsa()
 * and changes unlock()/unlockWithRecovery() to return
 *   { ok: true, updatedSettings: null | object }
 * so the caller can persist migrated settings.
 */
(function (global) {
    'use strict';

    const VERSION = 1;
    const PBKDF2_ITERATIONS = 600000;
    const SALT_BYTES = 16;
    const IV_BYTES = 12;
    const KEY_BITS = 256;
    const TAG_BITS = 128;
    const AUTO_LOCK_MS = 15 * 60 * 1000;

    const ASYM_MAGIC = 'EXPVRSA1';
    const ASYM_MAGIC_BYTES = new TextEncoder().encode(ASYM_MAGIC);
    const RSA_ALGO = { name: 'RSA-OAEP', hash: 'SHA-256' };
    const RSA_MODULUS_LENGTH = 2048;
    const RSA_PUBLIC_EXPONENT = new Uint8Array([1, 0, 1]);

    let dataKey = null;
    let publicKey = null;
    let privateKey = null;
    let settings = null;
    let lastActivityAt = 0;
    let unlockedAt = 0;
    let lockCheckInterval = null;
    const onLockCallbacks = [];
    let listenersAttached = false;

    function bytesToBase64(bytes) {
        let s = '';
        for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
        return btoa(s);
    }
    function base64ToBytes(b64) {
        const s = atob(b64);
        const out = new Uint8Array(s.length);
        for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
        return out;
    }

    async function deriveKEK(passphrase, saltBytes, iterations) {
        const keyMaterial = await crypto.subtle.importKey(
            'raw', new TextEncoder().encode(passphrase), { name: 'PBKDF2' }, false, ['deriveKey']
        );
        return crypto.subtle.deriveKey(
            { name: 'PBKDF2', salt: saltBytes, iterations: iterations || PBKDF2_ITERATIONS, hash: 'SHA-256' },
            keyMaterial, { name: 'AES-GCM', length: KEY_BITS }, false, ['encrypt', 'decrypt']
        );
    }
    async function importRawKey(bytes) {
        return crypto.subtle.importKey('raw', bytes, { name: 'AES-GCM', length: KEY_BITS }, false, ['encrypt', 'decrypt']);
    }
    async function aesEncrypt(key, plainBytes) {
        const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
        const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: TAG_BITS }, key, plainBytes));
        const out = new Uint8Array(IV_BYTES + ct.length);
        out.set(iv, 0); out.set(ct, IV_BYTES);
        return out;
    }
    async function aesDecrypt(key, combined) {
        if (!combined || combined.length < IV_BYTES + TAG_BITS / 8) throw new Error('Ciphertext too short.');
        const iv = combined.subarray(0, IV_BYTES);
        const ct = combined.subarray(IV_BYTES);
        const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, tagLength: TAG_BITS }, key, ct);
        return new Uint8Array(pt);
    }

    function generateRecoveryKey() {
        const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
        const bytes = crypto.getRandomValues(new Uint8Array(40));
        let out = '';
        for (let i = 0; i < 40; i++) {
            out += alphabet[bytes[i] % alphabet.length];
            if ((i + 1) % 5 === 0 && i < 39) out += '-';
        }
        return out;
    }
    function normalizeRecoveryKey(k) {
        return String(k || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();
    }

    async function generateAsymmetricKeyPair() {
        return crypto.subtle.generateKey(
            { name: 'RSA-OAEP', modulusLength: RSA_MODULUS_LENGTH, publicExponent: RSA_PUBLIC_EXPONENT, hash: 'SHA-256' },
            true, ['encrypt', 'decrypt']
        );
    }
    async function exportKeyToJwk(key) { return crypto.subtle.exportKey('jwk', key); }
    async function importPublicKeyFromJwk(jwk) {
        return crypto.subtle.importKey('jwk', jwk, RSA_ALGO, false, ['encrypt']);
    }
    async function importPrivateKeyFromJwk(jwk) {
        return crypto.subtle.importKey('jwk', jwk, RSA_ALGO, false, ['decrypt']);
    }
    async function wrapPrivateKey(privateKeyObj, kek) {
        const jwk = await exportKeyToJwk(privateKeyObj);
        return await aesEncrypt(kek, new TextEncoder().encode(JSON.stringify(jwk)));
    }
    async function unwrapPrivateKey(wrappedBytes, kek) {
        const bytes = await aesDecrypt(kek, wrappedBytes);
        const jwk = JSON.parse(new TextDecoder().decode(bytes));
        return await importPrivateKeyFromJwk(jwk);
    }

    async function ensurePublicKeyLoaded() {
        if (publicKey) return true;
        if (!settings || !settings.asymmetricPublicKey) return false;
        try {
            publicKey = await importPublicKeyFromJwk(settings.asymmetricPublicKey);
            return true;
        } catch (e) {
            console.warn('CryptoVault: failed to import public key:', e);
            return false;
        }
    }

    function isAsymmetricBlob(u8) {
        if (!u8 || u8.length < ASYM_MAGIC_BYTES.length) return false;
        for (let i = 0; i < ASYM_MAGIC_BYTES.length; i++) {
            if (u8[i] !== ASYM_MAGIC_BYTES[i]) return false;
        }
        return true;
    }

    async function encryptBytesAsym(u8) {
        if (!(await ensurePublicKeyLoaded())) {
            throw new Error('Asymmetric encryption is not set up. Unlock the vault once to enable it.');
        }
        const aesKeyRaw = crypto.getRandomValues(new Uint8Array(32));
        const aesKey = await crypto.subtle.importKey('raw', aesKeyRaw, 'AES-GCM', false, ['encrypt']);
        try {
            const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
            const ct = new Uint8Array(await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv, tagLength: TAG_BITS }, aesKey, u8
            ));
            const encKey = new Uint8Array(await crypto.subtle.encrypt(
                { name: 'RSA-OAEP' }, publicKey, aesKeyRaw
            ));
            const total = ASYM_MAGIC_BYTES.length + 2 + encKey.length + IV_BYTES + ct.length;
            const out = new Uint8Array(total);
            let off = 0;
            out.set(ASYM_MAGIC_BYTES, off); off += ASYM_MAGIC_BYTES.length;
            out[off++] = (encKey.length >> 8) & 0xFF;
            out[off++] = encKey.length & 0xFF;
            out.set(encKey, off); off += encKey.length;
            out.set(iv, off); off += IV_BYTES;
            out.set(ct, off);
            return out;
        } finally {
            aesKeyRaw.fill(0);
        }
    }

    async function decryptBytesRsa(u8) {
        if (!privateKey) throw new Error('Vault is locked. Unlock to decrypt.');
        if (!isAsymmetricBlob(u8)) throw new Error('Not an asymmetric-encrypted blob.');
        let off = ASYM_MAGIC_BYTES.length;
        const encKeyLen = (u8[off] << 8) | u8[off + 1]; off += 2;
        const encKey = u8.subarray(off, off + encKeyLen); off += encKeyLen;
        const iv = u8.subarray(off, off + IV_BYTES); off += IV_BYTES;
        const ct = u8.subarray(off);
        let aesKeyRaw;
        try {
            aesKeyRaw = new Uint8Array(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, encKey));
        } catch (e) {
            throw new Error('Failed to unwrap file key. Wrong private key or corrupted data.');
        }
        try {
            const aesKey = await crypto.subtle.importKey('raw', aesKeyRaw, 'AES-GCM', false, ['decrypt']);
            const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, tagLength: TAG_BITS }, aesKey, ct);
            return new Uint8Array(pt);
        } finally {
            aesKeyRaw.fill(0);
        }
    }

    async function setup(passphrase) {
        if (typeof passphrase !== 'string' || passphrase.length < 8) {
            throw new Error('Passphrase must be at least 8 characters.');
        }
        const rawKey = crypto.getRandomValues(new Uint8Array(KEY_BITS / 8));
        try {
            const passSalt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
            const passKEK = await deriveKEK(passphrase, passSalt);
            const passWrapped = await aesEncrypt(passKEK, rawKey);

            const recoveryKey = generateRecoveryKey();
            const recSalt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
            const recKEK = await deriveKEK(normalizeRecoveryKey(recoveryKey), recSalt);
            const recWrapped = await aesEncrypt(recKEK, rawKey);

            const keyPair = await generateAsymmetricKeyPair();
            const pubJwk = await exportKeyToJwk(keyPair.publicKey);
            const privByPass = await wrapPrivateKey(keyPair.privateKey, passKEK);
            const privByRecovery = await wrapPrivateKey(keyPair.privateKey, recKEK);

            settings = {
                version: VERSION,
                iterations: PBKDF2_ITERATIONS,
                passSalt: bytesToBase64(passSalt),
                dataKeyEncrypted: bytesToBase64(passWrapped),
                recoverySalt: bytesToBase64(recSalt),
                recoveryKeyEncrypted: bytesToBase64(recWrapped),
                asymmetricPublicKey: pubJwk,
                asymmetricPrivateKeyEncrypted: bytesToBase64(privByPass),
                asymmetricPrivateKeyEncryptedByRecovery: bytesToBase64(privByRecovery),
                createdAt: new Date().toISOString()
            };
            dataKey = await importRawKey(rawKey);
            publicKey = keyPair.publicKey;
            privateKey = keyPair.privateKey;
            unlockedAt = Date.now();
            touchActivity();
            startLockChecker();
            attachListeners();
            return { settings: { ...settings }, recoveryKey };
        } finally {
            rawKey.fill(0);
        }
    }

    function setSettings(s) {
        settings = s && typeof s === 'object' ? { ...s } : null;
        dataKey = null;
        publicKey = null;
        privateKey = null;
        unlockedAt = 0;
    }
    function getSettings() { return settings ? { ...settings } : null; }
    function isInitialized() { return !!settings; }
    function isUnlocked() { return !!dataKey; }
    function isAsymmetricReady() { return !!(settings && settings.asymmetricPublicKey); }

    async function _migrateToAsymmetric(kek) {
        const keyPair = await generateAsymmetricKeyPair();
        const pubJwk = await exportKeyToJwk(keyPair.publicKey);
        const privWrapped = await wrapPrivateKey(keyPair.privateKey, kek);
        settings.asymmetricPublicKey = pubJwk;
        settings.asymmetricPrivateKeyEncrypted = bytesToBase64(privWrapped);
        publicKey = keyPair.publicKey;
        privateKey = keyPair.privateKey;
        return { ...settings };
    }

    async function unlock(passphrase) {
        if (!settings) throw new Error('Vault is not set up.');
        const kek = await deriveKEK(passphrase, base64ToBytes(settings.passSalt), settings.iterations);
        let raw;
        try { raw = await aesDecrypt(kek, base64ToBytes(settings.dataKeyEncrypted)); }
        catch (_) { throw new Error('Incorrect passphrase.'); }
        try { dataKey = await importRawKey(raw); } finally { raw.fill(0); }

        privateKey = null;
        if (settings.asymmetricPrivateKeyEncrypted) {
            try { privateKey = await unwrapPrivateKey(base64ToBytes(settings.asymmetricPrivateKeyEncrypted), kek); }
            catch (e) { console.warn('CryptoVault: could not unwrap private key:', e); }
        }
        if (settings.asymmetricPublicKey) {
            try { publicKey = await importPublicKeyFromJwk(settings.asymmetricPublicKey); }
            catch (e) { console.warn('CryptoVault: could not load public key:', e); }
        }

        let updatedSettings = null;
        if (!settings.asymmetricPublicKey) {
            try { updatedSettings = await _migrateToAsymmetric(kek); }
            catch (e) { console.warn('CryptoVault: asymmetric migration failed:', e); }
        }

        unlockedAt = Date.now();
        touchActivity();
        startLockChecker();
        attachListeners();
        return { ok: true, updatedSettings };
    }

    async function unlockWithRecovery(recoveryKey) {
        if (!settings) throw new Error('Vault is not set up.');
        const kek = await deriveKEK(normalizeRecoveryKey(recoveryKey), base64ToBytes(settings.recoverySalt), settings.iterations);
        let raw;
        try { raw = await aesDecrypt(kek, base64ToBytes(settings.recoveryKeyEncrypted)); }
        catch (_) { throw new Error('Incorrect recovery key.'); }
        try { dataKey = await importRawKey(raw); } finally { raw.fill(0); }

        privateKey = null;
        if (settings.asymmetricPrivateKeyEncryptedByRecovery) {
            try { privateKey = await unwrapPrivateKey(base64ToBytes(settings.asymmetricPrivateKeyEncryptedByRecovery), kek); }
            catch (e) { console.warn('CryptoVault: could not unwrap private key via recovery:', e); }
        }
        if (settings.asymmetricPublicKey) {
            try { publicKey = await importPublicKeyFromJwk(settings.asymmetricPublicKey); }
            catch (e) { console.warn('CryptoVault: could not load public key:', e); }
        }

        // NOTE: Migration is intentionally NOT attempted here — we don't have
        // the passphrase to wrap the private key with a usable passphrase KEK.
        // Recovery unlocks symmetric content; RSA content stays locked until
        // a passphrase-based unlock migrates (or the vault was fresh setup).
        unlockedAt = Date.now();
        touchActivity();
        startLockChecker();
        attachListeners();
        return { ok: true, updatedSettings: null };
    }

    function lock() {
        const was = !!dataKey;
        dataKey = null;
        privateKey = null;
        // publicKey stays loaded — it's public; keeping it lets encryptBytes()
        // continue to work while locked after the first unlock this session.
        unlockedAt = 0;
        if (was) onLockCallbacks.forEach(cb => { try { cb(); } catch (_) {} });
    }

    async function changePassphrase(currentPassphrase, newPassphrase) {
        if (!settings) throw new Error('Vault is not set up.');
        if (typeof newPassphrase !== 'string' || newPassphrase.length < 8) {
            throw new Error('New passphrase must be at least 8 characters.');
        }
        const currentKek = await deriveKEK(currentPassphrase, base64ToBytes(settings.passSalt), settings.iterations);
        let raw;
        try { raw = await aesDecrypt(currentKek, base64ToBytes(settings.dataKeyEncrypted)); }
        catch (_) { throw new Error('Incorrect current passphrase.'); }

        let rawPriv = null;
        const hadPriv = !!settings.asymmetricPrivateKeyEncrypted;
        if (hadPriv) {
            try { rawPriv = await aesDecrypt(currentKek, base64ToBytes(settings.asymmetricPrivateKeyEncrypted)); }
            catch (_) { rawPriv = null; }
        }

        try {
            const newSalt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
            const newKek = await deriveKEK(newPassphrase, newSalt);
            const wrapped = await aesEncrypt(newKek, raw);
            settings.passSalt = bytesToBase64(newSalt);
            settings.dataKeyEncrypted = bytesToBase64(wrapped);
            if (rawPriv) {
                const wrappedPriv = await aesEncrypt(newKek, rawPriv);
                settings.asymmetricPrivateKeyEncrypted = bytesToBase64(wrappedPriv);
            } else if (hadPriv) {
                delete settings.asymmetricPrivateKeyEncrypted;
            }
        } finally {
            raw.fill(0);
            if (rawPriv) rawPriv.fill(0);
        }
        return { ...settings };
    }

    async function encryptString(s) {
        if (!dataKey) throw new Error('Vault is locked.');
        return bytesToBase64(await aesEncrypt(dataKey, new TextEncoder().encode(s)));
    }
    async function decryptString(b64) {
        if (!dataKey) throw new Error('Vault is locked.');
        return new TextDecoder().decode(await aesDecrypt(dataKey, base64ToBytes(b64)));
    }

    async function encryptBytes(u8) {
        if (await ensurePublicKeyLoaded()) return await encryptBytesAsym(u8);
        if (!dataKey) throw new Error('Vault is locked and asymmetric encryption is not set up. Unlock once to enable password-free encryption.');
        return aesEncrypt(dataKey, u8);
    }
    async function decryptBytes(u8) {
        if (isAsymmetricBlob(u8)) return await decryptBytesRsa(u8);
        if (!dataKey) throw new Error('Vault is locked.');
        return aesDecrypt(dataKey, u8);
    }

    function touchActivity() { lastActivityAt = Date.now(); }
    function startLockChecker() {
        if (lockCheckInterval) return;
        lockCheckInterval = setInterval(() => {
            if (dataKey && (Date.now() - lastActivityAt) > AUTO_LOCK_MS) lock();
        }, 30000);
    }
    function attachListeners() {
        if (listenersAttached) return;
        listenersAttached = true;
        ['click', 'keydown', 'input', 'touchstart', 'scroll', 'pointerdown']
            .forEach(e => document.addEventListener(e, touchActivity, { passive: true, capture: true }));
        document.addEventListener('visibilitychange', () => {
            if (document.visibilityState === 'visible' && dataKey && (Date.now() - lastActivityAt) > AUTO_LOCK_MS) lock();
        });
    }
    function onLock(cb) { if (typeof cb === 'function') onLockCallbacks.push(cb); }
    function getUnlockInfo() {
        return { unlockedAt, lastActivityAt, autoLockMs: AUTO_LOCK_MS, now: Date.now() };
    }

    global.CryptoVault = {
        VERSION, setup, setSettings, getSettings,
        isInitialized, isUnlocked, isAsymmetricReady,
        unlock, unlockWithRecovery, lock, changePassphrase,
        encryptString, decryptString,
        encryptBytes, decryptBytes,
        encryptBytesAsym, decryptBytesRsa,
        onLock, touchActivity, getUnlockInfo
    };
})(typeof window !== 'undefined' ? window : this);