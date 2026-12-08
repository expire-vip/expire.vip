/**
 * crypto-vault.js — Envelope-encryption vault for sensitive item content.
 *
 * AES-GCM-256 for data, PBKDF2-SHA-256 (600k iterations) for KEK derivation.
 * A random 256-bit data key is generated once and wrapped twice:
 *   - by a passphrase-derived KEK
 *   - by a recovery-key-derived KEK
 * So either the passphrase or the recovery key can unlock the data key.
 *
 * The data key lives in memory only. It is dropped on auto-lock (15 min
 * inactivity) or manual lock.
 *
 * Public API (all async functions throw on failure):
 *   await setup(passphrase) -> { settings, recoveryKey }
 *   setSettings(settings) / getSettings()
 *   isInitialized() / isUnlocked()
 *   await unlock(passphrase) / await unlockWithRecovery(recoveryKey)
 *   lock()
 *   await changePassphrase(current, new) -> updated settings
 *   await encryptString(s) -> base64 ciphertext
 *   await decryptString(b64) -> plaintext
 *   await encryptBytes(u8) -> u8 (IV || ct || tag)
 *   await decryptBytes(u8) -> u8
 *   onLock(cb) / touchActivity()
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

    let dataKey = null;
    let settings = null;
    let lastActivityAt = 0;
    let unlockedAt = 0;
    let lockCheckInterval = null;
    const onLockCallbacks = [];
    let listenersAttached = false;

    // ---- Base64 ----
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

    // ---- WebCrypto primitives ----
    async function deriveKEK(passphrase, saltBytes, iterations) {
        const keyMaterial = await crypto.subtle.importKey(
            'raw', new TextEncoder().encode(passphrase), { name: 'PBKDF2' }, false, ['deriveKey']
        );
        return crypto.subtle.deriveKey(
            { name: 'PBKDF2', salt: saltBytes, iterations: iterations || PBKDF2_ITERATIONS, hash: 'SHA-256' },
            keyMaterial,
            { name: 'AES-GCM', length: KEY_BITS },
            false,
            ['encrypt', 'decrypt']
        );
    }
    async function importRawKey(bytes) {
        return crypto.subtle.importKey(
            'raw', bytes, { name: 'AES-GCM', length: KEY_BITS }, false, ['encrypt', 'decrypt']
        );
    }
    async function aesEncrypt(key, plainBytes) {
        const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
        const ct = new Uint8Array(await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv, tagLength: TAG_BITS }, key, plainBytes
        ));
        const out = new Uint8Array(IV_BYTES + ct.length);
        out.set(iv, 0);
        out.set(ct, IV_BYTES);
        return out;
    }
    async function aesDecrypt(key, combined) {
        if (!combined || combined.length < IV_BYTES + TAG_BITS / 8) throw new Error('Ciphertext too short.');
        const iv = combined.subarray(0, IV_BYTES);
        const ct = combined.subarray(IV_BYTES);
        const pt = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv, tagLength: TAG_BITS }, key, ct
        );
        return new Uint8Array(pt);
    }

    // ---- Recovery key (40 chars in 8 groups of 5) ----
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

    // ---- Setup ----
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

            settings = {
                version: VERSION,
                iterations: PBKDF2_ITERATIONS,
                passSalt: bytesToBase64(passSalt),
                dataKeyEncrypted: bytesToBase64(passWrapped),
                recoverySalt: bytesToBase64(recSalt),
                recoveryKeyEncrypted: bytesToBase64(recWrapped),
                createdAt: new Date().toISOString()
            };
            dataKey = await importRawKey(rawKey);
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
        unlockedAt = 0;
    }
    function getSettings() { return settings ? { ...settings } : null; }
    function isInitialized() { return !!settings; }
    function isUnlocked() { return !!dataKey; }

    async function unlock(passphrase) {
        if (!settings) throw new Error('Vault is not set up.');
        const kek = await deriveKEK(passphrase, base64ToBytes(settings.passSalt), settings.iterations);
        let raw;
        try { raw = await aesDecrypt(kek, base64ToBytes(settings.dataKeyEncrypted)); }
        catch (_) { throw new Error('Incorrect passphrase.'); }
        try { dataKey = await importRawKey(raw); } finally { raw.fill(0); }
        unlockedAt = Date.now();
        touchActivity();
        startLockChecker();
        attachListeners();
        return true;
    }

    async function unlockWithRecovery(recoveryKey) {
        if (!settings) throw new Error('Vault is not set up.');
        const kek = await deriveKEK(normalizeRecoveryKey(recoveryKey), base64ToBytes(settings.recoverySalt), settings.iterations);
        let raw;
        try { raw = await aesDecrypt(kek, base64ToBytes(settings.recoveryKeyEncrypted)); }
        catch (_) { throw new Error('Incorrect recovery key.'); }
        try { dataKey = await importRawKey(raw); } finally { raw.fill(0); }
        unlockedAt = Date.now();
        touchActivity();
        startLockChecker();
        attachListeners();
        return true;
    }

    function lock() {
        const was = !!dataKey;
        dataKey = null;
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
        try {
            const newSalt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
            const newKek = await deriveKEK(newPassphrase, newSalt);
            const wrapped = await aesEncrypt(newKek, raw);
            settings.passSalt = bytesToBase64(newSalt);
            settings.dataKeyEncrypted = bytesToBase64(wrapped);
        } finally { raw.fill(0); }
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
        if (!dataKey) throw new Error('Vault is locked.');
        return aesEncrypt(dataKey, u8);
    }
    async function decryptBytes(u8) {
        if (!dataKey) throw new Error('Vault is locked.');
        return aesDecrypt(dataKey, u8);
    }

    // ---- Auto-lock ----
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
        return {
            unlockedAt,
            lastActivityAt,
            autoLockMs: AUTO_LOCK_MS,
            now: Date.now()
        };
    }

    global.CryptoVault = {
        VERSION, setup, setSettings, getSettings,
        isInitialized, isUnlocked, unlock, unlockWithRecovery, lock,
        changePassphrase,
        encryptString, decryptString, encryptBytes, decryptBytes,
        onLock, touchActivity, getUnlockInfo
    };
})(typeof window !== 'undefined' ? window : this);