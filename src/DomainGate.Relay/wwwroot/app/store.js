/* DomainGate IndexedDB Vault — stores non-extractable WebCrypto CryptoKey handles & preferences */
(function (global) {
  'use strict';

  const DB_NAME = 'domaingate-authenticator-v1';
  const DB_VERSION = 1;
  const ACCOUNTS_STORE = 'accounts';
  const SETTINGS_STORE = 'settings';

  function openDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(ACCOUNTS_STORE)) {
          db.createObjectStore(ACCOUNTS_STORE, { keyPath: 'id' });
        }
        if (!db.objectStoreNames.contains(SETTINGS_STORE)) {
          db.createObjectStore(SETTINGS_STORE, { keyPath: 'key' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error('Unable to open local IndexedDB vault.'));
    });
  }

  async function withStore(storeName, mode, fn) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, mode);
      const store = tx.objectStore(storeName);
      let result;
      try {
        result = fn(store);
      } catch (err) {
        reject(err);
        return;
      }
      if (result && typeof result.onsuccess !== 'undefined') {
        result.onsuccess = () => resolve(result.result);
        result.onerror = () => reject(result.error);
      } else {
        tx.oncomplete = () => resolve(result);
        tx.onerror = () => reject(tx.error);
      }
      tx.onabort = () => reject(tx.error || new Error('Vault transaction aborted.'));
    });
  }

  async function listAccounts() {
    const rows = await withStore(ACCOUNTS_STORE, 'readonly', (s) => s.getAll());
    return (rows || []).sort((a, b) => (a.pairedAtEpochMs || 0) - (b.pairedAtEpochMs || 0));
  }

  async function upsertAccount(account) {
    const existing = await listAccounts();
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(ACCOUNTS_STORE, 'readwrite');
      const store = tx.objectStore(ACCOUNTS_STORE);
      for (const old of existing) {
        if (old.id !== account.id &&
            String(old.tenantId || '').toLowerCase() === String(account.tenantId || '').toLowerCase() &&
            String(old.userDisplay || '').toLowerCase() === String(account.userDisplay || '').toLowerCase()) {
          store.delete(old.id);
        }
      }
      store.put(account);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  async function removeAccount(id) {
    await withStore(ACCOUNTS_STORE, 'readwrite', (s) => s.delete(id));
  }

  async function getSetting(key) {
    const row = await withStore(SETTINGS_STORE, 'readonly', (s) => s.get(key));
    return row ? row.value : null;
  }

  async function setSetting(key, value) {
    await withStore(SETTINGS_STORE, 'readwrite', (s) => s.put({ key, value }));
  }

  async function requestPersistentStorage() {
    if (navigator.storage && typeof navigator.storage.persist === 'function') {
      try {
        return await navigator.storage.persist();
      } catch {
        return false;
      }
    }
    return false;
  }

  async function isStoragePersisted() {
    if (navigator.storage && typeof navigator.storage.persisted === 'function') {
      try {
        return await navigator.storage.persisted();
      } catch {
        return false;
      }
    }
    return false;
  }

  global.DGStore = {
    listAccounts,
    upsertAccount,
    removeAccount,
    getSetting,
    setSetting,
    requestPersistentStorage,
    isStoragePersisted
  };
})(window);
