// HealthDataStorage.test.ts
import { describe, expect, it, beforeEach } from "vitest";

// Interfaces
interface DataEntry {
  timestamp: number;
  dataHash: Uint8Array;
  version: number;
  encryptionKeyHint: Uint8Array | null;
  integrityCheck: Uint8Array;
}

interface PruneLog {
  prunedAt: number;
  count: number;
  reason: string;
}

interface ContractState {
  healthData: Map<string, DataEntry[]>;
  dataVersions: Map<string, number>; // Key: `${owner}-${timestamp}`
  pruneLogs: Map<string, PruneLog[]>;
  blockHeight: number;
}

// Updated ClarityResponse to distinguish success and error cases
type ClarityResponse<T> =
  | { ok: true; value: T }
  | { ok: false; value: number }; // Error code

// Mock
class HealthDataStorageMock {
  private state: ContractState = {
    healthData: new Map(),
    dataVersions: new Map(),
    pruneLogs: new Map(),
    blockHeight: 100,
  };

  private ERR_NOT_OWNER = 305;
  private ERR_DATA_TOO_LARGE = 301;
  private ERR_INVALID_HASH = 302;
  private ERR_VERSION_MISMATCH = 303;
  private ERR_PRUNE_FAIL = 304;
  private MAX_DATA_ENTRIES = 500;

  private getVersionKey(owner: string, timestamp: number): string {
    return `${owner}-${timestamp}`;
  }

  storeData(caller: string, timestamp: number, dataHash: Uint8Array, encryptionKeyHint: Uint8Array | null, integrityCheck: Uint8Array, owner: string): ClarityResponse<boolean> {
    if (caller !== owner) {
      return { ok: false, value: this.ERR_NOT_OWNER };
    }
    if (dataHash.length === 0) {
      return { ok: false, value: this.ERR_INVALID_HASH };
    }
    const currentData = this.state.healthData.get(owner) ?? [];
    const verKey = this.getVersionKey(owner, timestamp);
    const currentVersion = this.state.dataVersions.get(verKey) ?? 0;
    const newVersion = currentVersion + 1;
    const newEntry: DataEntry = { timestamp, dataHash, version: newVersion, encryptionKeyHint, integrityCheck };
    const updatedData = [...currentData, newEntry];
    if (updatedData.length > this.MAX_DATA_ENTRIES) {
      return { ok: false, value: this.ERR_DATA_TOO_LARGE };
    }
    this.state.healthData.set(owner, updatedData);
    this.state.dataVersions.set(verKey, newVersion);
    return { ok: true, value: true };
  }

  getHealthData(user: string): ClarityResponse<DataEntry[]> {
    return { ok: true, value: this.state.healthData.get(user) ?? [] };
  }

  getDataByTimestamp(user: string, timestamp: number): ClarityResponse<DataEntry | null> {
    const data = this.state.healthData.get(user) ?? [];
    const entry = data.find(e => e.timestamp === timestamp) ?? null;
    return { ok: true, value: entry };
  }

  updateData(caller: string, timestamp: number, newDataHash: Uint8Array, newEncryptionKeyHint: Uint8Array | null, newIntegrityCheck: Uint8Array, owner: string): ClarityResponse<boolean> {
    if (caller !== owner) {
      return { ok: false, value: this.ERR_NOT_OWNER };
    }
    const verKey = this.getVersionKey(owner, timestamp);
    const currentVersion = this.state.dataVersions.get(verKey) ?? 0;
    if (currentVersion <= 0) {
      return { ok: false, value: this.ERR_VERSION_MISMATCH };
    }
    const newVersion = currentVersion + 1;
    let data = this.state.healthData.get(owner) ?? [];
    data = data.map(e =>
      e.timestamp === timestamp
        ? { timestamp, dataHash: newDataHash, version: newVersion, encryptionKeyHint: newEncryptionKeyHint, integrityCheck: newIntegrityCheck }
        : e
    );
    this.state.healthData.set(owner, data);
    this.state.dataVersions.set(verKey, newVersion);
    return { ok: true, value: true };
  }

  pruneOldData(caller: string, duration: number, reason: string): ClarityResponse<number> {
    const currentData = this.state.healthData.get(caller) ?? [];
    const cutoff = this.state.blockHeight - duration;
    const keptData = currentData.filter(e => e.timestamp >= cutoff);
    const prunedCount = currentData.length - keptData.length;
    if (prunedCount <= 0) {
      return { ok: false, value: this.ERR_PRUNE_FAIL };
    }
    this.state.healthData.set(caller, keptData);
    const currentLogs = this.state.pruneLogs.get(caller) ?? [];
    const newLog = { prunedAt: this.state.blockHeight, count: prunedCount, reason };
    const updatedLogs = [...currentLogs, newLog];
    if (updatedLogs.length > 100) {
      return { ok: false, value: this.ERR_DATA_TOO_LARGE };
    }
    this.state.pruneLogs.set(caller, updatedLogs);
    return { ok: true, value: prunedCount };
  }

  getPruneLogs(user: string): ClarityResponse<PruneLog[]> {
    return { ok: true, value: this.state.pruneLogs.get(user) ?? [] };
  }

  verifyIntegrity(user: string, timestamp: number, providedCheck: Uint8Array): ClarityResponse<boolean> {
    const entryResponse = this.getDataByTimestamp(user, timestamp);
    if (!entryResponse.ok || entryResponse.value === null) {
      return { ok: false, value: this.ERR_INVALID_HASH };
    }
    const entry = entryResponse.value;
    const equal = entry.integrityCheck.every((byte: number, i: number) => byte === providedCheck[i]);
    return { ok: true, value: equal };
  }

  getLatestData(user: string): ClarityResponse<DataEntry | null> {
    const data = this.state.healthData.get(user) ?? [];
    return { ok: true, value: data.length > 0 ? data[data.length - 1] : null };
  }

  advanceBlock(increase: number) {
    this.state.blockHeight += increase;
  }
}

// Tests
const accounts = {
  elderly: "elderly1",
};

const mockHash = new Uint8Array(32).fill(1);
const mockHint = new Uint8Array(16).fill(2);
const mockCheck = new Uint8Array(32).fill(3);

describe("HealthDataStorage Contract", () => {
  let contract: HealthDataStorageMock;

  beforeEach(() => {
    contract = new HealthDataStorageMock();
  });

  it("should store data correctly", () => {
    const result = contract.storeData(accounts.elderly, 1000, mockHash, mockHint, mockCheck, accounts.elderly);
    expect(result).toEqual({ ok: true, value: true });

    const data = contract.getHealthData(accounts.elderly);
    expect(data.ok).toBe(true);
    if (data.ok && Array.isArray(data.value)) {
      expect(data.value.length).toBe(1);
      expect(data.value[0].timestamp).toBe(1000);
    }
  });

  it("should prevent non-owner from storing", () => {
    const result = contract.storeData("other", 1000, mockHash, mockHint, mockCheck, accounts.elderly);
    expect(result).toEqual({ ok: false, value: 305 });
  });

  it("should get data by timestamp", () => {
    contract.storeData(accounts.elderly, 1000, mockHash, mockHint, mockCheck, accounts.elderly);
    const entry = contract.getDataByTimestamp(accounts.elderly, 1000);
    expect(entry.ok).toBe(true);
    if (entry.ok && entry.value !== null) {
      expect(entry.value.timestamp).toBe(1000);
    }
  });

  it("should update data", () => {
    contract.storeData(accounts.elderly, 1000, mockHash, mockHint, mockCheck, accounts.elderly);
    const newHash = new Uint8Array(32).fill(4);
    const update = contract.updateData(accounts.elderly, 1000, newHash, null, mockCheck, accounts.elderly);
    expect(update).toEqual({ ok: true, value: true });

    const entry = contract.getDataByTimestamp(accounts.elderly, 1000);
    expect(entry.ok).toBe(true);
    if (entry.ok && entry.value !== null) {
      expect(entry.value.version).toBe(2);
      expect(entry.value.dataHash).toEqual(newHash);
    }
  });

  it("should prune old data", () => {
    contract.storeData(accounts.elderly, 50, mockHash, mockHint, mockCheck, accounts.elderly);
    contract.storeData(accounts.elderly, 150, mockHash, mockHint, mockCheck, accounts.elderly);
    contract.advanceBlock(100); // blockHeight = 200
    const prune = contract.pruneOldData(accounts.elderly, 100, "Clean old");
    expect(prune).toEqual({ ok: true, value: 1 });

    const data = contract.getHealthData(accounts.elderly);
    expect(data.ok).toBe(true);
    if (data.ok && Array.isArray(data.value)) {
      expect(data.value.length).toBe(1);
      expect(data.value[0].timestamp).toBe(150);
    }
  });

  it("should verify integrity", () => {
    contract.storeData(accounts.elderly, 1000, mockHash, mockHint, mockCheck, accounts.elderly);
    const verify = contract.verifyIntegrity(accounts.elderly, 1000, mockCheck);
    expect(verify).toEqual({ ok: true, value: true });

    const wrongCheck = new Uint8Array(32).fill(4);
    const verifyWrong = contract.verifyIntegrity(accounts.elderly, 1000, wrongCheck);
    expect(verifyWrong).toEqual({ ok: true, value: false });
  });

  it("should get latest data", () => {
    contract.storeData(accounts.elderly, 1000, mockHash, mockHint, mockCheck, accounts.elderly);
    contract.storeData(accounts.elderly, 2000, mockHash, mockHint, mockCheck, accounts.elderly);
    const latest = contract.getLatestData(accounts.elderly);
    expect(latest.ok).toBe(true);
    if (latest.ok && latest.value !== null) {
      expect(latest.value.timestamp).toBe(2000);
    }
  });

  it("should handle max entries limit", () => {
    for (let i = 0; i < 500; i++) {
      contract.storeData(accounts.elderly, i, mockHash, mockHint, mockCheck, accounts.elderly);
    }
    const overflow = contract.storeData(accounts.elderly, 501, mockHash, mockHint, mockCheck, accounts.elderly);
    expect(overflow).toEqual({ ok: false, value: 301 });
  });
});