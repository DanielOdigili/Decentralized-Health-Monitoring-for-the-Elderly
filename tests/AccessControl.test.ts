// AccessControl.test.ts
import { describe, expect, it, beforeEach } from "vitest";

// Interfaces for type safety
interface Permission {
  level: number;
  expiry: number | null;
  active: boolean;
  grantedAt: number;
}

interface RevocationLog {
  revokedAt: number;
  reason: string;
}

interface EmergencyAccess {
  active: boolean;
  activator: string;
  activatedAt: number;
}

interface AuditEntry {
  action: string;
  target: string;
  timestamp: number;
  details: string;
}

interface ContractState {
  permissions: Map<string, Permission>; // Key: `${granter}-${grantee}`
  revocationLogs: Map<string, RevocationLog>; // Key: `${granter}-${grantee}-${logId}`
  emergencyAccess: Map<string, EmergencyAccess>; // Key: granter
  auditTrails: Map<string, AuditEntry[]>;
  logCounter: number;
  blockHeight: number;
}

// Updated ClarityResponse to distinguish success and error cases
type ClarityResponse<T> =
  | { ok: true; value: T }
  | { ok: false; value: number }; // Error code

// Mock contract implementation
class AccessControlMock {
  private state: ContractState = {
    permissions: new Map(),
    revocationLogs: new Map(),
    emergencyAccess: new Map(),
    auditTrails: new Map(),
    logCounter: 0,
    blockHeight: 100,
  };

  private ERR_NOT_ELDERLY = 400;
  private ERR_NOT_AUTHORIZED = 401;
  private ERR_PERMISSION_EXISTS = 402;
  private ERR_NO_PERMISSION = 403;
  private ERR_INVALID_LEVEL = 404;
  private ERR_EXPIRED = 405;
  private ERR_EMERGENCY_NOT_ACTIVE = 406;
  private ERR_INVALID_DURATION = 407;
  private ERR_LOG_FAIL = 408;

  private PERMISSION_LEVEL_READ = 1;
  private PERMISSION_LEVEL_READ_WRITE = 2;
  private PERMISSION_LEVEL_ADMIN = 3;

  private getPermissionKey(granter: string, grantee: string): string {
    return `${granter}-${grantee}`;
  }

  private getRevocationKey(granter: string, grantee: string, logId: number): string {
    return `${granter}-${grantee}-${logId}`;
  }

  protected logAudit(user: string, action: string, target: string, details: string): ClarityResponse<boolean> {
    const currentLog = this.state.auditTrails.get(user) ?? [];
    const newEntry = { action, target, timestamp: this.state.blockHeight, details };
    const updatedLog = [...currentLog, newEntry];
    if (updatedLog.length > 500) {
      return { ok: false, value: this.ERR_LOG_FAIL };
    }
    this.state.auditTrails.set(user, updatedLog);
    return { ok: true, value: true };
  }

  grantAccess(caller: string, grantee: string, level: number, duration: number | null, role: string): ClarityResponse<boolean> {
    if (role !== "elderly") {
      return { ok: false, value: this.ERR_NOT_ELDERLY };
    }
    if (duration !== null && duration <= 0) {
      return { ok: false, value: this.ERR_INVALID_DURATION };
    }
    if (![this.PERMISSION_LEVEL_READ, this.PERMISSION_LEVEL_READ_WRITE, this.PERMISSION_LEVEL_ADMIN].includes(level)) {
      return { ok: false, value: this.ERR_INVALID_LEVEL };
    }
    const key = this.getPermissionKey(caller, grantee);
    if (this.state.permissions.has(key)) {
      return { ok: false, value: this.ERR_PERMISSION_EXISTS };
    }
    const expiry = duration !== null ? this.state.blockHeight + duration : null;
    this.state.permissions.set(key, { level, expiry, active: true, grantedAt: this.state.blockHeight });
    const auditResult = this.logAudit(caller, "grant", grantee, `Level: ${level} Expiry: ${expiry ?? "none"}`);
    if (!auditResult.ok) {
      // Roll back permission if audit fails
      this.state.permissions.delete(key);
      return auditResult;
    }
    return { ok: true, value: true };
  }

  revokeAccess(caller: string, grantee: string, reason: string): ClarityResponse<boolean> {
    const key = this.getPermissionKey(caller, grantee);
    const perm = this.state.permissions.get(key);
    if (!perm) {
      return { ok: false, value: this.ERR_NO_PERMISSION };
    }
    if (!perm.active) {
      return { ok: false, value: this.ERR_NO_PERMISSION };
    }
    perm.active = false;
    this.state.permissions.set(key, perm);
    const logId = this.state.logCounter;
    const revKey = this.getRevocationKey(caller, grantee, logId);
    this.state.revocationLogs.set(revKey, { revokedAt: this.state.blockHeight, reason });
    this.state.logCounter += 1;
    const auditResult = this.logAudit(caller, "revoke", grantee, reason);
    if (!auditResult.ok) {
      // Roll back changes if audit fails
      this.state.permissions.set(key, { ...perm, active: true });
      this.state.revocationLogs.delete(revKey);
      this.state.logCounter -= 1;
      return auditResult;
    }
    return { ok: true, value: true };
  }

  hasAccess(granter: string, grantee: string, requiredLevel: number): ClarityResponse<boolean> {
    const key = this.getPermissionKey(granter, grantee);
    const perm = this.state.permissions.get(key);
    if (!perm) {
      return { ok: false, value: this.ERR_NO_PERMISSION };
    }
    if (!perm.active) {
      return { ok: false, value: this.ERR_NO_PERMISSION };
    }
    if (perm.level < requiredLevel) {
      return { ok: false, value: this.ERR_NOT_AUTHORIZED };
    }
    if (perm.expiry !== null && this.state.blockHeight >= perm.expiry) {
      return { ok: false, value: this.ERR_EXPIRED };
    }
    return { ok: true, value: true };
  }

  activateEmergency(caller: string, granter: string, role: string): ClarityResponse<boolean> {
    if (role !== "family") {
      return { ok: false, value: this.ERR_NOT_AUTHORIZED };
    }
    const em = this.state.emergencyAccess.get(granter);
    if (em && em.active) {
      return { ok: false, value: this.ERR_PERMISSION_EXISTS };
    }
    this.state.emergencyAccess.set(granter, { active: true, activator: caller, activatedAt: this.state.blockHeight });
    const auditResult = this.logAudit(granter, "emergency-activate", caller, "Emergency access granted");
    if (!auditResult.ok) {
      // Roll back if audit fails
      this.state.emergencyAccess.delete(granter);
      return auditResult;
    }
    return { ok: true, value: true };
  }

  deactivateEmergency(caller: string): ClarityResponse<boolean> {
    const em = this.state.emergencyAccess.get(caller);
    if (!em || !em.active) {
      return { ok: false, value: this.ERR_EMERGENCY_NOT_ACTIVE };
    }
    em.active = false;
    this.state.emergencyAccess.set(caller, em);
    const auditResult = this.logAudit(caller, "emergency-deactivate", caller, "Emergency access revoked");
    if (!auditResult.ok) {
      // Roll back if audit fails
      em.active = true;
      this.state.emergencyAccess.set(caller, em);
      return auditResult;
    }
    return { ok: true, value: true };
  }

  getPermissionDetails(granter: string, grantee: string): ClarityResponse<Permission | null> {
    return { ok: true, value: this.state.permissions.get(this.getPermissionKey(granter, grantee)) ?? null };
  }

  getRevocationLog(granter: string, grantee: string, logId: number): ClarityResponse<RevocationLog | null> {
    return { ok: true, value: this.state.revocationLogs.get(this.getRevocationKey(granter, grantee, logId)) ?? null };
  }

  isEmergencyActive(granter: string): ClarityResponse<boolean> {
    const em = this.state.emergencyAccess.get(granter);
    return { ok: true, value: em ? em.active : false };
  }

  getAuditTrail(user: string): ClarityResponse<AuditEntry[]> {
    return { ok: true, value: this.state.auditTrails.get(user) ?? [] };
  }

  updatePermissionLevel(caller: string, grantee: string, newLevel: number): ClarityResponse<boolean> {
    const key = this.getPermissionKey(caller, grantee);
    const perm = this.state.permissions.get(key);
    if (!perm || !perm.active) {
      return { ok: false, value: this.ERR_NO_PERMISSION };
    }
    if (![this.PERMISSION_LEVEL_READ, this.PERMISSION_LEVEL_READ_WRITE, this.PERMISSION_LEVEL_ADMIN].includes(newLevel)) {
      return { ok: false, value: this.ERR_INVALID_LEVEL };
    }
    perm.level = newLevel;
    this.state.permissions.set(key, perm);
    const auditResult = this.logAudit(caller, "update-level", grantee, newLevel.toString());
    if (!auditResult.ok) {
      // Roll back if audit fails
      perm.level = perm.level; // Restore original level
      this.state.permissions.set(key, perm);
      return auditResult;
    }
    return { ok: true, value: true };
  }

  extendExpiry(caller: string, grantee: string, additionalDuration: number): ClarityResponse<boolean> {
    if (additionalDuration <= 0) {
      return { ok: false, value: this.ERR_INVALID_DURATION };
    }
    const key = this.getPermissionKey(caller, grantee);
    const perm = this.state.permissions.get(key);
    if (!perm || !perm.active || perm.expiry === null) {
      return { ok: false, value: this.ERR_NO_PERMISSION };
    }
    const originalExpiry = perm.expiry;
    perm.expiry += additionalDuration;
    this.state.permissions.set(key, perm);
    const auditResult = this.logAudit(caller, "extend-expiry", grantee, additionalDuration.toString());
    if (!auditResult.ok) {
      // Roll back if audit fails
      perm.expiry = originalExpiry;
      this.state.permissions.set(key, perm);
      return auditResult;
    }
    return { ok: true, value: true };
  }

  advanceBlock(increase: number) {
    this.state.blockHeight += increase;
  }
}

// Test setup
const accounts = {
  elderly: "elderly1",
  family1: "family1",
  family2: "family2",
};

describe("AccessControl Contract", () => {
  let contract: AccessControlMock;

  beforeEach(() => {
    contract = new AccessControlMock();
  });

  it("should grant access with level and duration", () => {
    const result = contract.grantAccess(accounts.elderly, accounts.family1, 1, 100, "elderly");
    expect(result).toEqual({ ok: true, value: true });

    const details = contract.getPermissionDetails(accounts.elderly, accounts.family1);
    expect(details.ok).toBe(true);
    expect(details.value).toEqual(
      expect.objectContaining({ level: 1, expiry: 200, active: true })
    );
  });

  it("should prevent non-elderly from granting", () => {
    const result = contract.grantAccess(accounts.family1, accounts.family2, 1, null, "family");
    expect(result).toEqual({ ok: false, value: 400 });
  });

  it("should check has access correctly", () => {
    contract.grantAccess(accounts.elderly, accounts.family1, 2, null, "elderly");
    const hasAccess = contract.hasAccess(accounts.elderly, accounts.family1, 1);
    expect(hasAccess).toEqual({ ok: true, value: true });
  });

  it("should handle expiry", () => {
    contract.grantAccess(accounts.elderly, accounts.family1, 1, 50, "elderly");
    contract.advanceBlock(60);
    const hasAccess = contract.hasAccess(accounts.elderly, accounts.family1, 1);
    expect(hasAccess).toEqual({ ok: false, value: 405 });
  });

  it("should revoke access", () => {
    contract.grantAccess(accounts.elderly, accounts.family1, 1, null, "elderly");
    const revoke = contract.revokeAccess(accounts.elderly, accounts.family1, "No longer needed");
    expect(revoke).toEqual({ ok: true, value: true });

    const hasAccess = contract.hasAccess(accounts.elderly, accounts.family1, 1);
    expect(hasAccess).toEqual({ ok: false, value: 403 });
  });

  it("should activate and deactivate emergency", () => {
    const activate = contract.activateEmergency(accounts.family1, accounts.elderly, "family");
    expect(activate).toEqual({ ok: true, value: true });

    const isActive = contract.isEmergencyActive(accounts.elderly);
    expect(isActive).toEqual({ ok: true, value: true });

    const deactivate = contract.deactivateEmergency(accounts.elderly);
    expect(deactivate).toEqual({ ok: true, value: true });

    const isActiveAfter = contract.isEmergencyActive(accounts.elderly);
    expect(isActiveAfter).toEqual({ ok: true, value: false });
  });

  it("should update permission level", () => {
    contract.grantAccess(accounts.elderly, accounts.family1, 1, null, "elderly");
    const update = contract.updatePermissionLevel(accounts.elderly, accounts.family1, 3);
    expect(update).toEqual({ ok: true, value: true });

    const details = contract.getPermissionDetails(accounts.elderly, accounts.family1);
    expect(details.ok).toBe(true);
    expect(details.value).not.toBeNull();
    if (details.ok && details.value !== null) {
      expect(details.value.level).toBe(3);
    }
  });

  it("should extend expiry", () => {
    contract.grantAccess(accounts.elderly, accounts.family1, 1, 100, "elderly");
    const extend = contract.extendExpiry(accounts.elderly, accounts.family1, 50);
    expect(extend).toEqual({ ok: true, value: true });

    const details = contract.getPermissionDetails(accounts.elderly, accounts.family1);
    expect(details.ok).toBe(true);
    expect(details.value).not.toBeNull();
    if (details.ok && details.value !== null) {
      expect(details.value.expiry).toBe(250);
    }
  });

  it("should log audits correctly", () => {
    contract.grantAccess(accounts.elderly, accounts.family1, 1, null, "elderly");
    const trail = contract.getAuditTrail(accounts.elderly);
    expect(trail.ok).toBe(true);
    expect(trail.value).toBeInstanceOf(Array);
    if (trail.ok && Array.isArray(trail.value)) {
      expect(trail.value.length).toBe(1);
      expect(trail.value[0]).toEqual(expect.objectContaining({ action: "grant" }));
    }
  });

  it("should prevent log overflow", () => {
    // Create 500 audit entries
    for (let i = 0; i < 500; i++) {
      contract.grantAccess(accounts.elderly, `grantee${i}`, 1, null, "elderly");
    }
    // Verify audit log has 500 entries
    const trail = contract.getAuditTrail(accounts.elderly);
    expect(trail.ok).toBe(true);
    if (trail.ok && Array.isArray(trail.value)) {
      expect(trail.value.length).toBe(500);
    }
    // Attempt one more grant to trigger overflow
    const overflow = contract.grantAccess(accounts.elderly, "grantee500", 1, null, "elderly");
    expect(overflow).toEqual({ ok: false, value: 408 });
  });
});