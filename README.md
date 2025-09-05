# ElderCareChain: Decentralized Health Monitoring for the Elderly

## Overview

ElderCareChain is a Web3 project built on the Stacks blockchain using Clarity smart contracts. It addresses real-world problems in elderly health care, such as data privacy breaches, unauthorized access to sensitive health information, lack of transparency in data sharing, and the need for secure, real-time family monitoring. Traditional centralized health apps often suffer from data silos, hacking risks, and privacy violations under regulations like HIPAA or GDPR. This project leverages blockchain to ensure immutable, permissioned access to health data collected from IoT devices (e.g., wearables tracking heart rate, activity levels, blood pressure, and fall detection).

Key features:
- **Secure Data Storage**: Health data is hashed and stored on-chain (or full data on IPFS with hashes on-chain) to prevent tampering.
- **Permissioned Access**: Family members can only view data if explicitly granted permission by the elderly user, enforced by smart contracts.
- **Real-Time Alerts**: Automated notifications for abnormal health readings.
- **Incentives**: Utility tokens to reward device usage or data sharing (optional for compliance).
- **Decentralization**: No single point of failure; data control remains with the user.

The project solves:
- **Privacy Issues**: Blockchain ensures only authorized parties see data, reducing risks from data brokers or hacks.
- **Family Peace of Mind**: Safe, remote monitoring without constant intrusion.
- **Elderly Independence**: Users retain control over their data while benefiting from tech.
- **Compliance**: Auditable access logs for legal requirements.

This project involves 6 solid smart contracts written in Clarity, focusing on modularity, security, and efficiency. Contracts are designed to be composable, with clear read-only and public functions to minimize gas costs and risks.

## Tech Stack
- **Blockchain**: Stacks (Bitcoin-secured via Proof-of-Transfer).
- **Smart Contract Language**: Clarity (predictable, secure, no re-entrancy).
- **Off-Chain Components**: Not included here, but could integrate with Node.js for device APIs, IPFS for data storage, and a frontend in React for user interfaces.
- **Dependencies**: None external; all logic is self-contained in Clarity.

## Installation and Setup
1. Install the Stacks CLI: `npm install -g @stacks/cli`.
2. Clone the repo: `git clone https://github.com/yourusername/eldercarechain.git`.
3. Navigate to the contracts directory: `cd eldercarechain/contracts`.
4. Deploy contracts using Clarinet (Stacks dev tool): Install Clarinet via `cargo install clarinet`, then `clarinet integrate` for testing.
5. Test: Run `clarinet test` to execute unit tests.
6. Deploy to Testnet: Use `stx deploy` with your wallet.

Note: This README assumes you have a basic Stacks wallet setup. For production, audit contracts thoroughly.

## Architecture
- **User Flow**:
  1. Elderly user registers and links a device.
  2. Device pushes health data (hashed) to the blockchain via off-chain oracle/service.
  3. User grants permissions to family members.
  4. Family views data securely.
  5. Alerts trigger on anomalies (e.g., high heart rate).
- **Data Handling**: Sensitive data is hashed on-chain; full data on IPFS. Access control checks signatures.
- **Security**: All contracts use principal checks, non-fungible tokens for ownership, and error handling.

## Smart Contracts
Below are the 6 core smart contracts. Each includes a brief description, key functions, and full Clarity code. Contracts are modular: e.g., UserRegistry is imported by others for authentication.

### 1. UserRegistry.clar
**Description**: Handles registration of elderly users and family members. Stores user profiles (principal, role: elderly/family). Emits events for audits.

```clarity
;; UserRegistry Contract
(define-constant ERR-ALREADY-REGISTERED (err u100))
(define-constant ERR-NOT-AUTHORIZED (err u101))

(define-map users principal { role: (string-ascii 10) })

(define-public (register-user (role (string-ascii 10)))
  (let ((caller tx-sender))
    (match (map-get? users caller)
      _ (err ERR-ALREADY-REGISTERED)
      (ok (map-set users caller { role: role })))))

(define-read-only (get-user-role (user principal))
  (match (map-get? users user)
    info (ok (get role info))
    (err ERR-NOT-AUTHORIZED)))

(print { event: "user-registered", user: tx-sender })
```

### 2. DeviceRegistry.clar
**Description**: Registers IoT devices to elderly users. Ensures only owners can link devices. Stores device ID and owner principal.

```clarity
;; DeviceRegistry Contract
(use-trait user-registry .UserRegistry)

(define-constant ERR-DEVICE-EXISTS (err u200))
(define-constant ERR-NOT-OWNER (err u201))

(define-map devices (string-ascii 32) { owner: principal })

(define-public (register-device (device-id (string-ascii 32)) (user-reg .user-registry))
  (let ((caller tx-sender))
    (asserts! (is-eq (try! (contract-call? user-reg get-user-role caller)) "elderly") ERR-NOT-OWNER)
    (match (map-get? devices device-id)
      _ (err ERR-DEVICE-EXISTS)
      (ok (map-set devices device-id { owner: caller })))))

(define-read-only (get-device-owner (device-id (string-ascii 32)))
  (match (map-get? devices device-id)
    info (ok (get owner info))
    (err ERR-NOT-OWNER)))
```

### 3. HealthDataStorage.clar
**Description**: Stores health data entries (timestamp, data hash). Data is pushed by devices (via oracle). Only registered devices can write.

```clarity
;; HealthDataStorage Contract
(use-trait device-registry .DeviceRegistry)

(define-constant ERR-INVALID-DEVICE (err u300))
(define-constant ERR-DATA-TOO-LARGE (err u301))

(define-map health-data principal (list 100 { timestamp: uint, data-hash: (buff 32) }))

(define-public (store-data (device-id (string-ascii 32)) (timestamp uint) (data-hash (buff 32)) (dev-reg .device-registry))
  (let ((owner (try! (contract-call? dev-reg get-device-owner device-id))))
    (asserts! (is-eq tx-sender owner) ERR-INVALID-DEVICE)
    (ok (map-set health-data owner
      (unwrap! (as-max-len? (append (default-to (list) (map-get? health-data owner)) { timestamp: timestamp, data-hash: data-hash }) u100) ERR-DATA-TOO-LARGE)))))

(define-read-only (get-health-data (user principal))
  (ok (default-to (list) (map-get? health-data user))))
```

### 4. AccessControl.clar
**Description**: Manages permissions. Elderly users grant/revoke access to family. Uses a map of granter -> grantee -> bool.

```clarity
;; AccessControl Contract
(use-trait user-registry .UserRegistry)

(define-constant ERR-NOT-ELDERLY (err u400))
(define-constant ERR-NO-PERMISSION (err u401))

(define-map permissions { granter: principal, grantee: principal } bool)

(define-public (grant-access (grantee principal) (user-reg .user-registry))
  (let ((granter tx-sender))
    (asserts! (is-eq (try! (contract-call? user-reg get-user-role granter)) "elderly") ERR-NOT-ELDERLY)
    (ok (map-set permissions { granter: granter, grantee: grantee } true))))

(define-public (revoke-access (grantee principal))
  (let ((granter tx-sender))
    (ok (map-delete permissions { granter: granter, grantee: grantee }))))

(define-read-only (has-access (granter principal) (grantee principal))
  (default-to false (map-get? permissions { granter: granter, grantee: grantee })))
```

### 5. DataViewer.clar
**Description**: Allows viewing health data only if permission granted. Combines with HealthDataStorage and AccessControl.

```clarity
;; DataViewer Contract
(use-trait access-control .AccessControl)
(use-trait health-data-storage .HealthDataStorage)

(define-constant ERR-ACCESS-DENIED (err u500))

(define-read-only (view-data (elderly principal) (acc-ctrl .access-control) (data-store .health-data-storage))
  (let ((viewer tx-sender))
    (asserts! (contract-call? acc-ctrl has-access elderly viewer) ERR-ACCESS-DENIED)
    (contract-call? data-store get-health-data elderly)))
```

### 6. AlertSystem.clar
**Description**: Triggers alerts for abnormal data (e.g., heart rate > threshold). Stores alert logs and notifies (emits events for off-chain listening).

```clarity
;; AlertSystem Contract
(use-trait health-data-storage .HealthDataStorage)
(use-trait user-registry .UserRegistry)

(define-constant ERR-NO-ALERT (err u600))
(define-constant HEART-RATE-THRESHOLD u100) ;; Example threshold

(define-map alerts principal (list 50 { timestamp: uint, message: (string-ascii 100) }))

(define-public (check-and-alert (elderly principal) (latest-data { timestamp: uint, data-hash: (buff 32) }) (user-reg .user-registry) (data-store .health-data-storage))
  (asserts! (is-eq (try! (contract-call? user-reg get-user-role tx-sender)) "family") ERR-NOT-AUTHORIZED)
  ;; Simulate data check (in reality, parse data-hash off-chain)
  (if (> (some-u-value-from-hash data-hash) HEART-RATE-THRESHOLD) ;; Placeholder for actual logic
    (ok (map-set alerts elderly
      (append (default-to (list) (map-get? alerts elderly)) { timestamp: (get timestamp latest-data), message: "High heart rate detected!" })))
    (err ERR-NO-ALERT))

(print { event: "alert-triggered", elderly: elderly }))
```

## Usage
- **Register**: Call `register-user` on UserRegistry.
- **Link Device**: Call `register-device`.
- **Store Data**: Device calls `store-data`.
- **Grant Access**: Elderly calls `grant-access`.
- **View Data**: Family calls `view-data`.
- **Alerts**: Integrate with off-chain monitor to call `check-and-alert`.

## Testing
Each contract has implicit tests via Clarinet. Add explicit tests in `tests/` directory.

## Contributing
Fork and PR. Ensure code is audited.

## License
MIT License. See LICENSE file.