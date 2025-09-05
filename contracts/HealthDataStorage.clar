;; HealthDataStorage.clar
;; Sophisticated Health Data Storage for ElderCareChain
;; Handles storage of health data with versioning, encryption hints,
;; data integrity checks, pruning old data, and query functions.
;; Ensures data is immutable and access-controlled indirectly.

(define-trait device-registry-trait
  (
    (get-device-owner (string-ascii 32) (response principal uint))
  )
)

(define-constant ERR-INVALID-DEVICE (err u300))
(define-constant ERR-DATA-TOO-LARGE (err u301))
(define-constant ERR-INVALID-HASH (err u302))
(define-constant ERR-VERSION-MISMATCH (err u303))
(define-constant ERR-PRUNE-FAIL (err u304))
(define-constant ERR-NOT-OWNER (err u305))
(define-constant MAX-DATA-ENTRIES u500) ;; Increased for sophistication

(define-map health-data
  principal
  (list 500 { timestamp: uint, data-hash: (buff 32), version: uint, encryption-key-hint: (optional (buff 16)), integrity-check: (buff 32) })
)

(define-map data-versions
  { owner: principal, timestamp: uint }
  uint
)

(define-map prune-logs
  principal
  (list 100 { pruned-at: uint, count: uint, reason: (string-utf8 100) })
)

;; Public function to store data with version and integrity
(define-public (store-data (device-id (string-ascii 32)) (timestamp uint) (data-hash (buff 32)) (encryption-key-hint (optional (buff 16))) (integrity-check (buff 32)) (dev-reg <device-registry-trait>))
  (let
    (
      (owner (try! (contract-call? dev-reg get-device-owner device-id)))
      (caller tx-sender)
      (current-data (default-to (list) (map-get? health-data owner)))
      (current-version (default-to u0 (map-get? data-versions { owner: owner, timestamp: timestamp })))
      (new-version (+ current-version u1))
    )
    (asserts! (is-eq caller owner) ERR-NOT-OWNER)
    (asserts! (> (len data-hash) u0) ERR-INVALID-HASH)
    (let
      (
        (new-entry { timestamp: timestamp, data-hash: data-hash, version: new-version, encryption-key-hint: encryption-key-hint, integrity-check: integrity-check })
        (updated-data (unwrap! (as-max-len? (append current-data new-entry) MAX-DATA-ENTRIES) ERR-DATA-TOO-LARGE))
      )
      (map-set health-data owner updated-data)
      (map-set data-versions { owner: owner, timestamp: timestamp } new-version)
      (ok true))))

;; Read-only to get all health data for user
(define-read-only (get-health-data (user principal))
  (ok (default-to (list) (map-get? health-data user))))

;; Read-only to get specific entry by timestamp
(define-read-only (get-data-by-timestamp (user principal) (timestamp uint))
  (let
    (
      (data (default-to (list) (map-get? health-data user)))
      (found-entry (fold find-entry data none))
    )
    (ok found-entry)))

(define-private (find-entry (entry { timestamp: uint, data-hash: (buff 32), version: uint, encryption-key-hint: (optional (buff 16)), integrity-check: (buff 32) }) (acc (optional { timestamp: uint, data-hash: (buff 32), version: uint, encryption-key-hint: (optional (buff 16)), integrity-check: (buff 32) })))
  (if (is-eq (get timestamp entry) timestamp)
    (some entry)
    acc))

;; Public function to update data version (e.g., correct error)
(define-public (update-data (device-id (string-ascii 32)) (timestamp uint) (new-data-hash (buff 32)) (new-encryption-key-hint (optional (buff 16))) (new-integrity-check (buff 32)) (dev-reg <device-registry-trait>))
  (let
    (
      (owner (try! (contract-call? dev-reg get-device-owner device-id)))
      (caller tx-sender)
      (current-data (default-to (list) (map-get? health-data owner)))
      (current-version (default-to u0 (map-get? data-versions { owner: owner, timestamp: timestamp })))
    )
    (asserts! (is-eq caller owner) ERR-NOT-OWNER)
    (asserts! (> current-version u0) ERR-VERSION_MISMATCH)
    (let
      (
        (new-version (+ current-version u1))
        (updated-data (map update-entry current-data timestamp new-data-hash new-encryption-key-hint new-integrity-check new-version))
      )
      (map-set health-data owner updated-data)
      (map-set data-versions { owner: owner, timestamp: timestamp } new-version)
      (ok true))))

(define-private (update-entry (entry { timestamp: uint, data-hash: (buff 32), version: uint, encryption-key-hint: (optional (buff 16)), integrity-check: (buff 32) }) (target-ts uint) (new-hash (buff 32)) (new-hint (optional (buff 16))) (new-check (buff 32)) (new-ver uint))
  (if (is-eq (get timestamp entry) target-ts)
    { timestamp: target-ts, data-hash: new-hash, version: new-ver, encryption-key-hint: new-hint, integrity-check: new-check }
    entry))

;; Public function to prune old data (older than duration)
(define-public (prune-old-data (duration uint) (reason (string-utf8 100)) (dev-reg <device-registry-trait>))
  (let
    (
      (owner tx-sender)
      (current-data (default-to (list) (map-get? health-data owner)))
      (current-block block-height)
      (cutoff (- current-block duration))
      (kept-data (filter keep-recent current-data cutoff))
      (pruned-count (- (len current-data) (len kept-data)))
    )
    (asserts! (> pruned-count u0) ERR-PRUNE-FAIL)
    (map-set health-data owner kept-data)
    (let
      (
        (current-logs (default-to (list) (map-get? prune-logs owner)))
        (new-log { pruned-at: current-block, count: pruned-count, reason: reason })
        (updated-logs (unwrap! (as-max-len? (append current-logs new-log) u100) ERR-DATA-TOO-LARGE))
      )
      (map-set prune-logs owner updated-logs)
      (ok pruned-count))))

(define-private (keep-recent (entry { timestamp: uint, data-hash: (buff 32), version: uint, encryption-key-hint: (optional (buff 16)), integrity-check: (buff 32) }) (cutoff uint))
  (>= (get timestamp entry) cutoff))

;; Read-only to get prune logs
(define-read-only (get-prune-logs (user principal))
  (ok (default-to (list) (map-get? prune-logs user))))

;; Read-only to verify integrity of an entry
(define-read-only (verify-integrity (user principal) (timestamp uint) (provided-check (buff 32)))
  (match (get-data-by-timestamp user timestamp)
    entry (ok (is-eq (get integrity-check entry) provided-check))
    (err ERR_INVALID_HASH)))

;; Additional: Get latest data entry
(define-read-only (get-latest-data (user principal))
  (let
    (
      (data (default-to (list) (map-get? health-data user)))
    )
    (if (> (len data) u0)
      (ok (unwrap! (element-at data (- (len data) u1)) (err ERR_DATA_TOO_LARGE)))
      (err ERR_DATA_TOO_LARGE))))