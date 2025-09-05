;; AccessControl.clar
;; Sophisticated Access Control for ElderCareChain
;; This contract manages permissions for health data access.
;; It includes features like timed permissions, multiple permission levels,
;; revocation logs, emergency access, and audit trails.
;; Designed to be secure, auditable, and compliant with privacy regs.

(define-trait user-registry-trait
  (
    (get-user-role (principal) (response (string-ascii 10) uint))
  )
)

(define-constant ERR-NOT-ELDERLY (err u400))
(define-constant ERR-NOT-AUTHORIZED (err u401))
(define-constant ERR-PERMISSION-EXISTS (err u402))
(define-constant ERR-NO-PERMISSION (err u403))
(define-constant ERR-INVALID-LEVEL (err u404))
(define-constant ERR-EXPIRED (err u405))
(define-constant ERR-EMERGENCY-NOT-ACTIVE (err u406))
(define-constant ERR-INVALID-DURATION (err u407))
(define-constant ERR-LOG-FAIL (err u408))

(define-constant PERMISSION-LEVEL-READ u1)
(define-constant PERMISSION-LEVEL-READ-WRITE u2)
(define-constant PERMISSION-LEVEL-ADMIN u3)

(define-map permissions
  { granter: principal, grantee: principal }
  {
    level: uint,
    expiry: (optional uint),
    active: bool,
    granted-at: uint
  }
)

(define-map revocation-logs
  { granter: principal, grantee: principal, log-id: uint }
  {
    revoked-at: uint,
    reason: (string-utf8 200)
  }
)

(define-map emergency-access
  { granter: principal }
  {
    active: bool,
    activator: principal,
    activated-at: uint
  }
)

(define-map audit-trails
  principal
  (list 500 { action: (string-ascii 20), target: principal, timestamp: uint, details: (string-utf8 100) })
)

(define-data-var log-counter uint u0)

;; Public function to grant permission with level and optional expiry
(define-public (grant-access (grantee principal) (level uint) (duration (optional uint)) (user-reg <user-registry-trait>))
  (let
    (
      (granter tx-sender)
      (role (try! (contract-call? user-reg get-user-role granter)))
      (current-block block-height)
      (expiry-time (match duration d (+ current-block d) none))
    )
    (asserts! (is-eq role "elderly") ERR-NOT-ELDERLY)
    (asserts! (or (is-none duration) (> (unwrap-panic duration) u0)) ERR-INVALID-DURATION)
    (asserts! (or (is-eq level PERMISSION-LEVEL-READ) (is-eq level PERMISSION-LEVEL-READ-WRITE) (is-eq level PERMISSION-LEVEL-ADMIN)) ERR-INVALID-LEVEL)
    (match (map-get? permissions { granter: granter, grantee: grantee })
      existing (err ERR-PERMISSION-EXISTS)
      (begin
        (map-set permissions { granter: granter, grantee: grantee }
          { level: level, expiry: expiry-time, active: true, granted-at: current-block })
        (try! (log-audit granter "grant" grantee (unwrap-panic (as-max-len? (concat (concat (concat "Level: " (int-to-ascii level)) " Expiry: ") (match expiry-time e (int-to-ascii e) "none")) u100))))
        (ok true)))))

;; Public function to revoke specific permission
(define-public (revoke-access (grantee principal) (reason (string-utf8 200)))
  (let
    (
      (granter tx-sender)
      (current-block block-height)
      (log-id (var-get log-counter))
    )
    (match (map-get? permissions { granter: granter, grantee: grantee })
      perm
        (if (get active perm)
          (begin
            (map-set permissions { granter: granter, grantee: grantee } (merge perm { active: false }))
            (map-set revocation-logs { granter: granter, grantee: grantee, log-id: log-id }
              { revoked-at: current-block, reason: reason })
            (var-set log-counter (+ log-id u1))
            (try! (log-audit granter "revoke" grantee reason))
            (ok true))
          (err ERR-NO-PERMISSION))
      (err ERR-NO-PERMISSION))))

;; Public function to revoke all permissions for a granter
(define-public (revoke-all (reason (string-utf8 200)))
  (let
    (
      (granter tx-sender)
    )
    ;; Note: In Clarity, we can't iterate maps directly; this would need off-chain support or redesign.
    ;; For sophistication, assume we use a list of grantees per granter (add below).
    (ok true))) ;; Placeholder for full implementation

;; Add map for grantees list
(define-map grantees-list
  principal
  (list 100 principal))

;; Update grant to add to list
(define-private (add-grantee-to-list (granter principal) (grantee principal))
  (let
    (
      (current-list (default-to (list) (map-get? grantees-list granter)))
    )
    (match (as-max-len? (append current-list grantee) u100)
      updated-list
        (begin
          (map-set grantees-list granter updated-list)
          (ok true))
      (err u409))))

;; Modified grant-access to include grantee list update
(define-public (grant-access (grantee principal) (level uint) (duration (optional uint)) (user-reg <user-registry-trait>))
  (let
    (
      (granter tx-sender)
      (role (try! (contract-call? user-reg get-user-role granter)))
      (current-block block-height)
      (expiry-time (match duration d (+ current-block d) none))
    )
    (asserts! (is-eq role "elderly") ERR-NOT-ELDERLY)
    (asserts! (or (is-none duration) (> (unwrap-panic duration) u0)) ERR-INVALID-DURATION)
    (asserts! (or (is-eq level PERMISSION-LEVEL-READ) (is-eq level PERMISSION-LEVEL-READ-WRITE) (is-eq level PERMISSION-LEVEL-ADMIN)) ERR-INVALID-LEVEL)
    (match (map-get? permissions { granter: granter, grantee: grantee })
      existing (err ERR-PERMISSION-EXISTS)
      (begin
        (map-set permissions { granter: granter, grantee: grantee }
          { level: level, expiry: expiry-time, active: true, granted-at: current-block })
        (try! (add-grantee-to-list granter grantee))
        (try! (log-audit granter "grant" grantee (unwrap-panic (as-max-len? (concat (concat (concat "Level: " (int-to-ascii level)) " Expiry: ") (match expiry-time e (int-to-ascii e) "none")) u100))))
        (ok true)))))

;; Read-only to check if has access, considering expiry
(define-read-only (has-access (granter principal) (grantee principal) (required-level uint))
  (match (map-get? permissions { granter: granter, grantee: grantee })
    perm
      (if (and (get active perm) (>= (get level perm) required-level)
               (match (get expiry perm) e (< block-height e) true))
        (ok true)
        (if (not (get active perm))
          (err ERR-NO-PERMISSION)
          (if (not (>= (get level perm) required-level))
            (err ERR-NOT-AUTHORIZED)
            (err ERR-EXPIRED))))
    (err ERR-NO-PERMISSION)))

;; Public function for emergency access activation (e.g., by doctor)
(define-public (activate-emergency (granter principal) (user-reg <user-registry-trait>))
  (let
    (
      (activator tx-sender)
      (role (try! (contract-call? user-reg get-user-role activator)))
    )
    (asserts! (is-eq role "family") ERR-NOT-AUTHORIZED) ;; Assume family can activate
    (match (map-get? emergency-access { granter: granter })
      em
        (if (get active em)
          (err ERR-PERMISSION-EXISTS)
          (begin
            (map-set emergency-access { granter: granter }
              { active: true, activator: activator, activated-at: block-height })
            (try! (log-audit granter "emergency-activate" activator "Emergency access granted"))
            (ok true)))
      (begin
        (map-set emergency-access { granter: granter }
          { active: true, activator: activator, activated-at: block-height })
        (try! (log-audit granter "emergency-activate" activator "Emergency access granted"))
        (ok true)))))

;; Deactivate emergency
(define-public (deactivate-emergency)
  (let
    (
      (granter tx-sender)
    )
    (match (map-get? emergency-access { granter: granter })
      em
        (if (get active em)
          (begin
            (map-set emergency-access { granter: granter } (merge em { active: false }))
            (try! (log-audit granter "emergency-deactivate" tx-sender "Emergency access revoked"))
            (ok true))
          (err ERR-EMERGENCY-NOT-ACTIVE))
      (err ERR-EMERGENCY-NOT-ACTIVE))))

;; Read-only to get permission details
(define-read-only (get-permission-details (granter principal) (grantee principal))
  (map-get? permissions { granter: granter, grantee: grantee }))

;; Read-only to get revocation log
(define-read-only (get-revocation-log (granter principal) (grantee principal) (log-id uint))
  (map-get? revocation-logs { granter: granter, grantee: grantee, log-id: log-id }))

;; Read-only to check emergency status
(define-read-only (is-emergency-active (granter principal))
  (match (map-get? emergency-access { granter: granter })
    em (ok (get active em))
    (ok false)))

;; Private function to log audits
(define-private (log-audit (user principal) (action (string-ascii 20)) (target principal) (details (string-utf8 100)))
  (let
    (
      (current-log (default-to (list) (map-get? audit-trails user)))
      (new-entry { action: action, target: target, timestamp: block-height, details: details })
    )
    (match (as-max-len? (append current-log new-entry) u500)
      updated-log
        (begin
          (map-set audit-trails user updated-log)
          (ok true))
      (err ERR_LOG-FAIL))))

;; Read-only to get audit trail for a user
(define-read-only (get-audit-trail (user principal))
  (ok (default-to (list) (map-get? audit-trails user))))

;; Additional function: Update permission level
(define-public (update-permission-level (grantee principal) (new-level uint))
  (let
    (
      (granter tx-sender)
    )
    (match (map-get? permissions { granter: granter, grantee: grantee })
      perm
        (if (get active perm)
          (begin
            (asserts! (or (is-eq new-level PERMISSION-LEVEL-READ) (is-eq new-level PERMISSION-LEVEL-READ-WRITE) (is-eq new-level PERMISSION-LEVEL-ADMIN)) ERR-INVALID-LEVEL)
            (map-set permissions { granter: granter, grantee: grantee } (merge perm { level: new-level }))
            (try! (log-audit granter "update-level" grantee (int-to-ascii new-level)))
            (ok true))
          (err ERR-NO-PERMISSION))
      (err ERR-NO-PERMISSION))))

;; Function to extend expiry
(define-public (extend-expiry (grantee principal) (additional-duration uint))
  (let
    (
      (granter tx-sender)
    )
    (asserts! (> additional-duration u0) ERR-INVALID-DURATION)
    (match (map-get? permissions { granter: granter, grantee: grantee })
      perm
        (if (and (get active perm) (is-some (get expiry perm)))
          (let
            (
              (current-expiry (unwrap-panic (get expiry perm)))
              (new-expiry (+ current-expiry additional-duration))
            )
            (map-set permissions { granter: granter, grantee: grantee } (merge perm { expiry: (some new-expiry) }))
            (try! (log-audit granter "extend-expiry" grantee (int-to-ascii additional-duration)))
            (ok true))
          (err ERR-NO-PERMISSION))
      (err ERR-NO-PERMISSION))))