;; echelon-archive-system


;; User saved items tracking
(define-map saved-items-ledger
  { owner-address: principal, entry-id: uint }
  {
    saved-at-block: uint,
    updated-at-block: uint
  }
)

;; Main storage for vault entries
(define-map vault-entries
  { entry-id: uint }
  {
    entry-title: (string-ascii 64),
    owner-address: principal,
    value-rating: uint,
    created-at-block: uint,
    location-tag: (string-ascii 32),
    extra-info: (string-ascii 128),
    label-set: (list 10 (string-ascii 32))
  }
)

;; Error code definitions
(define-constant ERR_NOT_FOUND (err u401))
(define-constant ERR_ALREADY_EXISTS (err u402))
(define-constant ERR_TEXT_CHECK_FAIL (err u403))
(define-constant ERR_NUMBER_CHECK_FAIL (err u404))
(define-constant ERR_NO_PERMISSION (err u405))
(define-constant ERR_BAD_INPUT (err u406))
(define-constant ERR_DISABLED_OP (err u407))
(define-constant ERR_BLOCKED_ACCESS (err u408))
(define-constant ERR_AUTH_NEEDED (err u409))
(define-constant ERR_PRINCIPAL_BAD (err u410))
(define-constant ERR_ITEM_EXISTS (err u411))
(define-constant ERR_NO_ITEMS (err u412))

;; Contract deployer authority
(define-constant CONTRACT_AUTHORITY tx-sender)

;; Counter for entry identifiers
(define-data-var entry-id-counter uint u0)

;; Permission tracking for entries
(define-map permission-ledger
  { entry-id: uint, permitted-address: principal }
  { 
    has-access: bool,
    granter-address: principal,
    granted-at-block: uint
  }
)

;; Delete vault entry
(define-public (delete-vault-entry (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (check-entry-exists entry-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get owner-address entry-data) tx-sender) ERR_NO_PERMISSION)

    (map-delete vault-entries { entry-id: entry-id })
    (ok true)
  )
)

;; Grant access permission to address
(define-public (grant-access (entry-id uint) (recipient-address principal))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (check-entry-exists entry-id) ERR_NOT_FOUND)
    (asserts! (check-is-owner entry-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (not (is-eq recipient-address tx-sender)) ERR_AUTH_NEEDED)

    (map-set permission-ledger
      { entry-id: entry-id, permitted-address: recipient-address }
      { 
        has-access: true,
        granter-address: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Revoke access permission from address
(define-public (revoke-access (entry-id uint) (target-address principal))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_NOT_FOUND))
      (perm-data (unwrap! (map-get? permission-ledger { entry-id: entry-id, permitted-address: target-address }) ERR_NO_PERMISSION))
    )
    (asserts! (check-entry-exists entry-id) ERR_NOT_FOUND)
    (asserts! (check-is-owner entry-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (not (is-eq target-address tx-sender)) ERR_AUTH_NEEDED)

    (map-delete permission-ledger { entry-id: entry-id, permitted-address: target-address })
    (if (check-is-saved entry-id target-address)
      (map-delete saved-items-ledger { owner-address: target-address, entry-id: entry-id })
      true
    )
    (ok true)
  )
)

;; Query permission status for address
(define-read-only (get-permission-status (entry-id uint) (check-address principal))
  (ok (check-has-permission entry-id check-address))
)

;; Transfer ownership to new address
(define-public (transfer-ownership (entry-id uint) (new-owner principal))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (check-entry-exists entry-id) ERR_NOT_FOUND)
    (asserts! (check-is-owner entry-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_AUTH_NEEDED)
    (asserts! (check-principal-valid new-owner) ERR_PRINCIPAL_BAD)

    (map-set vault-entries
      { entry-id: entry-id }
      (merge entry-data { owner-address: new-owner })
    )

    (map-set permission-ledger
      { entry-id: entry-id, permitted-address: new-owner }
      {
        has-access: true,
        granter-address: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Save entry to user's collection
(define-public (save-entry (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (check-entry-exists entry-id) ERR_NOT_FOUND)
    (asserts! (check-has-permission entry-id tx-sender) ERR_BLOCKED_ACCESS)
    (asserts! (not (check-is-saved entry-id tx-sender)) ERR_ITEM_EXISTS)

    (map-insert saved-items-ledger
      { owner-address: tx-sender, entry-id: entry-id }
      {
        saved-at-block: block-height,
        updated-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Remove entry from user's collection
(define-public (unsave-entry (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (check-entry-exists entry-id) ERR_NOT_FOUND)
    (asserts! (check-is-saved entry-id tx-sender) ERR_NO_ITEMS)

    (map-delete saved-items-ledger { owner-address: tx-sender, entry-id: entry-id })
    (ok true)
  )
)

;; Query saved status for entry
(define-read-only (get-saved-status (entry-id uint))
  (ok (check-is-saved entry-id tx-sender))
)

;; Execute operation with verification
(define-public (execute-with-verification (entry-id uint) (verify-code uint) (op-name (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_NOT_FOUND))
      (perm-data (unwrap! (map-get? permission-ledger { entry-id: entry-id, permitted-address: tx-sender }) ERR_BLOCKED_ACCESS))
      (hash-result (+ entry-id block-height (get value-rating entry-data)))
    )
    (asserts! (check-entry-exists entry-id) ERR_NOT_FOUND)
    (asserts! (check-has-permission entry-id tx-sender) ERR_BLOCKED_ACCESS)
    (asserts! (> (len op-name) u0) ERR_TEXT_CHECK_FAIL)
    (asserts! (< (len op-name) u33) ERR_TEXT_CHECK_FAIL)
    (asserts! (> verify-code u0) ERR_AUTH_NEEDED)

    (asserts! (is-eq (mod hash-result u1000) (mod verify-code u1000)) ERR_AUTH_NEEDED)

    (map-set permission-ledger
      { entry-id: entry-id, permitted-address: tx-sender }
      (merge perm-data { granted-at-block: block-height })
    )

    (ok hash-result)
  )
)

;; Log activity for entry
(define-public (log-entry-activity (entry-id uint) (activity-type (string-ascii 32)) (activity-note (string-ascii 96)))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (check-entry-exists entry-id) ERR_NOT_FOUND)
    (asserts! (check-has-permission entry-id tx-sender) ERR_BLOCKED_ACCESS)
    (asserts! (> (len activity-type) u0) ERR_TEXT_CHECK_FAIL)
    (asserts! (< (len activity-type) u33) ERR_TEXT_CHECK_FAIL)
    (asserts! (> (len activity-note) u0) ERR_TEXT_CHECK_FAIL)
    (asserts! (< (len activity-note) u97) ERR_TEXT_CHECK_FAIL)

    (map-set permission-ledger
      { entry-id: entry-id, permitted-address: tx-sender }
      { 
        has-access: true,
        granter-address: tx-sender,
        granted-at-block: block-height
      }
    )

    (ok block-height)
  )
)

;; Validate entry integrity
(define-public (validate-entry-integrity (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_NOT_FOUND))
      (owner-perm (map-get? permission-ledger { entry-id: entry-id, permitted-address: (get owner-address entry-data) }))
    )
    (asserts! (check-entry-exists entry-id) ERR_NOT_FOUND)
    (asserts! (check-is-owner entry-id tx-sender) ERR_NO_PERMISSION)

    (asserts! (is-some owner-perm) ERR_BLOCKED_ACCESS)
    (asserts! (and (> (len (get entry-title entry-data)) u0) (< (len (get entry-title entry-data)) u65)) ERR_TEXT_CHECK_FAIL)
    (asserts! (and (> (get value-rating entry-data) u0) (< (get value-rating entry-data) u1000000000)) ERR_NUMBER_CHECK_FAIL)
    (asserts! (and (> (len (get location-tag entry-data)) u0) (< (len (get location-tag entry-data)) u33)) ERR_BAD_INPUT)
    (asserts! (and (> (len (get extra-info entry-data)) u0) (< (len (get extra-info entry-data)) u129)) ERR_TEXT_CHECK_FAIL)
    (asserts! (check-labels-valid (get label-set entry-data)) ERR_TEXT_CHECK_FAIL)

    (ok true)
  )
)

;; Admin force transfer ownership
(define-public (admin-force-transfer (entry-id uint) (new-owner principal) (reason (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender CONTRACT_AUTHORITY) ERR_NO_PERMISSION)
    (asserts! (check-entry-exists entry-id) ERR_NOT_FOUND)
    (asserts! (check-principal-valid new-owner) ERR_PRINCIPAL_BAD)
    (asserts! (> (len reason) u0) ERR_TEXT_CHECK_FAIL)
    (asserts! (< (len reason) u65) ERR_TEXT_CHECK_FAIL)
    (asserts! (not (is-eq new-owner (get owner-address entry-data))) ERR_AUTH_NEEDED)

    (map-set vault-entries
      { entry-id: entry-id }
      (merge entry-data { owner-address: new-owner })
    )

    (map-set permission-ledger
      { entry-id: entry-id, permitted-address: new-owner }
      {
        has-access: true,
        granter-address: CONTRACT_AUTHORITY,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Reset permission structure for entry
(define-public (reset-permissions (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (check-entry-exists entry-id) ERR_NOT_FOUND)
    (asserts! (check-is-owner entry-id tx-sender) ERR_NO_PERMISSION)

    (map-set permission-ledger
      { entry-id: entry-id, permitted-address: tx-sender }
      { 
        has-access: true,
        granter-address: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)


;; Check if single label is valid
(define-private (check-label-valid (single-label (string-ascii 32)))
  (and 
    (> (len single-label) u0)
    (< (len single-label) u33)
  )
)

;; Validate entire label set
(define-private (check-labels-valid (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter check-label-valid labels)) (len labels))
  )
)

;; Verify principal is not burn address
(define-private (check-principal-valid (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Check if entry exists in vault
(define-private (check-entry-exists (entry-id uint))
  (is-some (map-get? vault-entries { entry-id: entry-id }))
)

;; Verify caller owns the entry
(define-private (check-is-owner (entry-id uint) (addr principal))
  (match (map-get? vault-entries { entry-id: entry-id })
    entry-data (is-eq (get owner-address entry-data) addr)
    false
  )
)

;; Get rating value for entry
(define-private (get-entry-rating (entry-id uint))
  (default-to u0 
    (get value-rating 
      (map-get? vault-entries { entry-id: entry-id })
    )
  )
)

;; Check if address has permission
(define-private (check-has-permission (entry-id uint) (addr principal))
  (match (map-get? permission-ledger { entry-id: entry-id, permitted-address: addr })
    perm-data (get has-access perm-data)
    false
  )
)

;; Check if entry is saved by user
(define-private (check-is-saved (entry-id uint) (addr principal))
  (is-some (map-get? saved-items-ledger { owner-address: addr, entry-id: entry-id }))
)

;; Create new vault entry
(define-public (create-vault-entry (title-input (string-ascii 64)) (rating-input uint) (location-input (string-ascii 32)) 
                                  (info-input (string-ascii 128)) (labels-input (list 10 (string-ascii 32))))
  (let
    (
      (new-entry-id (+ (var-get entry-id-counter) u1))
    )
    (asserts! (> (len title-input) u0) ERR_TEXT_CHECK_FAIL)
    (asserts! (< (len title-input) u65) ERR_TEXT_CHECK_FAIL)
    (asserts! (> rating-input u0) ERR_NUMBER_CHECK_FAIL)
    (asserts! (< rating-input u1000000000) ERR_NUMBER_CHECK_FAIL)
    (asserts! (> (len location-input) u0) ERR_BAD_INPUT)
    (asserts! (< (len location-input) u33) ERR_BAD_INPUT)
    (asserts! (> (len info-input) u0) ERR_TEXT_CHECK_FAIL)
    (asserts! (< (len info-input) u129) ERR_TEXT_CHECK_FAIL)
    (asserts! (check-labels-valid labels-input) ERR_TEXT_CHECK_FAIL)

    (map-insert vault-entries
      { entry-id: new-entry-id }
      {
        entry-title: title-input,
        owner-address: tx-sender,
        value-rating: rating-input,
        created-at-block: block-height,
        location-tag: location-input,
        extra-info: info-input,
        label-set: labels-input
      }
    )

    (map-insert permission-ledger
      { entry-id: new-entry-id, permitted-address: tx-sender }
      { 
        has-access: true,
        granter-address: tx-sender,
        granted-at-block: block-height
      }
    )
    (var-set entry-id-counter new-entry-id)
    (ok new-entry-id)
  )
)

;; Update existing vault entry
(define-public (update-vault-entry (entry-id uint) (new-title (string-ascii 64)) (new-rating uint) 
                                  (new-location (string-ascii 32)) (new-info (string-ascii 128)) 
                                  (new-labels (list 10 (string-ascii 32))))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_NOT_FOUND))
    )
    (asserts! (check-entry-exists entry-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get owner-address entry-data) tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len new-title) u0) ERR_TEXT_CHECK_FAIL)
    (asserts! (< (len new-title) u65) ERR_TEXT_CHECK_FAIL)
    (asserts! (> new-rating u0) ERR_NUMBER_CHECK_FAIL)
    (asserts! (< new-rating u1000000000) ERR_NUMBER_CHECK_FAIL)
    (asserts! (> (len new-location) u0) ERR_BAD_INPUT)
    (asserts! (< (len new-location) u33) ERR_BAD_INPUT)
    (asserts! (> (len new-info) u0) ERR_TEXT_CHECK_FAIL)
    (asserts! (< (len new-info) u129) ERR_TEXT_CHECK_FAIL)
    (asserts! (check-labels-valid new-labels) ERR_TEXT_CHECK_FAIL)

    (map-set vault-entries
      { entry-id: entry-id }
      (merge entry-data { 
        entry-title: new-title, 
        value-rating: new-rating, 
        location-tag: new-location, 
        extra-info: new-info, 
        label-set: new-labels 
      })
    )
    (ok true)
  )
)


