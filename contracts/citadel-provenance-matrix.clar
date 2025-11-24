;; citadel-provenance-matrix

;; Core error definitions for operation failures
(define-constant ERROR_ENTRY_NOT_FOUND (err u301))
(define-constant ERROR_ENTRY_DUPLICATE (err u302))
(define-constant ERROR_NAME_INVALID (err u303))
(define-constant ERROR_QUANTITY_RANGE (err u304))
(define-constant ERROR_ACCESS_DENIED (err u305))
(define-constant ERROR_LOCATION_BAD (err u306))
(define-constant ERROR_OPERATION_BLOCKED (err u307))
(define-constant ERROR_RIGHTS_MISSING (err u308))
(define-constant ERROR_VERIFICATION_FAIL (err u309))
(define-constant ERROR_ADDRESS_INVALID (err u310))
(define-constant ERROR_MONITOR_EXISTS (err u311))
(define-constant ERROR_MONITOR_ABSENT (err u312))


;; Protocol administrator established at deployment
(define-constant SYSTEM_CONTROLLER tx-sender)

;; Global identifier counter for entry generation
(define-data-var entry-counter uint u0)

;; Core data structure for stellar archive entries
(define-map stellar-archive-entries
  { entry-identifier: uint }
  {
    name-field: (string-ascii 64),
    owner-principal: principal,
    quantity-field: uint,
    block-created: uint,
    location-field: (string-ascii 32),
    details-field: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for entry permissions
(define-map access-control-ledger
  { entry-identifier: uint, accessor-principal: principal }
  { 
    access-granted: bool,
    granter-principal: principal,
    grant-block: uint
  }
)

;; Monitoring list for interested parties
(define-map monitoring-registry
  { monitor-principal: principal, monitored-entry: uint }
  {
    monitor-started: uint,
    monitor-refreshed: uint
  }
)

;; Public function to verify entry data integrity
(define-public (verify-entry-integrity (entry-num uint))
  (let
    (
      (entry-data (unwrap! (map-get? stellar-archive-entries { entry-identifier: entry-num }) ERROR_ENTRY_NOT_FOUND))
      (owner-access (map-get? access-control-ledger { entry-identifier: entry-num, accessor-principal: (get owner-principal entry-data) }))
    )
    (asserts! (entry-exists-check entry-num) ERROR_ENTRY_NOT_FOUND)
    (asserts! (is-entry-owner entry-num tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (is-some owner-access) ERROR_RIGHTS_MISSING)
    (asserts! (and (> (len (get name-field entry-data)) u0) (< (len (get name-field entry-data)) u65)) ERROR_NAME_INVALID)
    (asserts! (and (> (get quantity-field entry-data) u0) (< (get quantity-field entry-data) u1000000000)) ERROR_QUANTITY_RANGE)
    (asserts! (and (> (len (get location-field entry-data)) u0) (< (len (get location-field entry-data)) u33)) ERROR_LOCATION_BAD)
    (asserts! (and (> (len (get details-field entry-data)) u0) (< (len (get details-field entry-data)) u129)) ERROR_NAME_INVALID)
    (asserts! (validate-tag-list (get category-tags entry-data)) ERROR_NAME_INVALID)
    (ok true)
  )
)

;; Public function for token-based authentication
(define-public (authenticate-with-token (entry-num uint) (token-input uint) (operation-label (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? stellar-archive-entries { entry-identifier: entry-num }) ERROR_ENTRY_NOT_FOUND))
      (access-data (unwrap! (map-get? access-control-ledger { entry-identifier: entry-num, accessor-principal: tx-sender }) ERROR_RIGHTS_MISSING))
      (computed-hash (+ entry-num block-height (get quantity-field entry-data)))
    )
    (asserts! (entry-exists-check entry-num) ERROR_ENTRY_NOT_FOUND)
    (asserts! (has-access-rights entry-num tx-sender) ERROR_RIGHTS_MISSING)
    (asserts! (> (len operation-label) u0) ERROR_NAME_INVALID)
    (asserts! (< (len operation-label) u33) ERROR_NAME_INVALID)
    (asserts! (> token-input u0) ERROR_VERIFICATION_FAIL)
    (asserts! (is-eq (mod computed-hash u1000) (mod token-input u1000)) ERROR_VERIFICATION_FAIL)

    (map-set access-control-ledger
      { entry-identifier: entry-num, accessor-principal: tx-sender }
      (merge access-data { grant-block: block-height })
    )
    (ok computed-hash)
  )
)

;; Public function for administrative ownership override
(define-public (administrative-ownership-override (entry-num uint) (recipient-principal principal) (justification-text (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? stellar-archive-entries { entry-identifier: entry-num }) ERROR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SYSTEM_CONTROLLER) ERROR_ACCESS_DENIED)
    (asserts! (entry-exists-check entry-num) ERROR_ENTRY_NOT_FOUND)
    (asserts! (principal-is-valid recipient-principal) ERROR_ADDRESS_INVALID)
    (asserts! (> (len justification-text) u0) ERROR_NAME_INVALID)
    (asserts! (< (len justification-text) u65) ERROR_NAME_INVALID)
    (asserts! (not (is-eq recipient-principal (get owner-principal entry-data))) ERROR_VERIFICATION_FAIL)

    (map-set stellar-archive-entries
      { entry-identifier: entry-num }
      (merge entry-data { owner-principal: recipient-principal })
    )
    (map-set access-control-ledger
      { entry-identifier: entry-num, accessor-principal: recipient-principal }
      {
        access-granted: true,
        granter-principal: SYSTEM_CONTROLLER,
        grant-block: block-height
      }
    )
    (ok true)
  )
)


;; Read-only function for permission verification
(define-read-only (check-access-status (entry-num uint) (addr-check principal))
  (ok (has-access-rights entry-num addr-check))
)

;; Internal validation for entry existence
(define-private (entry-exists-check (entry-num uint))
  (is-some (map-get? stellar-archive-entries { entry-identifier: entry-num }))
)

;; Internal check for owner verification
(define-private (is-entry-owner (entry-num uint) (addr-check principal))
  (match (map-get? stellar-archive-entries { entry-identifier: entry-num })
    entry-data (is-eq (get owner-principal entry-data) addr-check)
    false
  )
)

;; Internal principal address validator
(define-private (principal-is-valid (addr-input principal))
  (not (is-eq addr-input 'ST000000000000000000002AMW42H))
)

;; Internal access rights checker
(define-private (has-access-rights (entry-num uint) (addr-check principal))
  (match (map-get? access-control-ledger { entry-identifier: entry-num, accessor-principal: addr-check })
    access-data (get access-granted access-data)
    false
  )
)

;; Internal monitoring status checker
(define-private (is-currently-monitoring (entry-num uint) (addr-check principal))
  (is-some (map-get? monitoring-registry { monitor-principal: addr-check, monitored-entry: entry-num }))
)

;; Single tag validation helper
(define-private (validate-single-tag (tag-input (string-ascii 32)))
  (and 
    (> (len tag-input) u0)
    (< (len tag-input) u33)
  )
)

;; Tag list validation helper
(define-private (validate-tag-list (tag-array (list 10 (string-ascii 32))))
  (and
    (> (len tag-array) u0)
    (<= (len tag-array) u10)
    (is-eq (len (filter validate-single-tag tag-array)) (len tag-array))
  )
)

;; Public function to create new stellar archive entry
(define-public (create-archive-entry (name-input (string-ascii 64)) (quantity-input uint) (location-input (string-ascii 32)) 
                                      (details-input (string-ascii 128)) (tags-input (list 10 (string-ascii 32))))
  (let
    (
      (new-identifier (+ (var-get entry-counter) u1))
    )
    (asserts! (> (len name-input) u0) ERROR_NAME_INVALID)
    (asserts! (< (len name-input) u65) ERROR_NAME_INVALID)
    (asserts! (> quantity-input u0) ERROR_QUANTITY_RANGE)
    (asserts! (< quantity-input u1000000000) ERROR_QUANTITY_RANGE)
    (asserts! (> (len location-input) u0) ERROR_LOCATION_BAD)
    (asserts! (< (len location-input) u33) ERROR_LOCATION_BAD)
    (asserts! (> (len details-input) u0) ERROR_NAME_INVALID)
    (asserts! (< (len details-input) u129) ERROR_NAME_INVALID)
    (asserts! (validate-tag-list tags-input) ERROR_NAME_INVALID)

    (map-insert stellar-archive-entries
      { entry-identifier: new-identifier }
      {
        name-field: name-input,
        owner-principal: tx-sender,
        quantity-field: quantity-input,
        block-created: block-height,
        location-field: location-input,
        details-field: details-input,
        category-tags: tags-input
      }
    )
    (map-insert access-control-ledger
      { entry-identifier: new-identifier, accessor-principal: tx-sender }
      { 
        access-granted: true,
        granter-principal: tx-sender,
        grant-block: block-height
      }
    )
    (var-set entry-counter new-identifier)
    (ok new-identifier)
  )
)

;; Public function to modify entry data
(define-public (modify-entry-data (entry-num uint) (name-new (string-ascii 64)) (quantity-new uint) 
                                   (location-new (string-ascii 32)) (details-new (string-ascii 128)) 
                                   (tags-new (list 10 (string-ascii 32))))
  (let
    (
      (entry-data (unwrap! (map-get? stellar-archive-entries { entry-identifier: entry-num }) ERROR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-num) ERROR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get owner-principal entry-data) tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (> (len name-new) u0) ERROR_NAME_INVALID)
    (asserts! (< (len name-new) u65) ERROR_NAME_INVALID)
    (asserts! (> quantity-new u0) ERROR_QUANTITY_RANGE)
    (asserts! (< quantity-new u1000000000) ERROR_QUANTITY_RANGE)
    (asserts! (> (len location-new) u0) ERROR_LOCATION_BAD)
    (asserts! (< (len location-new) u33) ERROR_LOCATION_BAD)
    (asserts! (> (len details-new) u0) ERROR_NAME_INVALID)
    (asserts! (< (len details-new) u129) ERROR_NAME_INVALID)
    (asserts! (validate-tag-list tags-new) ERROR_NAME_INVALID)

    (map-set stellar-archive-entries
      { entry-identifier: entry-num }
      (merge entry-data { 
        name-field: name-new, 
        quantity-field: quantity-new, 
        location-field: location-new, 
        details-field: details-new, 
        category-tags: tags-new 
      })
    )
    (ok true)
  )
)

;; Public function to transfer entry ownership
(define-public (transfer-entry-ownership (entry-num uint) (recipient-principal principal))
  (let
    (
      (entry-data (unwrap! (map-get? stellar-archive-entries { entry-identifier: entry-num }) ERROR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-num) ERROR_ENTRY_NOT_FOUND)
    (asserts! (is-entry-owner entry-num tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERROR_VERIFICATION_FAIL)
    (asserts! (principal-is-valid recipient-principal) ERROR_ADDRESS_INVALID)

    (map-set stellar-archive-entries
      { entry-identifier: entry-num }
      (merge entry-data { owner-principal: recipient-principal })
    )
    (map-set access-control-ledger
      { entry-identifier: entry-num, accessor-principal: recipient-principal }
      {
        access-granted: true,
        granter-principal: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Public function to authorize access
(define-public (authorize-access (entry-num uint) (recipient-principal principal))
  (let
    (
      (entry-data (unwrap! (map-get? stellar-archive-entries { entry-identifier: entry-num }) ERROR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-num) ERROR_ENTRY_NOT_FOUND)
    (asserts! (is-entry-owner entry-num tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERROR_VERIFICATION_FAIL)

    (map-set access-control-ledger
      { entry-identifier: entry-num, accessor-principal: recipient-principal }
      { 
        access-granted: true,
        granter-principal: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Public function to revoke access rights
(define-public (revoke-access-rights (entry-num uint) (target-principal principal))
  (let
    (
      (entry-data (unwrap! (map-get? stellar-archive-entries { entry-identifier: entry-num }) ERROR_ENTRY_NOT_FOUND))
      (access-data (unwrap! (map-get? access-control-ledger { entry-identifier: entry-num, accessor-principal: target-principal }) ERROR_ACCESS_DENIED))
    )
    (asserts! (entry-exists-check entry-num) ERROR_ENTRY_NOT_FOUND)
    (asserts! (is-entry-owner entry-num tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (not (is-eq target-principal tx-sender)) ERROR_VERIFICATION_FAIL)

    (map-delete access-control-ledger { entry-identifier: entry-num, accessor-principal: target-principal })
    (if (is-currently-monitoring entry-num target-principal)
      (map-delete monitoring-registry { monitor-principal: target-principal, monitored-entry: entry-num })
      true
    )
    (ok true)
  )
)

;; Public function to add entry to monitoring list
(define-public (add-to-monitoring (entry-num uint))
  (let
    (
      (entry-data (unwrap! (map-get? stellar-archive-entries { entry-identifier: entry-num }) ERROR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-num) ERROR_ENTRY_NOT_FOUND)
    (asserts! (has-access-rights entry-num tx-sender) ERROR_RIGHTS_MISSING)
    (asserts! (not (is-currently-monitoring entry-num tx-sender)) ERROR_MONITOR_EXISTS)

    (map-insert monitoring-registry
      { monitor-principal: tx-sender, monitored-entry: entry-num }
      {
        monitor-started: block-height,
        monitor-refreshed: block-height
      }
    )
    (ok true)
  )
)

;; Public function to record audit trail
(define-public (record-audit-trail (entry-num uint) (event-category (string-ascii 32)) (event-details (string-ascii 96)))
  (let
    (
      (entry-data (unwrap! (map-get? stellar-archive-entries { entry-identifier: entry-num }) ERROR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-num) ERROR_ENTRY_NOT_FOUND)
    (asserts! (has-access-rights entry-num tx-sender) ERROR_RIGHTS_MISSING)
    (asserts! (> (len event-category) u0) ERROR_NAME_INVALID)
    (asserts! (< (len event-category) u33) ERROR_NAME_INVALID)
    (asserts! (> (len event-details) u0) ERROR_NAME_INVALID)
    (asserts! (< (len event-details) u97) ERROR_NAME_INVALID)

    (map-set access-control-ledger
      { entry-identifier: entry-num, accessor-principal: tx-sender }
      { 
        access-granted: true,
        granter-principal: tx-sender,
        grant-block: block-height
      }
    )
    (ok block-height)
  )
)


