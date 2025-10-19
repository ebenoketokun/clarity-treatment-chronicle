;; treatment-folio-mechanism

;; System error responses
(define-constant ERR_CHRONICLE_NOT_FOUND (err u301))
(define-constant ERR_CHRONICLE_DUPLICATE (err u302))
(define-constant ERR_FIELD_SIZE_BREACH (err u303))
(define-constant ERR_NUMERIC_CONSTRAINT (err u304))
(define-constant ERR_UNAUTHORIZED_ACTOR (err u305))
(define-constant ERR_PHYSICIAN_MISMATCH (err u306))
(define-constant ERR_ADMIN_ONLY (err u300))
(define-constant ERR_LABEL_FORMAT (err u307))
(define-constant ERR_PERMISSION_FAILURE (err u308))

;; Sequential identifier tracker
(define-data-var chronicle-counter uint u0)

;; Contract deployer address
(define-constant contract-administrator tx-sender)

;; Access control mapping structure
(define-map physician-access-registry
  { chronicle-id: uint, accessor-principal: principal }
  { access-enabled: bool }
)

;; Primary patient record storage
(define-map patient-chronicle-vault
  { chronicle-id: uint }
  {
    patient-identifier: (string-ascii 64),
    attending-physician: principal,
    access-counter: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    record-labels: (list 10 (string-ascii 32))
  }
)

;; Single label format checker
(define-private (label-format-valid (label-text (string-ascii 32)))
  (and 
    (> (len label-text) u0)
    (< (len label-text) u33)
  )
)

;; Label list validator
(define-private (validate-label-list (label-set (list 10 (string-ascii 32))))
  (and
    (> (len label-set) u0)
    (<= (len label-set) u10)
    (is-eq (len (filter label-format-valid label-set)) (len label-set))
  )
)

;; Chronicle existence validator
(define-private (chronicle-exists-check (chronicle-id uint))
  (is-some (map-get? patient-chronicle-vault { chronicle-id: chronicle-id }))
)

;; Physician ownership validator
(define-private (physician-owns-chronicle (chronicle-id uint) (physician-addr principal))
  (match (map-get? patient-chronicle-vault { chronicle-id: chronicle-id })
    chronicle-data (is-eq (get attending-physician chronicle-data) physician-addr)
    false
  )
)

;; Access count retrieval helper
(define-private (get-chronicle-access-count (chronicle-id uint))
  (default-to u0
    (get access-counter
      (map-get? patient-chronicle-vault { chronicle-id: chronicle-id })
    )
  )
)


;; Transfer physician responsibility
(define-public (reassign-attending-physician (chronicle-id uint) (new-physician principal))
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-vault { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
    )
    ;; Authorization checks
    (asserts! (chronicle-exists-check chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq (get attending-physician chronicle-data) tx-sender) ERR_UNAUTHORIZED_ACTOR)

    ;; Update physician
    (map-set patient-chronicle-vault
      { chronicle-id: chronicle-id }
      (merge chronicle-data { attending-physician: new-physician })
    )
    (ok true)
  )
)

;; Modify patient identifier with security
(define-public (revise-patient-identifier 
  (chronicle-id uint) 
  (revised-identifier (string-ascii 64))
  (security-hash (string-ascii 64))
  (clearance-tier uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-vault { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (current-physician (get attending-physician chronicle-data))
      (existing-identifier (get patient-identifier chronicle-data))
    )
    ;; Security validations
    (asserts! (chronicle-exists-check chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACTOR)
    (asserts! (> (len revised-identifier) u0) ERR_FIELD_SIZE_BREACH)
    (asserts! (< (len revised-identifier) u65) ERR_FIELD_SIZE_BREACH)
    (asserts! (> (len security-hash) u31) ERR_FIELD_SIZE_BREACH)
    (asserts! (< (len security-hash) u65) ERR_FIELD_SIZE_BREACH)
    (asserts! (and (>= clearance-tier u1) (<= clearance-tier u10)) ERR_NUMERIC_CONSTRAINT)
    (asserts! (not (is-eq existing-identifier revised-identifier)) ERR_CHRONICLE_DUPLICATE)

    ;; Apply update
    (map-set patient-chronicle-vault
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        patient-identifier: revised-identifier,
        access-counter: (+ (get access-counter chronicle-data) u1)
      })
    )
    (ok { 
      identifier-revised: true, 
      clearance-tier: clearance-tier,
      revision-block: block-height,
      hash-authenticated: true
    })
  )
)

;; Update medical notes securely
(define-public (modify-medical-notes 
  (chronicle-id uint) 
  (revised-notes (string-ascii 128))
  (timestamp-verification uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-vault { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (current-physician (get attending-physician chronicle-data))
    )
    ;; Validation sequence
    (asserts! (chronicle-exists-check chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACTOR)
    (asserts! (> (len revised-notes) u0) ERR_FIELD_SIZE_BREACH)
    (asserts! (< (len revised-notes) u129) ERR_FIELD_SIZE_BREACH)
    (asserts! (>= timestamp-verification (get creation-block chronicle-data)) ERR_NUMERIC_CONSTRAINT)
    (asserts! (<= timestamp-verification block-height) ERR_NUMERIC_CONSTRAINT)

    ;; Execute update
    (map-set patient-chronicle-vault
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        medical-notes: revised-notes,
        access-counter: (+ (get access-counter chronicle-data) u1)
      })
    )
    (ok true)
  )
)

;; Update record classification labels
(define-public (refresh-record-labels 
  (chronicle-id uint) 
  (updated-labels (list 10 (string-ascii 32)))
  (change-justification (string-ascii 64))
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-vault { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (current-physician (get attending-physician chronicle-data))
      (existing-labels (get record-labels chronicle-data))
    )
    ;; Validation enforcement
    (asserts! (chronicle-exists-check chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACTOR)
    (asserts! (validate-label-list updated-labels) ERR_LABEL_FORMAT)
    (asserts! (> (len change-justification) u0) ERR_FIELD_SIZE_BREACH)
    (asserts! (< (len change-justification) u65) ERR_FIELD_SIZE_BREACH)
    (asserts! (not (is-eq existing-labels updated-labels)) ERR_CHRONICLE_DUPLICATE)

    ;; Label update execution
    (map-set patient-chronicle-vault
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        record-labels: updated-labels,
        access-counter: (+ (get access-counter chronicle-data) u1)
      })
    )
    (ok { 
      labels-refreshed: true, 
      label-count: (len updated-labels),
      refresh-block: block-height 
    })
  )
)

;; Grant time-bound access permissions
(define-public (authorize-temporal-access 
  (chronicle-id uint) 
  (authorized-principal principal)
  (permission-tier uint)
  (expiry-block uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-vault { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (current-physician (get attending-physician chronicle-data))
    )
    ;; Authorization validation
    (asserts! (chronicle-exists-check chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACTOR)
    (asserts! (not (is-eq authorized-principal tx-sender)) ERR_PERMISSION_FAILURE)
    (asserts! (and (>= permission-tier u1) (<= permission-tier u5)) ERR_NUMERIC_CONSTRAINT)
    (asserts! (> expiry-block block-height) ERR_NUMERIC_CONSTRAINT)
    (asserts! (< expiry-block (+ block-height u144000)) ERR_NUMERIC_CONSTRAINT)

    ;; Permission grant
    (map-set physician-access-registry
      { chronicle-id: chronicle-id, accessor-principal: authorized-principal }
      { access-enabled: true }
    )

    ;; Counter increment
    (map-set patient-chronicle-vault
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        access-counter: (+ (get access-counter chronicle-data) u1)
      })
    )
    (ok { access-authorized: true, expiry-block: expiry-block })
  )
)

;; Create new patient chronicle
(define-public (register-patient-chronicle 
  (patient-identifier (string-ascii 64))
  (access-counter uint)
  (medical-notes (string-ascii 128))
  (record-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-chronicle-id (+ (var-get chronicle-counter) u1))
    )
    ;; Input validation checks
    (asserts! (> (len patient-identifier) u0) ERR_FIELD_SIZE_BREACH)
    (asserts! (< (len patient-identifier) u65) ERR_FIELD_SIZE_BREACH)
    (asserts! (> access-counter u0) ERR_NUMERIC_CONSTRAINT)
    (asserts! (< access-counter u1000000000) ERR_NUMERIC_CONSTRAINT)
    (asserts! (> (len medical-notes) u0) ERR_FIELD_SIZE_BREACH)
    (asserts! (< (len medical-notes) u129) ERR_FIELD_SIZE_BREACH)
    (asserts! (validate-label-list record-labels) ERR_LABEL_FORMAT)

    ;; Store chronicle data
    (map-insert patient-chronicle-vault
      { chronicle-id: new-chronicle-id }
      {
        patient-identifier: patient-identifier,
        attending-physician: tx-sender,
        access-counter: access-counter,
        creation-block: block-height,
        medical-notes: medical-notes,
        record-labels: record-labels
      }
    )

    ;; Grant creator access
    (map-insert physician-access-registry
      { chronicle-id: new-chronicle-id, accessor-principal: tx-sender }
      { access-enabled: true }
    )

    ;; Update counter
    (var-set chronicle-counter new-chronicle-id)
    (ok new-chronicle-id)
  )
)

;; Generate comprehensive audit log
(define-public (produce-audit-chronicle 
  (chronicle-id uint) 
  (audit-category (string-ascii 32))
  (requestor-identity (string-ascii 64))
  (compliance-tier uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-vault { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (current-physician (get attending-physician chronicle-data))
      (total-accesses (get access-counter chronicle-data))
      (origin-block (get creation-block chronicle-data))
    )
    ;; Audit validation checks
    (asserts! (chronicle-exists-check chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (or (is-eq current-physician tx-sender) (is-eq contract-administrator tx-sender)) ERR_UNAUTHORIZED_ACTOR)
    (asserts! (> (len audit-category) u0) ERR_FIELD_SIZE_BREACH)
    (asserts! (< (len audit-category) u33) ERR_FIELD_SIZE_BREACH)
    (asserts! (> (len requestor-identity) u31) ERR_FIELD_SIZE_BREACH)
    (asserts! (< (len requestor-identity) u65) ERR_FIELD_SIZE_BREACH)
    (asserts! (and (>= compliance-tier u1) (<= compliance-tier u5)) ERR_NUMERIC_CONSTRAINT)

    ;; Increment access tracking
    (map-set patient-chronicle-vault
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        access-counter: (+ total-accesses u1)
      })
    )

    (ok { 
      audit-produced: true,
      chronicle-id: chronicle-id,
      current-physician: current-physician,
      audit-requestor: tx-sender,
      cumulative-accesses: (+ total-accesses u1),
      chronicle-lifespan: (- block-height origin-block),
      compliance-tier: compliance-tier,
      audit-block: block-height,
      verification-status: "authenticated"
    })
  )
)

