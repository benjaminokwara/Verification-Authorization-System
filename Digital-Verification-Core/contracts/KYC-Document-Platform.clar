;; Enhanced Digital Identity Compliance Platform
;; A comprehensive Know Your Customer (KYC) verification system that manages user identity 
;; verification across multiple compliance levels with expiration tracking, authorized verifier 
;; management, and document integrity verification for regulatory compliance.

;; CONSTANTS AND CONFIGURATION
;; Contract ownership and authorization
(define-constant contract-platform-administrator tx-sender)

;; Enhanced error codes for various failure scenarios
(define-constant ERR-UNAUTHORIZED-PLATFORM-ACCESS (err u100))
(define-constant ERR-INSUFFICIENT-VERIFIER-PRIVILEGES (err u101))
(define-constant ERR-USER-IDENTITY-NOT-REGISTERED (err u102))
(define-constant ERR-DUPLICATE-VERIFICATION-EXISTS (err u103))
(define-constant ERR-INVALID-COMPLIANCE-TIER-LEVEL (err u104))
(define-constant ERR-VERIFICATION-PERIOD-HAS-EXPIRED (err u105))
(define-constant ERR-INVALID-VERIFIER-CREDENTIALS-PROVIDED (err u106))
(define-constant ERR-PLATFORM-SERVICES-CURRENTLY-DISABLED (err u107))
(define-constant ERR-DOCUMENT-HASH-FORMAT-INVALID (err u108))
(define-constant ERR-VERIFICATION-STATUS-IS-INACTIVE (err u109))
(define-constant ERR-EXTENSION-PERIOD-EXCEEDS-MAXIMUM (err u110))
(define-constant ERR-INVALID-PRINCIPAL-ADDRESS (err u111))

;; Identity verification compliance tier levels
(define-constant identity-verification-tier-none u0)
(define-constant basic-identity-verification-tier u1)
(define-constant enhanced-due-diligence-tier u2)
(define-constant institutional-grade-compliance-tier u3)

;; System configuration default values
(define-constant default-verification-validity-duration-blocks u144000)  ;; Approximately 100 days in blocks
(define-constant minimum-required-document-hash-length u32)
(define-constant maximum-allowed-extension-blocks u288000)  ;; Approximately 200 days
(define-constant maximum-verifier-reputation-score u100)
(define-constant minimum-verifier-reputation-score u0)

;; STATE VARIABLES AND DATA STORAGE
;; Global platform configuration variables
(define-data-var platform-operational-status-active bool true)
(define-data-var standard-verification-duration-blocks uint default-verification-validity-duration-blocks)
(define-data-var total-verified-user-identities-count uint u0)
(define-data-var platform-last-configuration-update-block uint stacks-block-height)

;; Core user identity verification records mapping
(define-map user-identity-verification-records
  { user-identity-principal: principal }
  {
    assigned-compliance-tier-level: uint,
    verification-creation-timestamp-block: uint,
    verification-expiration-deadline-block: uint,
    authorizing-verifier-identity-principal: principal,
    supporting-identity-document-hash: (buff 32),
    current-verification-active-status: bool,
    last-verification-modification-block: uint,
    total-verification-attempt-count: uint
  }
)

;; Platform authorized verifier management system mapping
(define-map platform-authorized-verifier-credentials
  { authorized-verifier-principal: principal }
  { 
    verifier-authorization-currently-active-status: bool,
    verifier-authorization-granted-timestamp-block: uint,
    verifier-maximum-allowed-verification-tier-level: uint,
    verifier-total-completed-verifications-count: uint,
    verifier-current-reputation-performance-score: uint
  }
)

;; Compliance tier specifications and detailed requirements mapping
(define-map compliance-tier-detailed-specifications
  { compliance-tier-level: uint }
  {
    required-supporting-documentation-count: uint,
    tier-verification-validity-duration-blocks: uint,
    compliance-tier-description-text: (string-ascii 64),
    minimum-required-verifier-reputation-score: uint
  }
)

;; Document integrity and usage tracking registry mapping
(define-map identity-document-hash-integrity-registry
  { submitted-document-hash: (buff 32) }
  {
    associated-user-identity-principal: principal,
    document-initial-submission-block: uint,
    document-verification-completion-status: bool,
    document-total-usage-reference-count: uint
  }
)

;; INITIALIZATION AND COMPLIANCE TIER SETUP
;; Initialize basic identity verification tier specifications
(map-set compliance-tier-detailed-specifications
  { compliance-tier-level: basic-identity-verification-tier }
  {
    required-supporting-documentation-count: u1,
    tier-verification-validity-duration-blocks: u144000,
    compliance-tier-description-text: "Basic personal identity verification with standard documents",
    minimum-required-verifier-reputation-score: u50
  }
)

;; Initialize enhanced due diligence tier specifications
(map-set compliance-tier-detailed-specifications
  { compliance-tier-level: enhanced-due-diligence-tier }
  {
    required-supporting-documentation-count: u3,
    tier-verification-validity-duration-blocks: u72000,
    compliance-tier-description-text: "Enhanced due diligence with comprehensive background checks",
    minimum-required-verifier-reputation-score: u75
  }
)

;; Initialize institutional grade compliance tier specifications
(map-set compliance-tier-detailed-specifications
  { compliance-tier-level: institutional-grade-compliance-tier }
  {
    required-supporting-documentation-count: u5,
    tier-verification-validity-duration-blocks: u36000,
    compliance-tier-description-text: "Institutional-grade compliance for high-value transactions",
    minimum-required-verifier-reputation-score: u90
  }
)

;; PRIVATE UTILITY AND VALIDATION FUNCTIONS
;; Verify transaction sender has platform administrator privileges
(define-private (verify-platform-administrator-access-privileges)
  (is-eq tx-sender contract-platform-administrator)
)

;; Validate principal address format and authenticity
(define-private (validate-principal-address-format (target-principal principal))
  (not (is-eq target-principal 'SP000000000000000000002Q6VF78))
)

;; Validate verifier authorization status and active credentials
(define-private (validate-verifier-authorization-and-active-status (target-verifier-principal principal))
  (match (map-get? platform-authorized-verifier-credentials { authorized-verifier-principal: target-verifier-principal })
    retrieved-verifier-credentials (get verifier-authorization-currently-active-status retrieved-verifier-credentials)
    false
  )
)

;; Check if current verification period has expired beyond deadline
(define-private (check-verification-expiration-status-against-current-block (expiration-deadline-block uint))
  (> stacks-block-height expiration-deadline-block)
)

;; Calculate verification expiration block based on specific compliance tier requirements
(define-private (calculate-verification-expiration-block-for-compliance-tier (requested-compliance-tier-level uint))
  (match (map-get? compliance-tier-detailed-specifications { compliance-tier-level: requested-compliance-tier-level })
    retrieved-tier-specifications (+ stacks-block-height (get tier-verification-validity-duration-blocks retrieved-tier-specifications))
    (+ stacks-block-height (var-get standard-verification-duration-blocks))
  )
)

;; Validate compliance tier level within acceptable system range
(define-private (validate-compliance-tier-level-within-acceptable-range (requested-tier-level uint))
  (and
    (>= requested-tier-level basic-identity-verification-tier)
    (<= requested-tier-level institutional-grade-compliance-tier)
  )
)

;; Verify document hash integrity meets required format specifications
(define-private (validate-document-hash-integrity-and-format (submitted-document-hash (buff 32)))
  (is-eq (len submitted-document-hash) minimum-required-document-hash-length)
)

;; Check verifier's maximum allowed verification tier authorization level
(define-private (verify-verifier-tier-authorization-level-permissions (requesting-verifier-principal principal) (requested-verification-tier-level uint))
  (match (map-get? platform-authorized-verifier-credentials { authorized-verifier-principal: requesting-verifier-principal })
    retrieved-verifier-data (>= (get verifier-maximum-allowed-verification-tier-level retrieved-verifier-data) requested-verification-tier-level)
    false
  )
)

;; Update platform-wide verification statistics after successful completion
(define-private (update-platform-verification-completion-statistics)
  (begin
    (var-set total-verified-user-identities-count (+ (var-get total-verified-user-identities-count) u1))
    (var-set platform-last-configuration-update-block stacks-block-height)
  )
)

;; Validate verifier reputation score meets tier requirements
(define-private (validate-verifier-reputation-meets-tier-requirements (verifier-principal principal) (required-compliance-tier uint))
  (match (map-get? platform-authorized-verifier-credentials { authorized-verifier-principal: verifier-principal })
    verifier-credentials
      (match (map-get? compliance-tier-detailed-specifications { compliance-tier-level: required-compliance-tier })
        tier-specs (>= (get verifier-current-reputation-performance-score verifier-credentials) 
                      (get minimum-required-verifier-reputation-score tier-specs))
        false
      )
    false
  )
)

;; AUTHORIZED VERIFIER MANAGEMENT FUNCTIONS
;; Grant comprehensive authorization to new identity verification specialist
(define-public (grant-authorization-to-identity-verifier-specialist 
  (new-verifier-identity-principal principal) 
  (maximum-allowed-verification-tier-level uint)
  (initial-verifier-reputation-performance-score uint))
  (begin
    (asserts! (verify-platform-administrator-access-privileges) ERR-UNAUTHORIZED-PLATFORM-ACCESS)
    (asserts! (validate-principal-address-format new-verifier-identity-principal) ERR-INVALID-PRINCIPAL-ADDRESS)
    (asserts! (validate-compliance-tier-level-within-acceptable-range maximum-allowed-verification-tier-level) ERR-INVALID-COMPLIANCE-TIER-LEVEL)
    (asserts! (var-get platform-operational-status-active) ERR-PLATFORM-SERVICES-CURRENTLY-DISABLED)
    (asserts! (<= initial-verifier-reputation-performance-score maximum-verifier-reputation-score) ERR-INVALID-VERIFIER-CREDENTIALS-PROVIDED)
    
    (map-set platform-authorized-verifier-credentials
      { authorized-verifier-principal: new-verifier-identity-principal }
      {
        verifier-authorization-currently-active-status: true,
        verifier-authorization-granted-timestamp-block: stacks-block-height,
        verifier-maximum-allowed-verification-tier-level: maximum-allowed-verification-tier-level,
        verifier-total-completed-verifications-count: u0,
        verifier-current-reputation-performance-score: initial-verifier-reputation-performance-score
      }
    )
    (ok true)
  )
)

;; Revoke verifier authorization and completely disable access privileges
(define-public (revoke-verifier-authorization-and-disable-access (target-verifier-identity-principal principal))
  (begin
    (asserts! (verify-platform-administrator-access-privileges) ERR-UNAUTHORIZED-PLATFORM-ACCESS)
    (asserts! (validate-principal-address-format target-verifier-identity-principal) ERR-INVALID-PRINCIPAL-ADDRESS)
    (asserts! (var-get platform-operational-status-active) ERR-PLATFORM-SERVICES-CURRENTLY-DISABLED)
    
    (match (map-get? platform-authorized-verifier-credentials { authorized-verifier-principal: target-verifier-identity-principal })
      existing-verifier-credentials-data
        (begin
          (map-set platform-authorized-verifier-credentials
            { authorized-verifier-principal: target-verifier-identity-principal }
            (merge existing-verifier-credentials-data 
              { 
                verifier-authorization-currently-active-status: false,
                verifier-maximum-allowed-verification-tier-level: u0
              }
            )
          )
          (ok true)
        )
      ERR-INVALID-VERIFIER-CREDENTIALS-PROVIDED
    )
  )
)

;; Update verifier reputation performance score based on historical performance
(define-public (update-verifier-reputation-performance-score-rating 
  (target-verifier-identity-principal principal) 
  (updated-reputation-performance-score uint))
  (begin
    (asserts! (verify-platform-administrator-access-privileges) ERR-UNAUTHORIZED-PLATFORM-ACCESS)
    (asserts! (validate-principal-address-format target-verifier-identity-principal) ERR-INVALID-PRINCIPAL-ADDRESS)
    (asserts! (<= updated-reputation-performance-score maximum-verifier-reputation-score) ERR-INVALID-VERIFIER-CREDENTIALS-PROVIDED)
    
    (match (map-get? platform-authorized-verifier-credentials { authorized-verifier-principal: target-verifier-identity-principal })
      existing-verifier-credentials-data
        (begin
          (map-set platform-authorized-verifier-credentials
            { authorized-verifier-principal: target-verifier-identity-principal }
            (merge existing-verifier-credentials-data { verifier-current-reputation-performance-score: updated-reputation-performance-score })
          )
          (ok updated-reputation-performance-score)
        )
      ERR-INVALID-VERIFIER-CREDENTIALS-PROVIDED
    )
  )
)

;; CORE IDENTITY VERIFICATION PROCESSING FUNCTIONS
;; Process comprehensive identity verification request with full validation
(define-public (process-comprehensive-identity-verification-request 
  (target-user-identity-principal principal) 
  (requested-compliance-tier-level uint) 
  (supporting-identity-document-hash (buff 32)))
  (let
    (
      (requesting-verifier-authorization-data (unwrap! 
        (map-get? platform-authorized-verifier-credentials { authorized-verifier-principal: tx-sender })
        ERR-INSUFFICIENT-VERIFIER-PRIVILEGES
      ))
      (calculated-verification-expiration-deadline-block (calculate-verification-expiration-block-for-compliance-tier requested-compliance-tier-level))
      (current-blockchain-block-height stacks-block-height)
    )
    
    (asserts! (var-get platform-operational-status-active) ERR-PLATFORM-SERVICES-CURRENTLY-DISABLED)
    (asserts! (validate-principal-address-format target-user-identity-principal) ERR-INVALID-PRINCIPAL-ADDRESS)
    (asserts! (get verifier-authorization-currently-active-status requesting-verifier-authorization-data) ERR-INSUFFICIENT-VERIFIER-PRIVILEGES)
    (asserts! (validate-compliance-tier-level-within-acceptable-range requested-compliance-tier-level) ERR-INVALID-COMPLIANCE-TIER-LEVEL)
    (asserts! (validate-document-hash-integrity-and-format supporting-identity-document-hash) ERR-DOCUMENT-HASH-FORMAT-INVALID)
    (asserts! (verify-verifier-tier-authorization-level-permissions tx-sender requested-compliance-tier-level) ERR-INSUFFICIENT-VERIFIER-PRIVILEGES)
    (asserts! (validate-verifier-reputation-meets-tier-requirements tx-sender requested-compliance-tier-level) ERR-INSUFFICIENT-VERIFIER-PRIVILEGES)
    
    ;; Validate existing verification status and prevent unauthorized duplicates
    (match (map-get? user-identity-verification-records { user-identity-principal: target-user-identity-principal })
      existing-user-verification-record
        (asserts! 
          (or 
            (< (get assigned-compliance-tier-level existing-user-verification-record) requested-compliance-tier-level)
            (check-verification-expiration-status-against-current-block (get verification-expiration-deadline-block existing-user-verification-record))
            (not (get current-verification-active-status existing-user-verification-record))
          )
          ERR-DUPLICATE-VERIFICATION-EXISTS
        )
      true ;; No existing verification found, proceed with new verification processing
    )
    
    ;; Register supporting document hash in comprehensive integrity tracking system
    (map-set identity-document-hash-integrity-registry
      { submitted-document-hash: supporting-identity-document-hash }
      {
        associated-user-identity-principal: target-user-identity-principal,
        document-initial-submission-block: current-blockchain-block-height,
        document-verification-completion-status: true,
        document-total-usage-reference-count: u1
      }
    )
    
    ;; Create comprehensive user identity verification record with full details
    (map-set user-identity-verification-records
      { user-identity-principal: target-user-identity-principal }
      {
        assigned-compliance-tier-level: requested-compliance-tier-level,
        verification-creation-timestamp-block: current-blockchain-block-height,
        verification-expiration-deadline-block: calculated-verification-expiration-deadline-block,
        authorizing-verifier-identity-principal: tx-sender,
        supporting-identity-document-hash: supporting-identity-document-hash,
        current-verification-active-status: true,
        last-verification-modification-block: current-blockchain-block-height,
        total-verification-attempt-count: u1
      }
    )
    
    ;; Update requesting verifier performance statistics and tracking
    (map-set platform-authorized-verifier-credentials
      { authorized-verifier-principal: tx-sender }
      (merge requesting-verifier-authorization-data 
        { 
          verifier-total-completed-verifications-count: (+ (get verifier-total-completed-verifications-count requesting-verifier-authorization-data) u1)
        }
      )
    )
    
    ;; Update comprehensive platform-wide verification statistics
    (update-platform-verification-completion-statistics)
    
    (ok {
      successfully-verified-user-identity: target-user-identity-principal,
      assigned-compliance-tier-level: requested-compliance-tier-level,
      verification-expiration-deadline-block: calculated-verification-expiration-deadline-block,
      authorizing-verifier-identity: tx-sender,
      verification-creation-timestamp: current-blockchain-block-height
    })
  )
)

;; Suspend or reactivate existing identity verification status with authorization checks
(define-public (modify-user-identity-verification-active-status 
  (target-user-identity-principal principal) 
  (updated-verification-active-status bool))
  (let
    (
      (existing-user-verification-record (unwrap! 
        (map-get? user-identity-verification-records { user-identity-principal: target-user-identity-principal })
        ERR-USER-IDENTITY-NOT-REGISTERED
      ))
    )
    
    (asserts! (var-get platform-operational-status-active) ERR-PLATFORM-SERVICES-CURRENTLY-DISABLED)
    (asserts! (validate-principal-address-format target-user-identity-principal) ERR-INVALID-PRINCIPAL-ADDRESS)
    (asserts! 
      (or 
        (verify-platform-administrator-access-privileges)
        (and
          (validate-verifier-authorization-and-active-status tx-sender)
          (is-eq tx-sender (get authorizing-verifier-identity-principal existing-user-verification-record))
        )
      )
      ERR-INSUFFICIENT-VERIFIER-PRIVILEGES
    )
    
    (map-set user-identity-verification-records
      { user-identity-principal: target-user-identity-principal }
      (merge existing-user-verification-record 
        { 
          current-verification-active-status: updated-verification-active-status,
          last-verification-modification-block: stacks-block-height
        }
      )
    )
    
    (ok updated-verification-active-status)
  )
)

;; Extend verification validity period for existing verified identity
(define-public (extend-user-identity-verification-validity-period 
  (target-user-identity-principal principal) 
  (additional-validity-extension-blocks uint))
  (let
    (
      (existing-user-verification-record (unwrap! 
        (map-get? user-identity-verification-records { user-identity-principal: target-user-identity-principal })
        ERR-USER-IDENTITY-NOT-REGISTERED
      ))
    )
    
    (asserts! (var-get platform-operational-status-active) ERR-PLATFORM-SERVICES-CURRENTLY-DISABLED)
    (asserts! (validate-principal-address-format target-user-identity-principal) ERR-INVALID-PRINCIPAL-ADDRESS)
    (asserts! (validate-verifier-authorization-and-active-status tx-sender) ERR-INSUFFICIENT-VERIFIER-PRIVILEGES)
    (asserts! (get current-verification-active-status existing-user-verification-record) ERR-VERIFICATION-STATUS-IS-INACTIVE)
    (asserts! (<= additional-validity-extension-blocks maximum-allowed-extension-blocks) ERR-EXTENSION-PERIOD-EXCEEDS-MAXIMUM)
    
    (let
      (
        (calculated-new-expiration-deadline-block (+ (get verification-expiration-deadline-block existing-user-verification-record) additional-validity-extension-blocks))
      )
      
      (map-set user-identity-verification-records
        { user-identity-principal: target-user-identity-principal }
        (merge existing-user-verification-record 
          { 
            verification-expiration-deadline-block: calculated-new-expiration-deadline-block,
            last-verification-modification-block: stacks-block-height
          }
        )
      )
      
      (ok calculated-new-expiration-deadline-block)
    )
  )
)

;; PLATFORM ADMINISTRATION AND CONFIGURATION FUNCTIONS
;; Configure platform operational status to enable or disable all services
(define-public (configure-platform-operational-status-setting (updated-operational-status-active bool))
  (begin
    (asserts! (verify-platform-administrator-access-privileges) ERR-UNAUTHORIZED-PLATFORM-ACCESS)
    (var-set platform-operational-status-active updated-operational-status-active)
    (var-set platform-last-configuration-update-block stacks-block-height)
    (ok updated-operational-status-active)
  )
)

;; Update standard verification duration configuration for new verifications
(define-public (configure-standard-verification-duration-blocks-setting (updated-verification-duration-blocks uint))
  (begin
    (asserts! (verify-platform-administrator-access-privileges) ERR-UNAUTHORIZED-PLATFORM-ACCESS)
    (asserts! (> updated-verification-duration-blocks u0) ERR-INVALID-COMPLIANCE-TIER-LEVEL)
    (var-set standard-verification-duration-blocks updated-verification-duration-blocks)
    (var-set platform-last-configuration-update-block stacks-block-height)
    (ok updated-verification-duration-blocks)
  )
)

;; READ-ONLY QUERY AND INFORMATION RETRIEVAL FUNCTIONS
;; Retrieve comprehensive user identity verification status and details
(define-read-only (get-user-identity-verification-complete-status (target-user-identity-principal principal))
  (map-get? user-identity-verification-records { user-identity-principal: target-user-identity-principal })
)

;; Verify if user identity meets minimum compliance requirements and is currently valid
(define-read-only (verify-user-identity-meets-minimum-compliance-requirements 
  (target-user-identity-principal principal) 
  (minimum-required-compliance-tier-level uint))
  (match (map-get? user-identity-verification-records { user-identity-principal: target-user-identity-principal })
    retrieved-user-verification-record
      (and
        (get current-verification-active-status retrieved-user-verification-record)
        (>= (get assigned-compliance-tier-level retrieved-user-verification-record) minimum-required-compliance-tier-level)
        (< stacks-block-height (get verification-expiration-deadline-block retrieved-user-verification-record))
      )
    false
  )
)

;; Get comprehensive authorized verifier credentials and detailed status information
(define-read-only (get-authorized-verifier-comprehensive-credentials-details (target-verifier-identity-principal principal))
  (map-get? platform-authorized-verifier-credentials { authorized-verifier-principal: target-verifier-identity-principal })
)

;; Retrieve detailed compliance tier specifications and comprehensive requirements
(define-read-only (get-compliance-tier-detailed-specifications-and-requirements (requested-compliance-tier-level uint))
  (map-get? compliance-tier-detailed-specifications { compliance-tier-level: requested-compliance-tier-level })
)

;; Check current verification validity status against blockchain height and expiration
(define-read-only (check-user-verification-current-validity-status (target-user-identity-principal principal))
  (match (map-get? user-identity-verification-records { user-identity-principal: target-user-identity-principal })
    retrieved-user-verification-record
      (and
        (get current-verification-active-status retrieved-user-verification-record)
        (< stacks-block-height (get verification-expiration-deadline-block retrieved-user-verification-record))
      )
    false
  )
)

;; Get comprehensive platform configuration information and current statistics
(define-read-only (get-comprehensive-platform-configuration-summary-information)
  {
    contract-platform-administrator-principal: contract-platform-administrator,
    platform-currently-operational-status: (var-get platform-operational-status-active),
    configured-standard-verification-duration-blocks: (var-get standard-verification-duration-blocks),
    total-platform-verified-user-identities-count: (var-get total-verified-user-identities-count),
    current-blockchain-block-height: stacks-block-height,
    platform-last-configuration-modification-block: (var-get platform-last-configuration-update-block)
  }
)

;; Generate detailed comprehensive identity verification summary report with all relevant information
(define-read-only (generate-comprehensive-user-identity-verification-summary-report (target-user-identity-principal principal))
  (match (map-get? user-identity-verification-records { user-identity-principal: target-user-identity-principal })
    retrieved-user-verification-record
      (some {
        verified-user-identity-principal: target-user-identity-principal,
        assigned-compliance-tier-level: (get assigned-compliance-tier-level retrieved-user-verification-record),
        verification-currently-active-status: (get current-verification-active-status retrieved-user-verification-record),
        verification-creation-timestamp-block: (get verification-creation-timestamp-block retrieved-user-verification-record),
        verification-expiration-deadline-timestamp-block: (get verification-expiration-deadline-block retrieved-user-verification-record),
        verification-has-expired-status: (check-verification-expiration-status-against-current-block (get verification-expiration-deadline-block retrieved-user-verification-record)),
        authorizing-verifier-identity-principal: (get authorizing-verifier-identity-principal retrieved-user-verification-record),
        remaining-validity-blocks-until-expiration: (if (> (get verification-expiration-deadline-block retrieved-user-verification-record) stacks-block-height)
                                     (- (get verification-expiration-deadline-block retrieved-user-verification-record) stacks-block-height)
                                     u0),
        last-verification-modification-timestamp-block: (get last-verification-modification-block retrieved-user-verification-record),
        total-verification-attempts-completed-count: (get total-verification-attempt-count retrieved-user-verification-record)
      })
    none
  )
)

;; Retrieve comprehensive document hash registry information and usage statistics
(define-read-only (get-identity-document-hash-comprehensive-registry-information (target-document-hash (buff 32)))
  (map-get? identity-document-hash-integrity-registry { submitted-document-hash: target-document-hash })
)

;; Check if verifier meets requirements for specific compliance tier
(define-read-only (check-verifier-meets-compliance-tier-requirements (verifier-principal principal) (compliance-tier uint))
  (and
    (validate-verifier-authorization-and-active-status verifier-principal)
    (verify-verifier-tier-authorization-level-permissions verifier-principal compliance-tier)
    (validate-verifier-reputation-meets-tier-requirements verifier-principal compliance-tier)
  )
)