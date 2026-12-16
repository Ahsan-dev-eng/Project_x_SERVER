/**
 * Structural check for every backend module.
 *
 * Catches problems such as a declaration accidentally nested inside another
 * block, which would still parse as valid JavaScript but would leave an
 * export undefined or a route unregistered.
 *
 * Run with:  npm run verify
 */
const path = require('path');
const dotenv = require('dotenv');

dotenv.config({ path: path.join(__dirname, '..', '.env.local') });
dotenv.config();

const root = path.join(__dirname, '..');
const problems = [];

const requireFunction = (label, value, expectedName) => {
    if (typeof value !== 'function') {
        problems.push(`${label}.${expectedName} is ${typeof value}, expected function`);
        return false;
    }
    return true;
};

const requireNonEmptyArray = (label, value, expectedName) => {
    if (!Array.isArray(value)) {
        problems.push(`${label}.${expectedName} is ${typeof value}, expected array`);
        return false;
    }
    if (!value.length) {
        problems.push(`${label}.${expectedName} is an empty array`);
        return false;
    }
    return true;
};

// --- models ---------------------------------------------------------------
const models = require(path.join(root, 'models'));
[
    'User', 'Order', 'Medicine', 'Doctor', 'Appointment', 'Article', 'Review', 'Cart',
    // Module 2 - patient health records
    'HealthProfile', 'MedicalHistory', 'Allergy', 'MedicalDocument',
    'Prescription', 'Consultation', 'ConsentGrant', 'AccessAuditLog',
    // Module 4 - doctor self-registration
    'AdminAccessAuditLog',
    // MediMart 2.0 - Phase 5
    'DoctorDayCapacity', 'WebhookEvent', 'RefundAttempt',
    'InventoryAuditLog', 'CleanupAuditLog',
    // MediMart 2.0 - invoices
    'AppointmentInvoice', 'MedicineOrderInvoice',
].forEach((name) => {
    if (!models[name]) problems.push(`models.${name} is undefined`);
});
requireFunction('models', models.normalizeEmail, 'normalizeEmail');
requireFunction('models', models.findUserByEmail, 'findUserByEmail');
requireFunction('models', models.normalizeLicenseNumber, 'normalizeLicenseNumber');
requireFunction('models', models.publicDoctorFilter, 'publicDoctorFilter');
requireFunction('models', models.isNonNegativeInteger, 'isNonNegativeInteger');
requireFunction('models', models.isPositiveInteger, 'isPositiveInteger');
requireFunction('models', models.isValidTimeZone, 'isValidTimeZone');
requireFunction('models', models.isClockTime, 'isClockTime');
requireFunction('models', models.newCartLineId, 'newCartLineId');
['APPOINTMENT_LIFECYCLE_STATUSES', 'APPOINTMENT_PAYMENT_STATUSES',
    'APPOINTMENT_CANCELLATION_STATUSES'].forEach((name) => {
    if (!Array.isArray(models[name]) || !models[name].length) {
        problems.push(`models.${name} is not a non-empty array`);
    }
});
if (!Array.isArray(models.CONSENT_SCOPES) || !models.CONSENT_SCOPES.length) {
    problems.push('models.CONSENT_SCOPES is not a non-empty array');
}
if (!Array.isArray(models.DOCTOR_APPLICATION_STATUSES) || !models.DOCTOR_APPLICATION_STATUSES.length) {
    problems.push('models.DOCTOR_APPLICATION_STATUSES is not a non-empty array');
}
if (!Array.isArray(models.RESUBMITTABLE_STATUSES) || !models.RESUBMITTABLE_STATUSES.length) {
    problems.push('models.RESUBMITTABLE_STATUSES is not a non-empty array');
}
if (!models.RESUBMISSION_BLOCKED_REASON || typeof models.RESUBMISSION_BLOCKED_REASON !== 'object') {
    problems.push('models.RESUBMISSION_BLOCKED_REASON is not an object');
}

// --- middleware/auth ------------------------------------------------------
const auth = require(path.join(root, 'middleware', 'auth'));
['requireAuth', 'requireAdmin', 'requireOwnerOrAdmin', 'requireDoctor'].forEach((name) => {
    requireFunction('middleware/auth', auth[name], name);
});

// --- middleware/consent ---------------------------------------------------
const consent = require(path.join(root, 'middleware', 'consent'));
[
    'effectiveStatus', 'findActiveGrant', 'checkConsent',
    'requireConsent', 'recordAccess', 'resolveDoctorDisplay',
].forEach((name) => {
    requireFunction('middleware/consent', consent[name], name);
});

// --- middleware/upload ----------------------------------------------------
const upload = require(path.join(root, 'middleware', 'upload'));
requireFunction('middleware/upload', upload.handleUpload, 'handleUpload');

// --- middleware/firebase --------------------------------------------------
const firebase = require(path.join(root, 'middleware', 'firebase'));
['getJwtSecret', 'initializeFirebaseAdmin', 'isFirebaseReady', 'verifyFirebaseIdToken',
    'extractBearerToken', 'resolveAuthenticatedUser'].forEach((name) => {
    requireFunction('middleware/firebase', firebase[name], name);
});

// --- middleware/rateLimiter -----------------------------------------------
const rateLimiter = require(path.join(root, 'middleware', 'rateLimiter'));
['authLimiter', 'orderLimiter', 'bookingLimiter', 'paymentLimiter', 'reviewLimiter', 'writeLimiter'].forEach((name) => {
    requireFunction('middleware/rateLimiter', rateLimiter[name], name);
});

// --- middleware/validators ------------------------------------------------
const validators = require(path.join(root, 'middleware', 'validators'));
// Exports that are middleware helpers rather than express-validator chains.
const VALIDATOR_HELPERS = [
    'handleValidation', 'isValidObjectId', 'sanitizeEmail', 'rejectUnknownFields',
    'doctorAppointmentRangeValidation',
];
VALIDATOR_HELPERS.forEach((name) => {
    requireFunction('middleware/validators', validators[name], name);
});
Object.keys(validators).forEach((name) => {
    if (VALIDATOR_HELPERS.includes(name)) return;
    requireNonEmptyArray('middleware/validators', validators[name], name);
});

// --- controllers ----------------------------------------------------------
const controllerFiles = ['healthRecords', 'consent', 'doctorRecords', 'doctorApplications', 'doctorDashboard', 'appointments', 'doctorAvailability', 'orders'];
controllerFiles.forEach((name) => {
    const controller = require(path.join(root, 'controllers', name));
    if (!controller || typeof controller !== 'object') {
        problems.push(`controllers/${name} is ${typeof controller}, expected object`);
        return;
    }
    Object.keys(controller).forEach((key) => {
        requireFunction(`controllers/${name}`, controller[key], key);
    });
});

// --- services -------------------------------------------------------------
const userResolution = require(path.join(root, 'services', 'userResolution'));
requireFunction('services/userResolution', userResolution.resolveUserForFirebaseIdentity, 'resolveUserForFirebaseIdentity');
if (!userResolution.RESOLUTION_STATUS || typeof userResolution.RESOLUTION_STATUS !== 'object') {
    problems.push('services/userResolution.RESOLUTION_STATUS is not an object');
}
if (!userResolution.CONFLICT_REASON || typeof userResolution.CONFLICT_REASON !== 'object') {
    problems.push('services/userResolution.CONFLICT_REASON is not an object');
}

const documentService = require(path.join(root, 'services', 'documentService'));
[
    'uploadDocument', 'getDocumentReadStream', 'deleteDocument', 'verifyDocumentExists',
    'validateUpload', 'buildStorageKey', 'safeDownloadFileName',
    'toHttpStatus', 'toSafeErrorMessage', 'toStorageError', 'assertCurrentProvider',
].forEach((name) => {
    requireFunction('services/documentService', documentService[name], name);
});

// --- MediMart 2.0 - Phase 5 services ----------------------------------------
const money = require(path.join(root, 'services', 'money'));
requireFunction('services/money', money.toCents, 'toCents');
requireFunction('services/money', money.multiplyCents, 'multiplyCents');
requireFunction('services/money', money.sumCents, 'sumCents');
requireFunction('services/money', money.formatCents, 'formatCents');
if (!Number.isInteger(money.MAX_DECIMAL_PLACES) || money.MAX_DECIMAL_PLACES < 1) {
    problems.push('services/money.MAX_DECIMAL_PLACES is not a positive integer');
}
if (money.CURRENCY !== 'usd') {
    problems.push('services/money.CURRENCY is not "usd"');
}

const transactionService = require(path.join(root, 'services', 'transaction'));
requireFunction('services/transaction', transactionService.runInTransaction, 'runInTransaction');
requireFunction('services/transaction', transactionService.isTransactionUnsupportedError, 'isTransactionUnsupportedError');
requireFunction('services/transaction', transactionService.isRetryableTransactionError, 'isRetryableTransactionError');

const inventoryService = require(path.join(root, 'services', 'inventory'));
requireFunction('services/inventory', inventoryService.reserveMedicineStock, 'reserveMedicineStock');
requireFunction('services/inventory', inventoryService.releaseMedicineStock, 'releaseMedicineStock');
requireFunction('services/inventory', inventoryService.reserveOrderStock, 'reserveOrderStock');
requireFunction('services/inventory', inventoryService.releaseOrderStock, 'releaseOrderStock');

const cartCleanupService = require(path.join(root, 'services', 'cartCleanup'));
[
    'buildWorkerClaimFilter', 'buildWorkerClaimUpdate', 'claimOrderForCleanup',
    'runCleanupTransaction', 'cleanupOrderCart', 'recoverOrderCleanup',
    'exhaustSpentCleanups', 'runCartCleanupSweep',
].forEach((name) => {
    requireFunction('services/cartCleanup', cartCleanupService[name], name);
});
if (!Number.isInteger(cartCleanupService.MAX_CLEANUP_ATTEMPTS)
    || cartCleanupService.MAX_CLEANUP_ATTEMPTS < 1) {
    problems.push('services/cartCleanup.MAX_CLEANUP_ATTEMPTS is not a positive integer');
}

const orderService = require(path.join(root, 'services', 'orderService'));
[
    'isValidIdempotencyKey', 'buildPayloadFingerprint', 'normalizeCartLines',
    'priceOrderLines', 'placeCodOrder', 'markCodOrderPaid',
    'updateOrderFulfillment', 'cancelCodOrder',
].forEach((name) => {
    requireFunction('services/orderService', orderService[name], name);
});

const stripeClientService = require(path.join(root, 'services', 'stripeClient'));
[
    'readStripeConfig', 'getStripeClient', 'getStripeWebhookSecret',
    'constructStripeEvent', 'resetStripeClient',
].forEach((name) => {
    requireFunction('services/stripeClient', stripeClientService[name], name);
});

const stripeOrderService = require(path.join(root, 'services', 'stripeOrderService'));
[
    'checkoutIdempotencyKey', 'refundIdempotencyKey', 'buildSessionMetadata',
    'buildSessionLineItems', 'buildCheckoutSessionRequest', 'createPendingStripeOrder',
    'compensateFailedStripeOrder', 'ensureCheckoutSession', 'placeStripeOrder',
    'expireStripeReservation', 'expireStaleStripeReservations',
].forEach((name) => {
    requireFunction('services/stripeOrderService', stripeOrderService[name], name);
});

const stripePaymentService = require(path.join(root, 'services', 'stripePayment'));
[
    'checkoutIdempotencyKey', 'refundIdempotencyKey', 'validateSessionAgainstOrder',
    'validateReconciliationSession', 'applyVerifiedPayment',
    'applySuccessfulPaymentTransition', 'applyLatePaymentState',
    'recordLatePaymentRefund', 'releaseFailedPayment',
].forEach((name) => {
    requireFunction('services/stripePayment', stripePaymentService[name], name);
});

const stripeReconciliationService = require(path.join(root, 'services', 'stripeReconciliation'));
[
    'createLeaseToken', 'claimOrderForReconciliation', 'finishReconciliation',
    'buildRetryableState', 'recoverCheckoutSession', 'resolveCheckoutSession',
    'persistRecoveredSessionId', 'releaseExpiredReservation', 'applyReconciledPayment',
    'decideSessionOutcome', 'reconcileOrder', 'reconcileStripeReservation',
    'reconcileStaleStripeReservations',
].forEach((name) => {
    requireFunction('services/stripeReconciliation', stripeReconciliationService[name], name);
});
if (!stripeReconciliationService.RECONCILIATION_OUTCOMES
    || !stripeReconciliationService.RECONCILIATION_ERROR_CODES) {
    problems.push('services/stripeReconciliation is missing its outcome or error constants');
}

const stripeWebhookService = require(path.join(root, 'services', 'stripeWebhookService'));
[
    'validateSessionAgainstOrder', 'applySuccessfulPayment', 'releaseFailedPayment',
    'recordLatePaymentRefund', 'processStripeEvent',
].forEach((name) => {
    requireFunction('services/stripeWebhookService', stripeWebhookService[name], name);
});
if (!Array.isArray(stripeWebhookService.SUPPORTED_EVENT_TYPES)
    || !stripeWebhookService.SUPPORTED_EVENT_TYPES.length) {
    problems.push('services/stripeWebhookService.SUPPORTED_EVENT_TYPES is not a non-empty array');
}

const refundService = require(path.join(root, 'services', 'refundService'));
requireFunction('services/refundService', refundService.executeRefundAttempt, 'executeRefundAttempt');
requireFunction('services/refundService', refundService.processPendingRefunds, 'processPendingRefunds');

const backgroundJobs = require(path.join(root, 'services', 'backgroundJobs'));
[
    'runJob', 'runBackgroundJobsOnce', 'isBackgroundJobsEnabled',
    'getBackgroundJobsIntervalMs', 'getBackgroundJobsBatchSize',
    'startBackgroundJobs', 'stopBackgroundJobs',
].forEach((name) => {
    requireFunction('services/backgroundJobs', backgroundJobs[name], name);
});
if (!Array.isArray(backgroundJobs.JOB_NAMES) || !backgroundJobs.JOB_NAMES.length) {
    problems.push('services/backgroundJobs.JOB_NAMES is not a non-empty array');
}

// --- MediMart 2.0 - Phase 5 appointment modules --------------------------------
const appointmentTimezone = require(path.join(root, 'services', 'appointmentTimezone'));
[
    'isValidLocalDateKey', 'isValidLocalTime', 'parseDateKey', 'parseClockTime',
    'formatClockTime', 'getZoneOffsetMinutes', 'getLocalParts',
    'getWeekdayForDateKey', 'getTodayDateKey', 'addDaysToDateKey',
    'getPossibleInstants', 'resolveLocalTime', 'isAmbiguousLocalTime',
    'isNonexistentLocalTime',
].forEach((name) => {
    requireFunction('services/appointmentTimezone', appointmentTimezone[name], name);
});

const appointmentAvailability = require(path.join(root, 'services', 'appointmentAvailability'));
[
    'getDoctorTimeZone', 'getSlotDurationMinutes', 'getDailyCapacity',
    'getWeeklySchedule', 'getIntervalsForDateKey', 'generateSlotsForDateKey',
    'buildDateRange', 'getOccupiedTimes', 'getDayCapacityUsage', 'buildAvailability',
].forEach((name) => {
    requireFunction('services/appointmentAvailability', appointmentAvailability[name], name);
});
if (!Number.isInteger(appointmentAvailability.MAX_DAILY_CAPACITY)
    || appointmentAvailability.MAX_DAILY_CAPACITY !== 20) {
    problems.push('services/appointmentAvailability.MAX_DAILY_CAPACITY is not 20');
}

const appointmentCapacity = require(path.join(root, 'services', 'appointmentCapacity'));
[
    'isDuplicateKeyError', 'resolveCapacity', 'ensureCapacityDocument',
    'claimCapacityUnit', 'releaseCapacityUnit', 'getCapacityState',
].forEach((name) => {
    requireFunction('services/appointmentCapacity', appointmentCapacity[name], name);
});

const appointmentService = require(path.join(root, 'services', 'appointmentService'));
[
    'isValidIdempotencyKey', 'buildPayloadFingerprint',
    'resolveConsultationFeeCents', 'loadBookableDoctor', 'resolveRequestedSlot',
    'findBookingByIdempotencyKey', 'reserveAppointmentSlot',
    'compensateFailedBooking', 'buildSessionMetadata',
    'buildCheckoutSessionRequest', 'ensureCheckoutSession', 'bookAppointment',
].forEach((name) => {
    requireFunction('services/appointmentService', appointmentService[name], name);
});

const appointmentPayment = require(path.join(root, 'services', 'appointmentPayment'));
[
    'validateSessionAgainstAppointment', 'refundIdempotencyKey',
    'recordLatePaymentRefund', 'releaseFailedPayment',
    'applySuccessfulPaymentTransition',
].forEach((name) => {
    requireFunction('services/appointmentPayment', appointmentPayment[name], name);
});

const appointmentReconciliation = require(path.join(root, 'services', 'appointmentReconciliation'));
[
    'createLeaseToken', 'claimAppointmentForReconciliation', 'finishReconciliation',
    'buildRetryableState', 'recoverCheckoutSession', 'resolveCheckoutSession',
    'persistRecoveredSessionId', 'releaseExpiredReservation', 'applyReconciledPayment',
    'decideSessionOutcome', 'reconcileAppointment', 'reconcileStaleAppointments',
].forEach((name) => {
    requireFunction('services/appointmentReconciliation', appointmentReconciliation[name], name);
});

// --- services/invoiceService -------------------------------------------------
const invoiceService = require(path.join(root, 'services', 'invoiceService'));
[
    'buildInvoiceStorageKey', 'validateInvoiceStoragePath', 'formatAmount',
    'renderInvoicePdf', 'ensureInvoiceRecord', 'claimGenerationAttempt',
    'runGenerationAttempt', 'generateInvoice', 'generateInvoiceFromStripeEvent',
    'downloadInvoicePdf',
].forEach((name) => {
    requireFunction('services/invoiceService', invoiceService[name], name);
});
if (typeof invoiceService.STALE_GENERATION_MS !== 'number' || invoiceService.STALE_GENERATION_MS <= 0) {
    problems.push('services/invoiceService.STALE_GENERATION_MS is not a positive number');
}
if (!Array.isArray(invoiceService.APPOINTMENT_SUCCESS_EVENT_TYPES)
    || !invoiceService.APPOINTMENT_SUCCESS_EVENT_TYPES.length) {
    problems.push('services/invoiceService.APPOINTMENT_SUCCESS_EVENT_TYPES is not a non-empty array');
}

// --- services/medicineOrderInvoiceService ---------------------------------
const medicineOrderInvoiceService = require(path.join(root, 'services', 'medicineOrderInvoiceService'));
[
    'buildOrderInvoiceNumber', 'buildOrderInvoiceStorageKey',
    'validateOrderInvoiceStoragePath', 'formatOrderInvoiceAmount',
    'orderInvoiceStatement', 'buildOrderInvoiceSnapshot', 'renderOrderInvoicePdf',
    'ensureOrderInvoiceRecord', 'claimOrderInvoiceGeneration',
    'runOrderInvoiceGeneration', 'ensureOrderInvoice', 'generateOrderInvoice',
    'attemptOrderInvoice', 'generateOrderInvoiceFromStripeEvent',
    'downloadOrderInvoicePdf',
].forEach((name) => {
    requireFunction('services/medicineOrderInvoiceService', medicineOrderInvoiceService[name], name);
});
if (typeof medicineOrderInvoiceService.STALE_GENERATION_MS !== 'number'
    || medicineOrderInvoiceService.STALE_GENERATION_MS <= 0) {
    problems.push('services/medicineOrderInvoiceService.STALE_GENERATION_MS is not a positive number');
}
if (!Array.isArray(medicineOrderInvoiceService.ORDER_SUCCESS_EVENT_TYPES)
    || !medicineOrderInvoiceService.ORDER_SUCCESS_EVENT_TYPES.length) {
    problems.push('services/medicineOrderInvoiceService.ORDER_SUCCESS_EVENT_TYPES is not a non-empty array');
}
if (typeof medicineOrderInvoiceService.STORAGE_PATH_PREFIX !== 'string'
    || !medicineOrderInvoiceService.STORAGE_PATH_PREFIX) {
    problems.push('services/medicineOrderInvoiceService.STORAGE_PATH_PREFIX is not a non-empty string');
}

// --- services/doctorCredentialService --------------------------------------

const doctorCredentialService = require(path.join(root, 'services', 'doctorCredentialService'));
[
    'buildCredentialStorageKey', 'validateCredentialPath', 'uploadCredential',
    'downloadCredential', 'deleteCredential', 'deleteCredentials',
].forEach((name) => {
    requireFunction('services/doctorCredentialService', doctorCredentialService[name], name);
});

// --- services/supabaseClient -----------------------------------------------
const supabaseClient = require(path.join(root, 'services', 'supabaseClient'));
[
    'getSupabaseConfig', 'isSupabaseStorageConfigured', 'getSupabaseClient',
    'getStorageBucket', 'getStorageBucketApi', 'validateSupabaseStorageConfig',
    'isPublishableKey', 'isValidSupabaseUrl',
].forEach((name) => {
    requireFunction('services/supabaseClient', supabaseClient[name], name);
});
if (!Array.isArray(supabaseClient.REQUIRED_MIME_TYPES) || !supabaseClient.REQUIRED_MIME_TYPES.length) {
    problems.push('services/supabaseClient.REQUIRED_MIME_TYPES is not a non-empty array');
}
if (typeof supabaseClient.REQUIRED_STORAGE_BUCKET !== 'string' || !supabaseClient.REQUIRED_STORAGE_BUCKET) {
    problems.push('services/supabaseClient.REQUIRED_STORAGE_BUCKET is not a non-empty string');
}

// --- routes ---------------------------------------------------------------
['auth', 'catalog', 'appointments', 'commerce', 'assistant', 'healthRecords', 'doctors']
    .forEach((name) => {
        const router = require(path.join(root, 'routes', name));
        requireFunction(`routes/${name}`, router, 'router');
    });

// --- report ---------------------------------------------------------------
const lines = [];
lines.push('MODULE STRUCTURE CHECK');
lines.push('='.repeat(60));
if (problems.length) {
    problems.forEach((p) => lines.push(`❌ ${p}`));
} else {
    lines.push('✅ All modules export the expected members.');
}
lines.push('='.repeat(60));
lines.push(problems.length ? `${problems.length} problem(s) found.` : 'No problems found.');

console.log(lines.join('\n'));
process.exit(problems.length ? 1 : 0);
