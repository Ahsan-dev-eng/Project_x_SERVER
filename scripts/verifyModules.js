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
].forEach((name) => {
    if (!models[name]) problems.push(`models.${name} is undefined`);
});
requireFunction('models', models.normalizeEmail, 'normalizeEmail');
requireFunction('models', models.findUserByEmail, 'findUserByEmail');
requireFunction('models', models.normalizeLicenseNumber, 'normalizeLicenseNumber');
requireFunction('models', models.publicDoctorFilter, 'publicDoctorFilter');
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
];
VALIDATOR_HELPERS.forEach((name) => {
    requireFunction('middleware/validators', validators[name], name);
});
Object.keys(validators).forEach((name) => {
    if (VALIDATOR_HELPERS.includes(name)) return;
    requireNonEmptyArray('middleware/validators', validators[name], name);
});

// --- controllers ----------------------------------------------------------
const controllerFiles = ['healthRecords', 'consent', 'doctorRecords', 'doctorApplications'];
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
const documentService = require(path.join(root, 'services', 'documentService'));
[
    'uploadDocument', 'getDocumentReadStream', 'deleteDocument', 'verifyDocumentExists',
    'validateUpload', 'buildStorageKey', 'safeDownloadFileName',
    'toHttpStatus', 'toSafeErrorMessage', 'toStorageError', 'assertCurrentProvider',
].forEach((name) => {
    requireFunction('services/documentService', documentService[name], name);
});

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
