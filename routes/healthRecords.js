const express = require('express');

const healthRecords = require('../controllers/healthRecords');
const consent = require('../controllers/consent');
const doctorRecords = require('../controllers/doctorRecords');

const { requireAuth, requirePatient, requireDoctor } = require('../middleware/auth');
const { requireConsent } = require('../middleware/consent');
const { handleUpload } = require('../middleware/upload');
const { writeLimiter } = require('../middleware/rateLimiter');
const {
    handleValidation,
    rejectUnknownFields,
    healthProfileValidation,
    medicalHistoryValidation,
    medicalHistoryUpdateValidation,
    allergyValidation,
    allergyUpdateValidation,
    documentUploadValidation,
    consentGrantValidation,
    healthRecordIdParamValidation,
    patientIdParamValidation,
    recordScopeQueryValidation,
} = require('../middleware/validators');

const router = express.Router();

/**
 * Patient health record routes.
 *
 * The patient is ALWAYS resolved from the bearer token - no route accepts a
 * patient id in the request body or query string. Doctor-facing routes add
 * the centralised consent check on top of `requireDoctor`.
 */

// ---------------------------------------------------------------------------
// Overview and profile
// ---------------------------------------------------------------------------

router.get('/health-records/overview', requireAuth, requirePatient, healthRecords.getOverview);

router.get('/health-records/profile', requireAuth, requirePatient, healthRecords.getProfile);

router.put(
    '/health-records/profile',
    requireAuth,
    requirePatient,
    writeLimiter,
    rejectUnknownFields([
        'fullName', 'dateOfBirth', 'bloodGroup', 'gender', 'heightCm', 'weightKg',
        'emergencyContactName', 'emergencyContactPhone', 'address', 'chronicConditions',
    ]),
    healthProfileValidation,
    handleValidation,
    healthRecords.saveProfile
);

// ---------------------------------------------------------------------------
// Medical history
// ---------------------------------------------------------------------------

router.get('/health-records/history', requireAuth, requirePatient, healthRecords.getHistory);

router.post(
    '/health-records/history',
    requireAuth,
    requirePatient,
    writeLimiter,
    rejectUnknownFields(['condition', 'diagnosedOn', 'status', 'treatingDoctor', 'notes']),
    medicalHistoryValidation,
    handleValidation,
    healthRecords.createHistoryEntry
);

router.put(
    '/health-records/history/:id',
    requireAuth,
    requirePatient,
    writeLimiter,
    healthRecordIdParamValidation,
    rejectUnknownFields(['condition', 'diagnosedOn', 'status', 'treatingDoctor', 'notes']),
    medicalHistoryUpdateValidation,
    handleValidation,
    healthRecords.updateHistoryEntry
);

router.delete(
    '/health-records/history/:id',
    requireAuth,
    requirePatient,
    writeLimiter,
    healthRecordIdParamValidation,
    healthRecords.deleteHistoryEntry
);

// ---------------------------------------------------------------------------
// Allergies
// ---------------------------------------------------------------------------

router.get('/health-records/allergies', requireAuth, requirePatient, healthRecords.getAllergies);

router.post(
    '/health-records/allergies',
    requireAuth,
    requirePatient,
    writeLimiter,
    rejectUnknownFields(['allergen', 'reaction', 'severity', 'reportedOn', 'notes']),
    allergyValidation,
    handleValidation,
    healthRecords.createAllergy
);

router.put(
    '/health-records/allergies/:id',
    requireAuth,
    requirePatient,
    writeLimiter,
    healthRecordIdParamValidation,
    rejectUnknownFields(['allergen', 'reaction', 'severity', 'reportedOn', 'notes']),
    allergyUpdateValidation,
    handleValidation,
    healthRecords.updateAllergy
);

router.delete(
    '/health-records/allergies/:id',
    requireAuth,
    requirePatient,
    writeLimiter,
    healthRecordIdParamValidation,
    healthRecords.deleteAllergy
);

// ---------------------------------------------------------------------------
// Prescriptions and consultations (read-only)
// ---------------------------------------------------------------------------

router.get('/health-records/prescriptions', requireAuth, requirePatient, healthRecords.getPrescriptions);

router.get('/health-records/consultations', requireAuth, requirePatient, healthRecords.getConsultations);

// ---------------------------------------------------------------------------
// Medical documents
// ---------------------------------------------------------------------------

router.get('/health-records/documents', requireAuth, requirePatient, healthRecords.getDocuments);

router.post(
    '/health-records/documents',
    requireAuth,
    requirePatient,
    writeLimiter,
    handleUpload,
    documentUploadValidation,
    handleValidation,
    healthRecords.uploadDocument
);

// Registered before `/:id` so "download" is never treated as a document id.
router.get(
    '/health-records/documents/:id/download',
    requireAuth,
    requirePatient,
    healthRecordIdParamValidation,
    healthRecords.downloadDocument
);

router.delete(
    '/health-records/documents/:id',
    requireAuth,
    requirePatient,
    writeLimiter,
    healthRecordIdParamValidation,
    healthRecords.deleteDocument
);

// ---------------------------------------------------------------------------
// Access and consent (patient facing)
// ---------------------------------------------------------------------------

router.get('/health-records/access/grants', requireAuth, requirePatient, consent.getGrants);

router.post(
    '/health-records/access/grant',
    requireAuth,
    requirePatient,
    writeLimiter,
    rejectUnknownFields(['doctorId', 'doctorName', 'specialty', 'recordScopes', 'expiresOn']),
    consentGrantValidation,
    handleValidation,
    consent.createGrant
);

router.post(
    '/health-records/access/grants/:id/revoke',
    requireAuth,
    requirePatient,
    writeLimiter,
    healthRecordIdParamValidation,
    consent.revokeGrant
);

router.get('/health-records/access/logs', requireAuth, requirePatient, consent.getAccessLogs);

// ---------------------------------------------------------------------------
// Doctor facing patient records (additional to the frontend contract)
// ---------------------------------------------------------------------------

router.get(
    '/health-records/doctor/patients',
    requireDoctor,
    doctorRecords.listConsentingPatients
);

router.get(
    '/health-records/doctor/patients/:patientId/consent',
    requireDoctor,
    patientIdParamValidation,
    doctorRecords.getPatientConsent
);

router.get(
    '/health-records/doctor/patients/:patientId/records',
    requireDoctor,
    patientIdParamValidation,
    recordScopeQueryValidation,
    handleValidation,
    requireConsent('query:scope'),
    doctorRecords.getScopedRecords
);

router.get(
    '/health-records/doctor/patients/:patientId/documents/:documentId/download',
    requireDoctor,
    patientIdParamValidation,
    healthRecordIdParamValidation,
    requireConsent('documents'),
    doctorRecords.downloadPatientDocument
);

module.exports = router;