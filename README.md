# MediMart Backend

Node/Express API for the MediMart medicine e-commerce platform. Serves the
`my-app` React frontend on `http://localhost:3001`.

## Project layout

```
index.js                  App wiring: middleware, DB connection, route mounting
models/index.js           Mongoose schemas + models
middleware/
  firebase.js             Firebase Admin SDK init + ID token / legacy JWT resolution
  auth.js                 requireAuth, requireAdmin, requireOwnerOrAdmin, requireDoctor
  consent.js              Scoped patient-consent authorization + access audit logging
  upload.js               Multipart handling for medical document uploads
  rateLimiter.js          Rate limiters for auth / order / booking / payment / review
  validators.js           express-validator chains (400 { error } responses)
controllers/
  healthRecords.js        Patient-facing profile / history / allergies / documents
  consent.js              Patient consent grants + access log
  doctorRecords.js        Doctor-facing scoped patient record reads
services/
  documentService.js      Private document storage (Supabase Storage)
routes/
  auth.js                 /login, /users, /users/me, /users/admin, /users/:email
  catalog.js              medicines, doctors, reviews, articles, categories
  appointments.js         appointment booking, rescheduling, payment, cancellation
  commerce.js             cart, orders, payments, vouchers, admin stats
  assistant.js            /chat (Gemini)
  healthRecords.js        /health-records/* (patient + doctor facing)
  doctors.js              /admin/doctors (doctor onboarding, Admin only)
scripts/
  smokeTest.js            End-to-end auth / role / validation smoke test
  verifyModules.js        Structural check that every module exports what it should
  checkContract.js        Verifies the frontend endpoints.js is fully covered
  listRoutes.js           Prints every registered route
  checkFirebaseSetup.js   Validates the service account key without printing secrets
  listUserRoles.js        Lists database users and their roles
  prefetchMongoBinary.js  Downloads the MongoDB binary used by the Jest suites
tests/                    Jest + Supertest suites (in-memory MongoDB)
```

## Setup

1. Install dependencies:

   ```bash
   npm install
   ```

2. Create your local env file:

   ```bash
   cp .env.example .env.local
   ```

   Fill in `MONGODB_URI`, `JWT_SECRET` and `API_KEY`.
   Generate a strong JWT secret with:

   ```bash
   node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
   ```

3. **Firebase Admin credentials** (required for native Firebase ID token
   verification):

   - Download a service account key for the Firebase project.
   - Save it as `serviceAccountKey.json` in the backend root. It is git-ignored
     and must never be committed.
   - `GOOGLE_APPLICATION_CREDENTIALS=./serviceAccountKey.json` is already set in
     `.env.local`.
   - For deployments, set `FIREBASE_SERVICE_ACCOUNT` to the service account JSON
     instead (it takes precedence over the file path).

   Without credentials the server still starts, but `/login` fails closed with
   `503` and Firebase ID tokens cannot be verified.

## Authentication model

The backend accepts **two** credential types during the migration to native
Firebase ID tokens:

1. **Firebase ID token** - verified with `admin.auth().verifyIdToken()`.
2. **Legacy session JWT** - issued by `POST /login`, signed with `JWT_SECRET`.

`POST /login` now **verifies the Firebase ID token before** issuing a session
JWT, and rejects the request when the token's email does not match the supplied
email.

Admin privileges are always read from the MongoDB `usersInfo` collection
(`role === 'Admin'`). Client supplied flags - including the `admin` field
returned by `/login` - are never trusted for authorization.

To switch the frontend over to native Firebase ID tokens, set:

```
REACT_APP_AUTH_MODE=firebase
```

in the frontend `.env.local`.

## Module 2 — Patient health records

The health-record API is implemented in `routes/healthRecords.js` and follows
the frontend contract in `my-app/docs/health-records-api-contract.md`.

### Roles

`usersInfo.role` is one of `User`, `Admin` or `Doctor`. The role is always
read from the database - a client supplied role is never trusted.

A **Doctor** account is created and approved by an administrator. There is no
self-service doctor registration.

| Endpoint | Role | Purpose |
| --- | --- | --- |
| `POST /admin/doctors` | Admin | Creates (or links) a Doctor account for a catalogue profile |
| `PATCH /admin/doctors/:id/verify` | Admin | Approves / rejects / resets a doctor profile |
| `GET /admin/doctors` | Admin | Lists catalogue profiles with their account linkage |

A catalogue profile without a linked account stays a valid, public catalogue
entry. Only an **approved** profile may be used by an authenticated doctor.

## Module 4 — Doctor self-registration

A person registers as a doctor through the existing Firebase Authentication
registration flow. The backend then resolves that account from the verified
token and creates a doctor **application** with the status `pending`. The
account keeps the `User` role until an administrator approves it.

The applicant is identified **only** from the verified token - a user id in the
request body or the query string is never used - so one applicant can never
read or change another applicant's application.

| Endpoint | Role | Purpose |
| --- | --- | --- |
| `POST /doctor/application` | Authenticated | Submits an application (multipart: fields + `credentials` files) |
| `GET /doctor/application/status` | Authenticated | The applicant's own application status |
| `POST /doctor/application/resubmit` | Authenticated | Corrected application (only from `requires-changes` / `rejected`) |
| `PATCH /admin/doctors/:id/verify` | Admin | The single review workflow - approve / reject / under-review / requires-changes / suspend |
| `GET /admin/doctors/:id/credentials/:fileIndex` | Admin | Streams one credential document from the private bucket |

### Application statuses

`pending` · `under-review` · `requires-changes` · `approved` · `rejected` · `suspended`

Only `approved` grants access to the protected doctor APIs - the existing
`requireDoctor` middleware enforces that.

### Atomic approval

Approving a doctor changes **two** documents: `doctor_info.verificationStatus`
and `usersInfo.role`. Both are written inside **one MongoDB transaction**, so
they always land together. If the deployment cannot run transactions the
approval fails safely with HTTP 503 and **nothing** is written - there is no
fallback that performs the two writes independently. Verify the deployment
with:

```bash
npm run doctor:check-tx
```

### Credential documents

Supporting documents are stored in the same **private** Supabase bucket under
the `doctor-credentials/` prefix. The object keys are generated on the server,
the file size / MIME type / file signature are validated exactly as for the
medical documents, and no public or signed URL is ever produced. Applicants
never receive a storage key - the status endpoint only reports whether
credentials were submitted. Admin downloads are audited in
`admin_access_audit_logs` **before** the file is streamed; if the audit write
fails the download is refused.

### Licence number

The medical registration number is normalised (trimmed + upper-cased) and
protected by a **unique sparse index**, so a profile without a licence number
never collides with another. An empty value is removed with `$unset` instead
of being stored. Prepare or repair the index with:

```bash
npm run doctor:prepare-licenses
```

The script reports duplicate licence numbers for manual resolution and never
deletes a doctor profile.

### Scoped patient consent

A patient grants a specific doctor access to specific record categories:

`profile` · `history` · `allergies` · `documents` · `prescriptions` · `consultations`

Every doctor-facing read goes through `middleware/consent.js`, which checks -
on **every single request** - the authenticated doctor, the target patient, the
exact scope, an active grant, the expiry date and the revocation state. A
grant for `history` never authorises `documents`.

Successful doctor reads and document downloads are written to the append-only
`access_audit_logs` collection. Revoking a grant never erases audit history.

### Medical documents

Documents are stored in a **private** Supabase Storage bucket and are
always streamed through an authenticated backend endpoint. No public URL,
signed URL or download token is ever returned to the browser.

- Bucket: `health-records` (private - public access MUST stay disabled).
- Maximum size: 10 MB. Allowed types: PDF, JPEG, PNG, WEBP.
- The MIME type, the file size and the file signature are all validated.
- Object keys are generated server side (`health-records/documents/<patientId>/<uuid>`)
  so the original filename can never influence the storage path.
- **Uploaded files are not malware scanned in this release.** A scanning stage
  can be added at the `documentService.uploadDocument()` call site later.

Run `npm run supabase:check` to verify the Supabase configuration. The check
is READ-ONLY: it never creates, modifies or deletes a bucket or an object.

### Bootstrap the first admin

`POST /users` always creates users with the role `User`; a client can never
self-elevate. Promote the first admin directly in MongoDB:

```js
db.usersInfo.updateOne({ email: "you@example.com" }, { $set: { role: "Admin" } })
```

Afterwards use `PUT /users/admin` (admin only) to promote others.

## Scripts

```bash
npm start            # start the API on port 3001 (override with PORT)
npm test             # run the smoke test suite (against the configured database)
npm run test:jest   # run the Jest + Supertest suites (in-memory MongoDB)
npm run test:all    # smoke test, then the Jest suites
npm run verify       # module structure + frontend contract checks
npm run routes       # list every registered route
npm run firebase:check  # validate the service account key (never prints secrets)
npm run users        # list database users and their roles
npm run doctor:check-tx           # verify MongoDB transaction support
npm run doctor:prepare-licenses   # prepare / repair the licence number index
```

### Testing

The Jest suites use **Jest**, **Supertest** and **mongodb-memory-server**. They
run against an in-memory MongoDB **replica set**, so they never touch the
production MongoDB Atlas database. A replica set (rather than a standalone) is
used so the Module 4 doctor approval exercises the **same transaction
atomicity** as the real Atlas deployment. Firebase Auth and **Supabase
Storage** are replaced with in-memory test doubles (`tests/mocks/`).

The Supabase SDK is replaced through the `moduleNameMapper` in
`jest.config.js`, so the test suite can never reach the real Supabase project
and can never upload to or delete from the production medical-document
bucket. `tests/setupEnv.js` additionally overrides every `SUPABASE_*`
variable with unreachable placeholders before `index.js` loads `.env.local`.
`tests/testIsolation.test.js` asserts both guarantees.

The first run downloads the MongoDB binary. To pre-fetch it:

```bash
node scripts/prefetchMongoBinary.js
```

## Environment variables

See `.env.example` for the full list. The most important ones:

| Variable | Purpose |
| --- | --- |
| `MONGODB_URI` | MongoDB Atlas connection string |
| `JWT_SECRET` | Secret for the legacy session JWTs (min. 32 chars) |
| `API_KEY` | Gemini API key for `/chat` |
| `CLIENT_ORIGIN` | Comma-separated list of allowed browser origins |
| `GOOGLE_APPLICATION_CREDENTIALS` | Path to the service account key file |
| `FIREBASE_SERVICE_ACCOUNT` | Service account JSON (deployment alternative) |
| `SUPABASE_URL` | Supabase project URL for medical document storage |
| `SUPABASE_SECRET_KEY` | Supabase **secret** key (`sb_secret_...`) - not the publishable key |
| `SUPABASE_STORAGE_BUCKET` | Private bucket for medical documents (`health-records`) |
| `PORT` | HTTP port (defaults to `3001`) |
| `TRUST_PROXY` | Number of proxy hops to trust for client IPs |
