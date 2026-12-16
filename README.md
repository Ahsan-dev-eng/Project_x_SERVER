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
  appointments.js         Patient booking, availability read, cancellation, completion
  doctorAvailability.js   Doctor-owned availability configuration
services/
  documentService.js      Private document storage (Supabase Storage)
  appointmentTimezone.js  IANA time zone + daylight-saving local-time resolution
  appointmentAvailability.js Slot generation, weekly schedule, capacity reporting
  appointmentCapacity.js  Atomic doctor-day capacity claim / release
  appointmentService.js   Appointment booking + Stripe Checkout orchestration
  appointmentPayment.js   Shared appointment payment transitions (webhook + worker)
  appointmentReconciliation.js Appointment expiry reconciliation worker
routes/
  auth.js                 /login, /users, /users/me, /users/admin, /users/:email
  catalog.js              medicines, doctors, reviews, articles, categories
  appointments.js         appointment booking, availability, cancellation, completion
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
  appointmentLegacyPreflight.js  READ ONLY legacy appointment conflict report
  appointmentCapacityBackfill.js  Legacy capacity reconciliation (dry run by default)
tests/                    Jest + Supertest suites (in-memory MongoDB)
```

## Appointment booking (Phase 4)

Appointments are always paid online with Stripe. There is no cash-on-delivery
branch, and a frontend redirect never confirms an appointment - only a
**verified** Stripe webhook does.

### The lifecycle

| Event | `appointmentStatus` | `paymentStatus` |
|---|---|---|
| New Stripe booking | `Reserved` | `pending` |
| Verified Stripe payment | `Confirmed` | `paid` |
| Stripe session expires unpaid | `Expired` | `failed` |
| Patient cancels an unpaid reservation | `Cancelled` | `failed` |
| Consultation completed | `Completed` | `paid` |
| Late payment after the expiry | `Expired` | `refund_pending` |
| Successful late-payment refund | `Expired` | `refunded` |

A legacy `status: 'Paid'` row is **not** proof of a verified Stripe payment.

### The weekly schedule

A doctor configures their availability with `weeklyWorkingHours`, a list of
`{ day, start, end }` intervals in the doctor's **local** time. Several
intervals per weekday are allowed; two overlapping intervals of the same
weekday are rejected. The pre-existing `availability` array and the
pre-existing `workingHours` interval are left untouched and are still honoured
when no weekly configuration exists.

### Routes

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/doctor/availability` | The authenticated doctor's own configuration |
| `PUT` | `/doctor/availability` | Update the authenticated doctor's own configuration |
| `GET` | `/appointments/availability/:doctorId` | Patient-facing availability of an approved doctor |
| `POST` | `/appointments` | Book a slot and receive a Stripe Checkout URL |
| `PUT` | `/appointments/:id/cancel` | Cancel an unpaid reservation (releases the capacity) |
| `PUT` | `/appointments/:id/complete` | Mark a confirmed appointment as completed |

An availability change that would invalidate an existing Reserved or Confirmed
booking is **refused** with a `409`. The daily capacity may also not be reduced
below the number of appointments a day already holds. Existing bookings keep
their original UTC instant and their original local-date identity - they are
never rescheduled or cancelled.

The pre-existing catalogue route `GET /doctors/:doctorId/availability` keeps
working unchanged, so the current frontend contract is not affected.

`GET /appointments/availability/:doctorId` accepts
`?from=YYYY-MM-DD&days=N` (default: the next 30 days, maximum 90). It answers
with the local date, the time zone, the slot start and end, the availability
and the capacity. The **daily capacity** and the **number of distinct slots**
are always reported separately - a capacity of 20 never implies twenty
selectable times.

### Legacy appointments

Legacy rows (without an `appointmentStatus`) keep blocking their slot and
keep counting towards the daily capacity until they are explicitly resolved.
They are never silently expired, deleted, cancelled or converted.

The active-slot unique index does **not** protect a legacy slot: its partial
filter only covers the canonical lifecycle states. The booking transaction
therefore checks the legacy rows itself, inside the transaction that creates
the appointment.

* `npm run phase5:appointment-preflight` - **read only** report of the legacy
  rows, the duplicate-slot conflicts and the doctor-days that need a counter.
* `npm run phase5:appointment-backfill` - the capacity reconciliation. It is a
  **dry run by default**; `--apply` is required to write anything. The write
  is a compare-and-set, so a counter that a booking changed in the meantime is
  never overwritten.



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

# Stripe test mode (MediMart 2.0 - Phase 3)

The online medicine payment uses **Stripe TEST MODE only**. A live key
(`sk_live_...`) is rejected by the backend on purpose, and there is no
live-mode fallback.

## Required environment variables

| Variable | Purpose |
| --- | --- |
| `STRIPE_SECRET_KEY` | The test-mode secret API key. It must start with `sk_test_`. |
| `STRIPE_WEBHOOK_SECRET` | The signing secret of the webhook endpoint. |
| `STRIPE_ORDER_SUCCESS_URL` | Absolute http(s) URL a medicine-order customer returns to after paying. |
| `STRIPE_ORDER_CANCEL_URL` | Absolute http(s) URL a medicine-order customer returns to after cancelling. |
| `STRIPE_APPOINTMENT_SUCCESS_URL` | Absolute http(s) URL an appointment patient returns to after paying. |
| `STRIPE_APPOINTMENT_CANCEL_URL` | Absolute http(s) URL an appointment patient returns to after cancelling. |

The Checkout redirect URLs are **per business type**: a medicine order returns to
the order return routes and a doctor appointment returns to the appointment
return routes. A shared pair would send every medicine order back to the
appointment success route, so the two flows use separate variables.

None of them are required for cash-on-delivery orders or for the rest of the
backend. Copy `.env.example` to `.env.local` and fill the values in.

## Running the backend locally

```bash
npm install
npm start          # http://localhost:3001
```

## Forwarding webhooks with the Stripe CLI

With the Stripe CLI installed and logged in:

```bash
stripe login
stripe listen --forward-to localhost:3001/webhooks/stripe
```

The CLI prints a `whsec_...` signing secret. Put it in `STRIPE_WEBHOOK_SECRET`
and restart the backend. Register the same endpoint in the Stripe dashboard
(`https://<your-host>/webhooks/stripe`) with the events
`checkout.session.completed`, `checkout.session.async_payment_succeeded`,
`checkout.session.async_payment_failed` and `checkout.session.expired`.

Use a Stripe **test card** such as `4242 4242 4242 4242` (any future expiry
and any CVC). The card `4000 0000 0000 0341` declines the payment.

## What to test

1. **Successful payment** - place an order with `paymentMethod: "stripe"`,
   open the returned `checkoutUrl`, pay with the test card and confirm that
   `paymentStatus` becomes `paid` while `fulfillmentStatus` stays `pending`.
2. **Failed / expired checkout** - cancel the payment, or let the session
   expire, and confirm that the reserved stock is released exactly once.
   The release only happens after Stripe confirms that the Checkout Session
   expired **and** was never paid - a missing webhook alone never releases
   the reserved medicine.
3. **Late payment** - let the reservation expire and then pay the session.
   The order must move to `refund_pending` and a refund must be initiated by
   the refund job. See the background jobs below.
4. **COD isolation** - a cash-on-delivery order must never be changed by a
   Stripe event.

## Background recovery jobs

The refund retries, the expired-reservation release and the cart cleanup are
**disabled by default**. Enable the in-process scheduler explicitly:

```bash
BACKGROUND_JOBS_ENABLED=true npm start
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `BACKGROUND_JOBS_ENABLED` | disabled | Only the exact value `true` starts the scheduler. |
| `BACKGROUND_JOBS_INTERVAL_MS` | `60000` | The cycle interval (minimum `10000`). |
| `BACKGROUND_JOBS_BATCH_SIZE` | `25` | The batch size of every job (maximum `100`). |

The jobs can also be run once, manually:

```bash
node scripts/runBackgroundJobs.js
node scripts/runBackgroundJobs.js --job=refunds
node scripts/runBackgroundJobs.js --job=expired-reservations --batch-size=10
```

The script refuses to run against a production environment unless
`--allow-production` is given explicitly.

## Environment variables

See `.env.example` for the full list. The most important ones:

| Variable | Purpose |
| --- | --- |
| `MONGODB_URI` | MongoDB Atlas connection string |
| `JWT_SECRET` | Secret for the legacy session JWTs (min. 32 chars) |
| `API_KEY` | Gemini API key for `/chat` (the Medibot assistant) |
| `CLIENT_ORIGIN` | Comma-separated list of allowed browser origins |
| `GOOGLE_APPLICATION_CREDENTIALS` | Path to the service account key file |
| `FIREBASE_SERVICE_ACCOUNT` | Service account JSON (deployment alternative) |
| `SUPABASE_URL` | Supabase project URL for medical document storage |
| `SUPABASE_SECRET_KEY` | Supabase **secret** key (`sb_secret_...`) - not the publishable key |
| `SUPABASE_STORAGE_BUCKET` | Private bucket for medical documents (`health-records`) |
| `PORT` | HTTP port (defaults to `3001`) |
| `TRUST_PROXY` | Number of proxy hops to trust for client IPs |

### MediBot (the `/chat` assistant)

`POST /chat` is served by `routes/assistant.js`, which delegates every call
to the Gemini provider in `services/geminiProvider.js`. That module owns:

- **the model names** - `gemini-3.5-flash-lite` (primary) and
  `gemini-4-hydrogen` (fallback). Both are currently listed by the Gemini API
  with `generateContent` in their `supportedGenerationMethods`. The previous
  pair, `gemini-1.5-flash` and `gemini-pro`, was **retired by Google** and
  answered `404 Not Found ... is not found for API version v1beta` on every
  request, which is what produced the "Invalid or unavailable model specified"
  message in the chatbot.
- **the error classification** - an invalid API key, a retired model, an
  exhausted quota, a saturated model and a network failure are each reported
  with their own status code and their own safe, user-facing message. The
  chatbot user never sees a provider URL, an SDK stack trace or the API key.

The fallback model is only attempted when the failure is scoped to the primary
model (a retired model id, or a model that is temporarily saturated). An
invalid key, an exhausted quota and a network failure fail for the whole
project, so they are answered immediately instead of wasting a second request.
