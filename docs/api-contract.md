# MediMart 2.0 Backend API Contract

This document describes the API currently implemented in this repository. It is written for frontend and backend integrators and is based on the route registrations, controllers, middleware, models, and targeted tests in this working tree.

> **Contract status:** the endpoint inventory is complete for the routes registered by this backend. “Canonical” means the route that new frontend integrations should prefer. Legacy aliases remain callable and are listed in [Legacy routes and compatibility notes](#14-legacy-routes-and-compatibility-notes).

## 1. API overview and conventions

### 1.1 Base URL and transport

- The development server listens on `http://localhost:3001` by default (`PORT` may override it).
- Routes are mounted at the application root; there is **no `/api` prefix**. Use `/medicine_info`, not `/api/medicine_info`.
- Normal request and response bodies are JSON. Document and doctor-credential uploads use `multipart/form-data`; binary downloads are streamed responses.
- The JSON and URL-encoded body limit is 1 MB. Medical-document and doctor-credential files have a separate 10 MB per-file limit.
- The application registers 98 HTTP route entries, including public reads, protected APIs, compatibility aliases, Admin APIs, and the server-to-server Stripe webhook. The tables below cover every registered method/path pair.
- CORS is enabled only for configured browser origins. The allowed request headers are `Content-Type` and `Authorization`.

### 1.2 Authentication notation

The tables use these terms:

- **Public** — no bearer token is required.
- **Bearer** — `Authorization: Bearer <Firebase ID token or legacy session JWT>` is required.
- **Owner/Admin** — the resource owner or an account whose current MongoDB role is `Admin`.
- **User** — the current MongoDB role is exactly `User`. In this API, `User` is the patient/customer role.
- **Doctor** — the current MongoDB role is exactly `Doctor`, the account is linked to a `doctor_info` profile, and that profile is currently `approved`.
- **Approved Doctor** — used where the distinction between the account role and the profile verification status matters.

Roles come from the MongoDB `usersInfo` document on every request. Client-supplied roles, JWT role claims, and Firebase custom claims are never used for authorization.

### 1.3 Identifiers, dates, money, and enums

- MongoDB identifiers are 24-character hexadecimal ObjectId strings. Routes that explicitly validate an ObjectId enforce that form; resource routes should still be given a 24-character hexadecimal id.
- Calendar dates are `YYYY-MM-DD`. Clock times are 24-hour `HH:mm`.
- ISO timestamps are returned by Express/Mongoose as JSON date strings.
- Canonical payment amounts are integer cents. `totalAmountCents` is authoritative; `total` is a decimal string formatted from those cents. New payment and appointment flows use `currency: "usd"`.
- Canonical medicine-order payment statuses: `pending`, `paid`, `failed`, `refunded`, `refund_pending`.
- Canonical order fulfillment statuses: `pending`, `confirmed`, `shipped`, `delivered`, `cancelled`.
- Canonical appointment lifecycle statuses: `Reserved`, `Confirmed`, `Completed`, `Cancelled`, `Expired`.
- Canonical appointment payment statuses: `pending`, `paid`, `failed`, `refunded`, `refund_pending`.
- Doctor verification statuses: `pending`, `under-review`, `requires-changes`, `approved`, `rejected`, `suspended`.

### 1.4 Pagination and filters

- The shared pagination validator accepts `page >= 1` and `1 <= limit <= 100`.
- Response shapes differ by endpoint and are stated explicitly below. Do not assume a single global pagination envelope.
- Search/filter values are otherwise interpreted by the endpoint implementation. Unrecognized sort values generally leave the result in database order rather than producing a validation error.

### 1.5 Common status codes

| Status | Meaning |
|---|---|
| `200` | Successful read/update, successful idempotent replay, or a successful legacy mock operation. |
| `201` | A new resource was created (order, appointment, health record, document, consent grant, or doctor application). |
| `400` | Invalid input, unsupported payment method, invalid state transition, or invalid legacy request. |
| `401` | Missing, invalid, expired, revoked, or unresolvable bearer token. |
| `403` | Authenticated but wrong role, not the resource owner, missing consent, or missing doctor approval/profile. |
| `404` | Route/resource not found, or an ownership check deliberately conceals another user's resource. |
| `409` | Idempotency conflict, slot/capacity conflict, invalid lifecycle transition, or a canonical Stripe-only operation attempted through a legacy endpoint. |
| `413` | Uploaded file exceeds 10 MB. |
| `429` | Rate limit exceeded. |
| `500` | Unexpected server/database failure. |
| `503` | Required service/configuration is unavailable, such as Stripe or private document storage. |

### 1.6 Rate limits

| Traffic class | Limit |
|---|---|
| Login and registration | 20 per 15 minutes |
| Order creation and status changes | 30 per minute |
| Appointment booking/rescheduling/payment | 20 per minute |
| Payment attempts | 20 per minute |
| Public review submission | 10 per hour |
| Other writes | 120 per minute |

Rate-limit responses are JSON `{ "error": "..." }` with status `429`.

## 2. Authentication and token handling

### 2.1 Identity and authorization model

1. Firebase Authentication establishes identity.
2. The backend resolves that identity to the MongoDB `usersInfo` account and reads authorization from `usersInfo.role`.
3. A newly resolved Firebase identity is provisioned with role `User`.
4. A self-registration doctor applicant remains role `User` until an administrator approves the linked profile. Approval promotes the account to `Doctor` atomically with the profile status change. The separate Admin onboarding route assigns role `Doctor` immediately but still leaves the profile `pending`, so doctor-only access remains denied until approval.
5. A previously approved doctor keeps role `Doctor` when suspended, but doctor-only access is still denied because the current profile is not `approved`.
6. Patient self-service routes require role exactly `User`. A pending applicant therefore keeps patient permissions, while an approved or suspended Doctor does not.

### 2.2 Token forms

Protected routes accept either a native Firebase ID token, verified by Firebase Admin, or the legacy session JWT returned by `POST /login`. Both are sent as `Authorization: Bearer <token>`. The legacy JWT expires after one hour. Firebase tokens should be refreshed through Firebase when their own lifetime expires.

`POST /login` verifies the Firebase token before issuing the legacy JWT and requires its email to match the request email. If the verified Firebase identity has no MongoDB profile yet, the resolver provisions a least-privilege `User` account before issuing the session token.

### 2.3 Authentication endpoints

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `POST` | `/login` | Public | — | JSON: `email` (valid email), `firebaseToken` (non-empty string). | `200 { "token": "<1-hour session JWT>", "admin": <boolean> }`. `admin` is a UI hint only and grants no authority. |
| `POST` | `/users` | Public | — | JSON: `email`, `name`; optional `firebaseToken`. A `role` field is ignored. | `200 { "insertedId": "<id>", "alreadyExisted": false }` for a new account, or `200 { "alreadyExisted": true }` without an id for an existing account. New accounts always receive role `User`. |
| `GET` | `/users/me` | Bearer | Any authenticated role | None. | `200` with the current `usersInfo` document. |
| `GET` | `/users/:email` | Bearer | Owner/Admin | Path: normalized email. | `200 { "admin": <boolean>, "name": "<name>" }`; a missing user is `404 { "error": "User not found", "name": null, "admin": false }`. |
| `PUT` | `/users/admin` | Bearer | Admin | JSON: `email`. | `200 { "modifiedCount": 1 }`. Admins cannot change their own admin status (`400`); an already-admin target is `400`; an unknown target is `404`. This endpoint only promotes to Admin; there is no demotion endpoint. |

### 2.4 Authentication errors

Protected routes use these stable `code` values where applicable:

| Code | Status | Meaning |
|---|---|---|
| `TOKEN_MISSING` | `401` | No bearer token was supplied. |
| `TOKEN_INVALID` | `401` | The token is malformed or was refused. |
| `TOKEN_EXPIRED` | `401` | The token expired and may be renewed through Firebase. |
| `TOKEN_REVOKED` | `401` | Firebase revoked the identity/session. |
| `ACCOUNT_LINK_CONFLICT` | `403` | The account is linked to a different Firebase identity. |
| `ACCOUNT_EMAIL_UNVERIFIED` | `403` | The caller cannot claim the account because the Firebase email is not verified. |
| `EMAIL_TOKEN_MISMATCH` | `401` | `/login` or `/users` received a Firebase token whose email does not match the request email. |
| `AUTH_SERVICE_UNAVAILABLE` | `503` | Firebase Admin is not configured on the server. |

A missing token response is `401 { "error": "Authorization token required", "code": "TOKEN_MISSING" }`. An invalid token is `401 { "error": "Invalid authentication token", "code": "TOKEN_INVALID" }`.

## 3. Public medicine catalogue and search

These catalogue reads are public and expose catalogue data only. Catalogue mutations are Admin-only and are listed in [Admin endpoints and doctor verification](#12-admin-endpoints-and-doctor-verification).

### 3.1 Medicine catalogue endpoints

| Method | Endpoint | Authentication | Required Role | Query / path | Success response |
|---|---|---|---|---|---|
| `GET` | `/medicine_info` | Public | — | Query: `search` (case-insensitive medicine-name substring), `minPrice`, `maxPrice`, `minExcellentReview`, `category`, `top_rated`, `sort` (`price-asc`, `price-desc`, `review-desc`), `page`, `limit`. Defaults: page `1`, limit `12`. When `top_rated` is present, only the literal string `true` selects `top_rated: true`; any other present value selects `false`. | `200 { "medicines": [...], "total": <number>, "page": <number>, "pages": <number> }`. |
| `GET` | `/medicine_info/search` | Public | — | Query: required `q` (case-insensitive medicine-name substring). | `200 [...]` with matching medicine documents; no pagination envelope. Missing `q` is `400 { "error": "Search query is required" }`. This route is registered before `/medicine_info/:id`. |
| `GET` | `/medicine_info/:id` | Public | — | Path: medicine ObjectId. | `200` with the medicine document. An invalid id is `400`; an unknown id is `404`. |

A medicine document contains the stored catalogue fields such as `_id`, `medicine_name`, `image_url`, `price`, `composition`, `uses`, `side_effects`, `manufacturer`, `category`, `excellent_review_percent`, `top_rated`, `onHand`, and `reservedStock`. `onHand` is the verified available stock and `reservedStock` is the quantity committed to non-cancelled orders.

### 3.2 Public doctor catalogue

The doctor catalogue is public, but self-registration applicants are hidden until approval. Existing administrator-created catalogue profiles remain visible under the implemented compatibility rule.

| Method | Endpoint | Authentication | Required Role | Query / path | Success response |
|---|---|---|---|---|---|
| `GET` | `/doctor_info` | Public | — | Query: `search`, `minPrice`, `maxPrice`, `minRating`, `specializations` (case-insensitive substring), `availability` (a weekday name), `sort` (`fee-asc`, `fee-desc`, `rating-desc`), `page`, `limit`. Defaults: page `1`, limit `6`. | `200 { "doctors": [...], "total": <number>, "page": <number>, "pages": <number> }`. |
| `GET` | `/doctor_info/search` | Public | — | Query: required `q` (case-insensitive doctor-name substring). | `200 [...]` with matching public doctor documents; no pagination envelope. |
| `GET` | `/doctor_info/:id` | Public | — | Path: doctor-profile ObjectId. | `200` with the public doctor document. Invalid id is `400`; unavailable/unknown id is `404`. |
| `GET` | `/doctor_info/specializations` | Public | — | None. | `200 [...]` with distinct specialization strings. This route is registered before `/doctor_info/:id`. |

Public doctor documents expose the serialized public catalogue profile and include `specialization` and `specialty` aliases of `specializations`. Credential documents, the medical licence number, and `applicationSubmittedAt` are removed by the model's public serialization; other stored catalogue/profile fields follow the doctor model.

#### The public availability surface

The three public doctor endpoints (`GET /doctor_info`, `GET /doctor_info/search`, `GET /doctor_info/:id`) all carry the same availability information:

| Field | Type | Meaning |
|---|---|---|
| `weeklyWorkingHours` | `[{ "day": "<weekday>", "start": "HH:mm", "end": "HH:mm" }]` | The canonical weekly schedule the doctor configured in the dashboard (`PUT /doctor/availability`). Empty when no schedule is configured. |
| `timeZone` | `string` or `null` | The doctor's stored IANA time-zone identifier. It stays `null` for a profile that never configured one — no zone is invented for the visitor. |
| `slotDurationMinutes` | `number` | The effective length of one selectable appointment slot. |
| `availability` | `string[]` | The LEGACY weekday-name array. It is passed through unchanged and is still empty for a doctor who configured their schedule in the dashboard, so a client that reads it must keep falling back to `weeklyWorkingHours`. |

The `availability` query filter of `GET /doctor_info` matches a weekday name against BOTH representations of "works on that weekday": the legacy `availability` array and the `day` of a `weeklyWorkingHours` entry. A doctor who configured their schedule in the dashboard is therefore reachable through the directory filter.

## 4. Patient cart and medicine orders

Cart and order routes are protected by `requireAuth` and `requirePatient`; the current MongoDB role must be exactly `User`. A pending doctor applicant still has those patient permissions. A Doctor or Admin does not.

### 4.1 Cart endpoints

The cart belongs to `req.user.email`; a request cannot select another customer's cart.

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/cart` | Bearer | User | None. | `200 [...]` with the cart items, or `[]` if the customer has no cart. |
| `POST` | `/cart` | Bearer | User | JSON: required `productId` (string), `medicineName` (string), `price` (non-negative number); optional `image_url`; optional `quantity` (integer ≥ 1, default `1`). | `200 [...]` with the updated cart items. If the same `productId` already exists, its quantity is incremented. |
| `PUT` | `/cart` | Bearer | User | JSON: required `items` (non-empty array). Each item requires `productId`, integer `quantity` ≥ 1, `medicineName`, and non-negative `price`; `image_url` is optional. Although the request validator marks `medicineName` and `price` optional, the persisted cart model requires them, so clients must send them for the replacement to save successfully. | `200 [...]` with the replacement cart items. |
| `DELETE` | `/cart` | Bearer | User | None. | `200 { "message": "Cart cleared" }`. |

A cart item also receives backend-managed `lineId` and `lineVersion` fields. Cart prices are display data only: checkout re-reads the medicine catalogue and ignores the cart price.

### 4.2 Place a medicine order

#### Canonical frontend contract: COD only

The **approved MediMart product requirement is Cash on Delivery only**. The frontend must send:

```json
{
  "email": "<authenticated user's email>",
  "name": "<delivery name>",
  "phoneNumber": "<delivery phone>",
  "address": "<delivery address>",
  "paymentMethod": "cod"
}
```

Do not expose Stripe as a medicine-order checkout option. The backend's existing Stripe medicine capability is technical functionality only; it is not product approval to offer Stripe for medicine orders.

#### Current backend implementation

`POST /orders` currently accepts both `cod` and `stripe`, and defaults to `cod` when `paymentMethod` is omitted. This differs from the approved frontend contract above. The frontend should always send `cod` explicitly.

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `POST` | `/orders` | Bearer | User | JSON: required `email`, `name`, `phoneNumber`, `address`; optional `paymentMethod` (`cod` or `stripe`; backend default `cod`); optional `idempotencyKey` (or `Idempotency-Key` header, 8–200 printable characters). Legacy `items` and `total_price` may be sent for compatibility but are ignored. | New order: `201`; idempotent replay: `200`. Body: `orderId`, `paymentMethod`, `paymentStatus`, `fulfillmentStatus`, `currency`, `totalAmountCents`, `total`, and `order` (the order snapshot). A Stripe request additionally has `stripeSessionId` and `checkoutUrl`. |

Important order behavior:

- The order is built from the authenticated customer's cart. Client-supplied medicine names, prices, totals, customer id, and stock are never authoritative.
- The body `email`, when supplied, must equal the authenticated customer's email; otherwise `403 { "error": "Unauthorized to place an order for this email" }`.
- A COD order starts with `paymentMethod: "cod"`, `paymentStatus: "pending"`, `fulfillmentStatus: "pending"`, and `status: "Pending"`.
- The server calculates the total from current catalogue prices in integer cents and reserves inventory atomically with order creation.
- An empty cart is `400` with code `order/empty-cart`. Unknown/unverified/out-of-stock medicine and insufficient stock are stock errors, normally `409` with a `stock/...` code. A medicine removed from the catalogue is `404` with `order/medicine-missing`.
- A supplied idempotency key is scoped to the customer. The same key with the same effective request returns the original order with `200`; the same key with a different delivery/payment request is `409` with `order/idempotency-conflict`.
- If no key is supplied, the backend generates one for that request. Frontends should still send a stable key so retries do not create duplicate orders.
- The purchased cart lines are removed only after the order is durable. Cleanup failure does not undo the order.

Example COD response (illustrative values only):

```json
{
  "orderId": "…",
  "paymentMethod": "cod",
  "paymentStatus": "pending",
  "fulfillmentStatus": "pending",
  "currency": "usd",
  "totalAmountCents": 2000,
  "total": "20.00",
  "order": {
    "_id": "…",
    "email": "patient@example.com",
    "name": "Buyer",
    "phoneNumber": "+15550104242",
    "address": "1 Example Street",
    "items": [
      {
        "productId": "…",
        "medicineName": "Paracetamol",
        "quantity": 2,
        "price": 10
      }
    ],
    "totalAmountCents": 2000,
    "currency": "usd",
    "paymentMethod": "cod",
    "paymentStatus": "pending",
    "fulfillmentStatus": "pending",
    "status": "Pending",
    "order_date": "…"
  }
}
```

### 4.3 Read orders

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/orders/:id` | Bearer | Owner/Admin | Path: order ObjectId. | `200` with `_id`, `email`, `name`, `phoneNumber`, `status`, `address`, `items`, and `total_price`. |
| `GET` | `/orders/:email` | Bearer | Owner/Admin | Path: customer email. | `200 [...]` with that customer's order documents. Use the order-id endpoint for a specific order. |
| `GET` | `/orders` | Bearer | Admin | Query: `page`, `limit`. Defaults: page `1`, limit `10`. | `200 { "orders": [...], "total": <number>, "pages": <number> }`. |

The plural route is registered in this order: `GET /orders/:id` first, then the singular legacy alias `GET /order/:id`, and finally `GET /orders/:email` after the router export statement. The id handler calls `next()` for a non-ObjectId value, allowing the email handler to run. Express still treats `/orders/:id` and `/orders/:email` as the same path shape, so the email route works only through that fall-through behavior; it is a compatibility route, not the preferred single-order contract.

`GET /orders/:id` returns a legacy-shaped summary and does not expose `paymentStatus`, `fulfillmentStatus`, `totalAmountCents`, or Stripe references. `GET /orders/:email` returns raw order documents, and the `GET /orders` Admin list also returns raw order documents; both therefore include the canonical fields.

### 4.4 Medicine order invoices

A medicine order can have ONE invoice. It is created on the backend only and it never influences the payment state in any direction.

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/orders/invoice/:orderId` | Bearer | Owner/Admin | Path: order ObjectId. | `200 { "invoiceId": "…", "invoiceNumber": "MO-…", "orderId": "…", "amountCents": <n>, "total": "…", "currency": "usd", "paymentMethod": "cod"\|"stripe", "paymentStatus": "pending"\|"paid"\|…, "paymentStatusLabel": "PENDING"\|"PAID"\|…, "generationStatus": "pending"\|"generating"\|"completed"\|"failed", "generatedAt": <iso>\|null, "orderDate": <iso>\|null, "downloadUrl": "/orders/invoice/<orderId>/download" }`. |
| `GET` | `/orders/invoice/:orderId/download` | Bearer | Owner/Admin | Path: order ObjectId. | `200` with the PDF bytes (`Content-Type: application/pdf`, `Content-Disposition: attachment`). |
| `POST` | `/admin/order-invoices/:orderId/retry` | Bearer | Admin | Path: order ObjectId; empty body. | `200 { "status": "completed", "orderId": "…", "invoiceId": "…", "invoiceNumber": "MO-…", "generationStatus": "completed", "paymentStatus": "…" }`. A concurrent attempt answers `202`. |

Authorization:

- The owner is the customer of the ORDER. The stored `customerId` is the authority and the stored `email` is the fallback for a legacy order. Another customer is refused with `403`; an unauthenticated request is `401`.
- An administrator may read and download any invoice, exactly like the existing order read route.
- The private storage key, the storage bucket, the storage provider and every storage URL are never exposed. The PDF is streamed through the authenticated backend endpoint.

When an invoice exists:

- A **Stripe** order receives one ONLY after the backend VERIFIED the payment through the Stripe webhook (or through the Stripe reconciliation worker, which verifies the Checkout Session against Stripe itself). A browser redirect never produces one, and an unpaid Stripe order never gets one. The invoice then states `PAID`.
- A **COD** order receives one as soon as it is created. The invoice then states `PENDING`. When the administrator records the cash collection through `POST /orders/:id/mark-cod-paid`, the invoice is re-rendered and states `PAID`.
- The reported `paymentStatus` is always the CURRENT authoritative state of the ORDER, so the metadata can never claim a state the order does not have. A published PDF that documents a state the order has moved past is re-rendered before it is streamed.
- A legacy order (one without a `paymentMethod`) never has an invoice.

Generation is idempotent: one invoice document per order is enforced by a unique index, and every generation attempt owns its own storage key, so two concurrent deliveries can never create two invoices and a stale attempt can never overwrite a newer one. An invoice failure NEVER changes the order's payment state and never fails the payment webhook; it is recorded on the invoice and recovered through the administrator retry endpoint or a later webhook delivery.

The invoice PDF carries the MediMart business identity, the invoice number, the order reference, the invoice and order dates, the customer name, email and phone, the shipping address, a table of the ordered medicines with their quantities, unit prices and line totals, the subtotal, the grand total, the currency, the payment method, the payment status and the payment reference. A medicine order has no shipping charge, no discount and no tax - the order does not store them, so the invoice never invents them.

### 4.5 Cancel or update fulfillment

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `PUT` | `/orders/:id` | Bearer | Admin | JSON: preferred `fulfillmentStatus` (`pending`, `confirmed`, `shipped`, `delivered`, `cancelled`). Legacy `status` (`Pending`, `Shipped`, `Paid`) is also accepted; on a canonical order `Pending`/`Shipped` map to fulfillment values, while `Paid` is refused. | Canonical order: `200 { "modifiedCount": 1, "orderId": "…", "fulfillmentStatus": "…", "paymentStatus": "…" }`. Legacy order with `status: "Paid"`: `200 { "modifiedCount": 1 }`; other legacy status/fulfillment updates use the canonical response envelope. |
| `DELETE` | `/orders/:id` | Bearer | Owner/Admin | Path: order ObjectId; no body. | Canonical order: `200 { "message": "Order cancelled successfully", "orderId": "…", "fulfillmentStatus": "cancelled", "paymentStatus": "…", "stockReleased": <boolean> }`. Legacy order: `200 { "message": "Order cancelled successfully" }` after hard deletion. |

Fulfillment and payment are separate:

- A canonical order cannot be marked paid through fulfillment. `status: "Paid"` is refused with `400` and code `order/payment-not-fulfillment`; `status: "Pending"`/`"Shipped"` are compatibility aliases for fulfillment `pending`/`shipped`.
- Allowed canonical transitions are `pending → confirmed → shipped → delivered`; `pending` or `confirmed → cancelled`. Invalid transitions are `409` with `order/invalid-fulfillment-transition`.
- Shipping consumes the reservation; cancellation releases it back to available stock exactly once.
- A paid canonical order cannot be cancelled because no automatic refund is performed; it is `409` with `order/already-paid`. A shipped/delivered order is `409` with `order/already-fulfilled`.
- Cancellation is idempotent: a repeated canonical cancellation returns `200` with `stockReleased: false`.

## 5. Medicine order payment and COD behavior

### 5.1 Payment state model

Payment and fulfillment are independent for canonical orders:

- `paymentStatus`: `pending → paid` for COD after collection, or `pending → failed` after a failed Stripe checkout.
- `fulfillmentStatus`: `pending → confirmed → shipped → delivered`, or `pending/confirmed → cancelled`.
- The legacy `status` field remains for compatibility (`Pending`, `Shipped`, sometimes `Paid`) but is not proof of a verified payment for canonical records.

### 5.2 COD collection is Admin-only

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `POST` | `/orders/:id/mark-cod-paid` | Bearer | Admin | Path: order ObjectId; empty body. | `200 { "orderId": "…", "paymentStatus": "paid", "paymentMethod": "cod", "fulfillmentStatus": "…", "paidAt": "…" }`. |

This is the only way a COD order becomes paid. It changes only `paymentStatus` and its audit fields; it does not change fulfillment or inventory. A non-COD order is `400` with `order/not-cod`; an already-paid order is `409` with `order/already-paid`; a cancelled/non-payable order is `409` with `order/cancelled` or `order/not-payable`.

### 5.3 Backend Stripe capability (not approved medicine checkout)

For completeness, the current `POST /orders` implementation also accepts `paymentMethod: "stripe"`. It creates a real Stripe Checkout Session, returns `stripeSessionId` and `checkoutUrl`, and initially has `paymentStatus: "pending"`. Only a verified Stripe webhook changes it to `paid`. Missing Stripe configuration is `503` with code `stripe/not-configured`; a Checkout API failure is `502` with `stripe/request-failed`. If Stripe creates a session but its association cannot be persisted, the current route returns the generic `500 { "error": "Error placing order" }`; it preserves the pending order/stock reservation so the same idempotency key can recover the session.

**Checkout redirect URLs are per business type.** A medicine-order Checkout Session carries `success_url` = `STRIPE_ORDER_SUCCESS_URL` and `cancel_url` = `STRIPE_ORDER_CANCEL_URL`; a doctor appointment carries `success_url` = `STRIPE_APPOINTMENT_SUCCESS_URL` and `cancel_url` = `STRIPE_APPOINTMENT_CANCEL_URL`. A business-specific variable is never covered by the legacy shared `STRIPE_SUCCESS_URL` / `STRIPE_CANCEL_URL` pair: a missing one is a configuration error, not a silent redirect to the other business type's return route. A medicine order therefore returns to `/orders/payment/success` and an appointment returns to `/appointments/payment/success`.

**Frontend requirement:** do not expose or call this medicine-order Stripe path. Medicine checkout must remain COD only. This backend capability is not product approval.

### 5.4 Legacy payment attempt endpoint

`POST /payments` is a legacy validation-only endpoint. It is User-only and checks that the order exists, belongs to the caller, is not already legacy-`Paid`, and that the supplied amount equals `total_price`. It returns:

```json
{ "success": true, "orderId": "…", "amount": 10 }
```

It does **not** mutate `paymentStatus`, confirm a Stripe payment, or mark a COD order paid. It is not part of the canonical medicine payment flow.

### 5.5 Voucher endpoint

`POST /vouchers/apply` is User-only. Body: required `code`. The implementation recognizes `rimonsir` (10% discount) and `project_x` (20%); success is `200 { "discount": 0.1 }` or `200 { "discount": 0.2 }`. An unknown code is `400 { "error": "Invalid voucher code" }`. The endpoint calculates/returns a mock discount and does not persist it to an order.

## 6. Doctor registration and application lifecycle

### 6.1 Applicant endpoints

The applicant is always resolved from the verified bearer token. No request body or query parameter can select another applicant. The route itself does not assign or change the Doctor role; the intended self-registration flow starts with an ordinary `User`, which is promoted only on approval.

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `POST` | `/doctor/application` | Bearer | Any authenticated account; intended for a User applicant | `multipart/form-data`. Text: required `name`; optional `licenseNumber` (2–64 characters, normalized to uppercase), `qualifications`, `specializations`, `experience` (integer 0–80), `contact` (10–15 digit phone), `hospital`, `location`. Files: zero to five `credentials` parts. | `201 { "applicationId": "…", "verificationStatus": "pending", "applicationSubmittedAt": "…", "credentialsSubmitted": <boolean> }`. |
| `GET` | `/doctor/application/status` | Bearer | Any authenticated account; intended for a User applicant | None. | `200 { "verificationStatus": "…", "applicationSubmittedAt": "…", "applicationNote": "<admin note>", "credentialsSubmitted": <boolean>, "credentialCount": <number> }`; no application is `404`. |
| `POST` | `/doctor/application/resubmit` | Bearer | Any authenticated account; intended for a User applicant | Same multipart fields as initial submission. New credential files replace old files; omitting files retains the existing credentials. | `200` with the applicant status payload. The status becomes `pending` and `applicationSubmittedAt` is refreshed. |

Application rules:

- A second application for the same account is `409`.
- A duplicate normalized licence number is `409`.
- Unknown fields such as `role`, `userId`, `verificationStatus`, or `credentialDocuments` are rejected with `400`.
- Credential storage keys are backend-generated and are never returned. Licence numbers are private to the applicant and reviewing Admin.
- Files may be PDF, JPEG, PNG, or WEBP; each file is limited to 10 MB. MIME type and file signature are both checked. Unsupported type/signature is `400`; oversized file is `413`.
- Resubmission is allowed only from `requires-changes` or `rejected`. Other states are `403` with the current `verificationStatus`.

### 6.2 Verification lifecycle

| Status | Applicant permissions | Doctor-only permissions | Resubmission |
|---|---|---|---|
| `pending` | Remains `User` while an unapproved applicant. | Denied. | No. |
| `under-review` | Remains `User` for a never-approved applicant. | Denied. | No. |
| `requires-changes` | Remains `User` for a never-approved applicant. | Denied. | Yes. |
| `approved` | Account is promoted to `Doctor`. | Allowed when the account is linked to this approved profile. | No. |
| `rejected` | Remains `User` for a never-approved applicant. | Denied. | Yes. |
| `suspended` | A previously approved account keeps role `Doctor`, but current profile status blocks access. | Denied. | No. |

Approval changes the profile status and account role in one MongoDB transaction. If transactions are unavailable, the operation fails with `503` and neither change is committed.

## 7. Doctor dashboard and appointment management

All routes in this section require an **approved, linked Doctor**. The doctor identity and catalogue profile are resolved exclusively from the token; caller-supplied doctor ids are ignored.

### 7.1 Own professional profile and availability

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/doctor/profile` | Bearer | Doctor | None. | `200` with `_id`, `name`, own `email`, professional fields, `specialization`/`specialty` aliases, verification fields, `profileComplete`, and `profileCompletion`. Credential storage, licence number, Firebase uid, and account linkage are not returned. |
| `GET` | `/doctor/availability` | Bearer | Doctor | None. | `200 { "timeZone": "…", "weeklyWorkingHours": [...], "slotDurationMinutes": <number>, "dailyCapacity": <number>, "availability": [...], "workingHours": { "start": "…", "end": "…" } }`. |
| `PUT` | `/doctor/availability` | Bearer | Doctor | JSON: optional `timeZone` (valid IANA identifier), `weeklyWorkingHours` (array of `{ "day", "start", "end" }`), `slotDurationMinutes` (one of 15, 30, 45, 60, 90, 120), `dailyCapacity` (integer 1–20). | `200` with the same availability payload. |

Availability rules:

- Unknown fields, including `consultation_fee`, `role`, or `verificationStatus`, are refused with `400` and code `appointment/unexpected-field`.
- Weekday names are `Sunday` through `Saturday`; times are `HH:mm`; an interval must end after it starts; overlapping intervals for one day are refused with `appointment/overlapping-working-hours`.
- A change that would invalidate a `Reserved` or `Confirmed` appointment is `409` with `appointment/availability-conflicts` and a `conflicts` array.
- Daily capacity cannot be reduced below the number of appointments already booked on a day; that is `409` with `appointment/capacity-conflicts`.

### 7.2 Dashboard overview

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/doctor/dashboard/overview` | Bearer | Doctor | None. | `200` with verification state, profile completion, appointment/consent counters, and `appointmentsByStatus`; the fields are shown below. |

`GET /doctor/dashboard/overview` requires a Doctor. It returns `200`:

```json
{
  "verificationStatus": "approved",
  "verifiedAt": "…",
  "profileComplete": true,
  "profileCompletion": 100,
  "counts": {
    "appointments": 4,
    "appointmentsPending": 3,
    "appointmentsPaid": 1,
    "appointmentsUpcoming": 3,
    "appointmentsToday": 1,
    "consentingPatients": 1
  },
  "appointmentsByStatus": { "Pending": 3, "Paid": 1 }
}
```

All appointment counters are scoped to the authenticated doctor's catalogue profile. The `appointmentsPending`/`appointmentsPaid` counters group the legacy appointment `status` field (`Pending`/`Paid`), not the canonical `appointmentStatus`; canonical confirmed appointments therefore remain in the legacy `Pending` group. The consenting-patient count includes only active, unexpired grants. No patient identity or health record appears in this response.

### 7.3 Doctor appointment list

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/doctor/appointments` | Bearer | Doctor | Query: `page` (default `1`), `limit` (default `10`, maximum `100`), `status` (`Pending` or `Paid`, case-insensitive), `startDate` and `endDate` (inclusive `YYYY-MM-DD`), `sort` (`date_asc` default or `date_desc`). | `200 { "appointments": [...], "pagination": { "page": 1, "limit": 10, "total": 2, "totalPages": 1 } }`. |
| `GET` | `/doctor/appointments/:id` | Bearer | Doctor | Path: appointment ObjectId. | `200` with `_id`, `doctorId`, `userEmail`, `date`, `time`, `status`, `appointmentStatus`, `paymentStatus`, and `patient` (`{ "name", "email" }` or `null`). |

The list is scoped to the authenticated doctor's catalogue profile. A doctor id in the query string cannot widen that scope. A malformed id is `400`; an appointment belonging to another doctor is returned as `404`, exactly like an unknown id.

Both routes report the canonical `appointmentStatus` next to the legacy `status` field:

| Field | Values | Meaning |
|---|---|---|
| `appointmentStatus` | `Reserved`, `Confirmed`, `Completed`, `Cancelled`, `Expired`, or `null` | The authoritative BOOKING state. It is written by the server only: a booking starts as `Reserved` and the verified Stripe webhook moves it to `Confirmed`. It is never derived from `status` or from `paymentStatus`, and an appointment that predates the lifecycle reports `null`. |
| `status` | `Pending`, `Paid` | The LEGACY field. It keeps its historical meaning and is never written by the payment transition, so a canonically confirmed appointment still reports `Pending` here. |
| `paymentStatus` | `pending`, `paid`, `failed`, `refunded`, `refund_pending`, or `null` | The canonical PAYMENT state, written only by the verified Stripe payment transition. It is never inferred from `status` or from `appointmentStatus`. |

The `/doctor/appointments` routes are read-only. A Doctor can complete a canonical appointment through `PUT /appointments/:id/complete`, but there is no mutation under `/doctor/appointments` itself. The `patient` block contains only display name/email resolved from the stored appointment email; it contains no role, Firebase uid, or health-record data.

## 8. Patient appointment booking and payment

### 8.1 Canonical availability

| Method | Endpoint | Authentication | Required Role | Query / path | Success response |
|---|---|---|---|---|---|
| `GET` | `/appointments/availability/:doctorId` | Public | — | Path: doctor-profile ObjectId. Query: `from` or `startDate` (`YYYY-MM-DD`), `days` (default `30`, capped at `90`). | `200` with the availability document described below. Only an `approved` doctor is returned; otherwise `404` with `appointment/doctor-not-available`. |

The canonical availability response separates selectable slots from capacity:

```json
{
  "doctorId": "…",
  "timeZone": "Asia/Dhaka",
  "slotDurationMinutes": 60,
  "dailyCapacity": 20,
  "range": { "from": "2026-03-02", "to": "2026-03-08", "days": 7 },
  "days": [
    {
      "date": "2026-03-02",
      "weekday": "Monday",
      "timeZone": "Asia/Dhaka",
      "slotCount": 8,
      "availableSlotCount": 8,
      "capacity": 20,
      "booked": 0,
      "remaining": 20,
      "fullyBooked": false,
      "slots": [
        {
          "time": "09:00",
          "endTime": "10:00",
          "start": "2026-03-02T03:00:00.000Z",
          "end": "2026-03-02T04:00:00.000Z",
          "timeZone": "Asia/Dhaka",
          "utcOffsetMinutes": 360,
          "ambiguous": false
        }
      ]
    }
  ]
}
```

`capacity` is the maximum appointments per doctor-day; `slotCount` is the number of distinct generated times. One does not imply the other. The response contains no patient information.

### 8.2 Canonical booking: Stripe only

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `POST` | `/appointments` | Bearer | User | JSON: required `doctorId` (ObjectId), `time` (`HH:mm`); one of `date` or `localDate` (`YYYY-MM-DD` doctor's local date); optional `userEmail` (must equal the authenticated email); optional `paymentMethod: "stripe"`; required idempotency key (body `idempotencyKey` or `Idempotency-Key` header, 8–200 printable characters). | New booking: `201`; idempotent replay: `200`. Body: `insertedId`, `appointmentId`, `appointmentStatus`, `paymentStatus`, `paymentMethod`, `currency`, `totalAmountCents`, `total`, `stripeSessionId`, `checkoutUrl`, local slot fields, `reservationExpiresAt`, and `appointment`. |

Appointment payment is canonical **Stripe only**:

- The canonical flow has no COD branch. Omitting `paymentMethod` still creates a Stripe appointment.
- Submitting `paymentMethod: "cod"` returns `400`:

  ```json
  {
    "error": "Appointments can only be paid online with Stripe.",
    "code": "appointment/cod-not-allowed"
  }
  ```

- Submitting any other unsupported non-empty payment method receives the same `400` response and code.
- The backend creates `appointmentStatus: "Reserved"` and `paymentStatus: "pending"`. It is **not confirmed** by the frontend redirect. Only a verified Stripe webhook moves it to `Confirmed` and `paid`; an unpaid session expiry is `Expired`/`failed`, and a late payment is refunded rather than confirmed.
- The consultation fee comes from the current doctor profile. Client fee, total, payment status, appointment status, capacity, and slot availability are not authoritative.
- The same idempotency key with the same effective booking returns the original appointment and Checkout Session with `200`; a different effective booking is `409` with `appointment/idempotency-conflict`.
- A missing/invalid idempotency key is `400` with `appointment/invalid-idempotency-key`.
- An unavailable slot is `409` with `appointment/slot-not-available`; a full doctor-day is `409` with `appointment/day-full`; an invalid fee is `409` with `appointment/invalid-fee`.
- A local time that does not exist because of a daylight-saving transition is `409` with `appointment/nonexistent-local-time`.
- A Stripe Checkout API failure is `502` with `stripe/request-failed`. If Stripe creates a session but its association cannot be persisted, the response is `503` with `stripe/session-persistence-failed` and the appointment/capacity reservation is retained for recovery.
- The Checkout Session carries `success_url` = `STRIPE_APPOINTMENT_SUCCESS_URL` and `cancel_url` = `STRIPE_APPOINTMENT_CANCEL_URL`, so an appointment returns to `/appointments/payment/success` and never to the medicine-order return route.
- If Stripe is not configured, this canonical route currently reaches the generic error handler and returns `500 { "error": "Error creating appointment" }`; it does not return the `503` shape used by the medicine-order Stripe route.

### 8.3 Patient/Admin appointment reads and lifecycle

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/appointments` | Bearer | Admin | Query: `page`, `limit`. Defaults: page `1`, limit `10`. | `200 { "appointments": [...], "total": <number>, "pages": <number> }` with raw appointment documents. |
| `GET` | `/appointments/:id` | Bearer | Owner/Admin | Path: appointment ObjectId. | `200` with `_id`, `doctorId` (populated with `name` and `consultation_fee` on this read route), `userEmail`, `date`, `time`, `localDateKey`, `localEndTime`, `timeZone`, `utcOffsetMinutes`, canonical lifecycle/payment fields (`appointmentStatus`, `paymentStatus`, `paymentMethod`, `currency`, `totalAmountCents`, `total`, `reservationExpiresAt`, `paymentVerifiedAt`, `cancellationStatus`), and legacy `status`. |
| `GET` | `/appointments/:userEmail` | Bearer | Owner/Admin | Path: patient email. | `200 [...]` with that patient's appointment payloads using the same fields as the id route; `doctorId` is populated with `name` and `consultation_fee`. |
| `PUT` | `/appointments/:id/cancel` | Bearer | Owner/Admin | Path: appointment ObjectId. Body validation currently requires `date` (ISO date) and `time` (`HH:mm`) even though the canonical handler does not use them. | `200 { "cancelled": true, "appointment": { ... } }`. |
| `PUT` | `/appointments/:id/complete` | Bearer | Doctor (must be the appointment's doctor) | Path: appointment ObjectId. Body validation currently requires `date` and `time` even though the handler does not use them. | `200 { "completed": true, "appointment": { ... } }`. |
| `DELETE` | `/appointments/:id` | Bearer | Owner/Admin | Path: appointment ObjectId. | Canonical: `200 { "cancelled": true, "appointment": { ... } }`; legacy: `200 { "deletedCount": 1 }`. |
| `DELETE` | `/appointment/:id` | Bearer | Owner/Admin | Same as plural route. | Legacy singular alias of `DELETE /appointments/:id`. Prefer the plural route. |

Appointment id/email overlap is handled like orders: `GET /appointments/:id` is registered first and calls `next()` for a non-ObjectId, allowing `GET /appointments/:userEmail` to handle an email. Prefer the id route for one appointment.

Cancellation rules:

- A canonical unpaid `Reserved` appointment becomes `Cancelled` and `failed`, and its capacity is released exactly once.
- A paid appointment cannot be cancelled by this endpoint; it is `409` with `appointment/already-paid`. A refund must be requested separately.
- A legacy appointment (no canonical `appointmentStatus`) cannot be cancelled through `PUT /appointments/:id/cancel`; it is `409` with `appointment/legacy-appointment`. It retains historical hard-delete behavior through `DELETE`.
- Completion requires a canonical `Confirmed` and `paid` appointment; otherwise `409` with `appointment/not-completable`. Completed appointments keep consuming capacity.

### 8.4 Appointment invoices

An invoice is the receipt of a **verified** appointment payment. It is created on the backend only, after the Stripe payment transaction has committed, and it never influences the payment state in any direction.

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/appointments/invoice/:appointmentId` | Bearer | Owner/Admin | Path: appointment ObjectId. | `200 { "invoiceId": "…", "invoiceNumber": "…", "appointmentId": "…", "amountCents": <number>, "total": "<decimal>", "currency": "usd", "paymentReference": "<stripe session id>", "paymentStatus": "paid", "generationStatus": "pending\|generating\|completed\|failed", "generatedAt": <timestamp-or-null>, "downloadUrl": "/appointments/invoice/<id>/download" }`. |
| `GET` | `/appointments/invoice/:appointmentId/download` | Bearer | Owner/Admin | Path: appointment ObjectId. | `200` streams the invoice PDF as an attachment with `Cache-Control: no-store, private`. |
| `POST` | `/admin/invoices/:appointmentId/retry` | Bearer | Admin | Path: appointment ObjectId; empty body. | `200 { "status": "completed\|already-completed", "appointmentId": "…", "invoiceId": "…", "invoiceNumber": "…", "generationStatus": "completed" }`. A generation that is already running answers `202 { "status": "in-progress", … }`. |

Invoice rules:

- The invoice is resolved **through the appointment**. The caller must be the **patient** of that appointment: the stored `userId` is the authority and the stored `userEmail` is the fallback for a legacy booking. Another patient and a doctor are both refused with `403`. An administrator is allowed, which is the same exception the existing appointment read route grants.
- The response **never** contains a storage key, a bucket name, a storage provider, a public URL or a signed URL. The `downloadUrl` is an application endpoint; the bytes are streamed through the backend from the private Supabase bucket.
- Only a **completed** invoice is downloadable. An invoice that is still `pending`, `generating` or `failed` answers `409` with `invoice/not-ready`. An appointment without an invoice answers `404` with `invoice/not-found`.
- `POST /admin/invoices/:appointmentId/retry` requires the `Admin` role. It verifies that the appointment is `Confirmed` **and** `paid`, and it never reprocesses the Stripe payment and never changes the appointment's lifecycle or payment state. An appointment that is not confirmed and paid answers `409` with `invoice/appointment-not-paid`.
- There is exactly **one invoice per appointment**. A unique index on `appointmentId` enforces it, and the invoice number is the full appointment ObjectId hex string with its own unique index.
- Every generation attempt owns a unique storage key (`invoices/<appointmentId>/<generationAttemptId>.pdf`). A reclaimed attempt can therefore never overwrite the PDF of a newer attempt, and an older attempt can never replace the published invoice.

### 8.5 Legacy reschedule and payment compatibility

`PUT /appointments/:id` is an Owner/Admin legacy reschedule endpoint. It requires JSON `date` (ISO date) and `time` (`HH:mm`), checks for an exact doctor/date/time duplicate, and returns `200 { "modifiedCount": 1 }`. A duplicate is `400 { "error": "This time slot is already booked. Please choose another time." }`.

`PUT /appointments/:id/pay` is an Owner/Admin legacy mock-payment endpoint. Its shared validation currently requires body `date` (ISO date) and `time` (`HH:mm`) even though the handler does not use them. For a canonical appointment it always refuses the request with:

```json
{
  "error": "This appointment can only be paid through Stripe.",
  "code": "appointment/stripe-only-payment"
}
```

That response is HTTP `409`. For a legacy appointment without `appointmentStatus`, the endpoint writes only the legacy `status: "Paid"` field and returns `200 { "modifiedCount": 1 }`. It does not establish canonical payment, does not confirm the appointment, and must not be used as the Stripe flow. This legacy behavior is separate from the canonical Stripe-only appointment flow.

### 8.6 Stripe webhook

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `POST` | `/webhooks/stripe` | Stripe signature (not a user bearer token) | Server-to-server | Raw `application/json` body plus required `Stripe-Signature` header. | `200 { "received": true, "status": "paid" }` for a settled payment; other implemented statuses are described below. |

`POST /webhooks/stripe` is not a frontend API. It is mounted before the JSON parser so Stripe's exact raw bytes can be signature-verified.

- Invalid/missing signature: `400` with `webhook/invalid-signature`.
- Verified event: `200 { "received": true, "status": "paid" }` for a settled payment; other implemented statuses include `awaiting-payment`, `released`, `duplicate`, `late-payment`, and `ignored`.
- A retryable business failure is `500`; a rejected event is `400`; missing Stripe configuration is `503`.
- An appointment invoice is generated **after** the payment transaction has committed, so an invoice failure can neither roll back nor delay the confirmed payment. A failed invoice never turns a successful payment webhook into a failure; it is recovered through `POST /admin/invoices/:appointmentId/retry` or by a later delivery of the same event.

## 9. Patient health profiles and records

Every route in this section is Bearer + User only. The patient id is always `req.user._id`; no patient id may be supplied in a body or query. A Doctor or Admin receives `403 { "error": "Unauthorized: Patient access required" }`.

### 9.1 Overview and profile

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/health-records/overview` | Bearer | User | None. | `200 { "profileComplete": <boolean>, "profileCompletion": <0-100>, "counts": { "medicalHistory": <n>, "allergies": <n>, "documents": <n>, "prescriptions": <n>, "consultations": <n>, "activeAccessGrants": <n> }, "lastUpdatedAt": <timestamp-or-null> }`. |
| `GET` | `/health-records/profile` | Bearer | User | None. | `200` with the patient's profile; no profile yet is `404 { "error": "Health profile not found" }`. |
| `PUT` | `/health-records/profile` | Bearer | User | JSON: required `fullName` (2–80 characters), `dateOfBirth` (`YYYY-MM-DD`); optional `bloodGroup` (`A+`, `A-`, `B+`, `B-`, `AB+`, `AB-`, `O+`, `O-`, or empty), `gender` (`Female`, `Male`, `Non-binary`, `Prefer not to say`, or empty), `heightCm` (30–250), `weightKg` (2–400), `emergencyContactName`, `emergencyContactPhone` (10–15 digits), `address`, `chronicConditions`. | `200` with the created/updated profile. This is an upsert. |

Unknown fields (for example `patientId`) are rejected with `400`. Empty numeric fields are stored as `null`, not `0`.

### 9.2 Medical history

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/health-records/history` | Bearer | User | None. | `200 [...]` with the patient's non-deleted history entries, newest diagnosis first. |
| `POST` | `/health-records/history` | Bearer | User | JSON: required `condition` (2–120), `diagnosedOn` (`YYYY-MM-DD`), `status` (`Active` or `Resolved`); optional `treatingDoctor`, `notes`. | `201` with the created entry. |
| `PUT` | `/health-records/history/:id` | Bearer | User | JSON: any subset of `condition`, `diagnosedOn`, `status`, `treatingDoctor`, `notes`. | `200` with the updated entry. Another patient's or missing id is `404`. |
| `DELETE` | `/health-records/history/:id` | Bearer | User | None. | `200 { "deletedCount": 1 }`. The entry is soft-deleted and no longer appears in reads. |

### 9.3 Allergies

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/health-records/allergies` | Bearer | User | None. | `200 [...]` with the patient's non-deleted allergies, newest report first. |
| `POST` | `/health-records/allergies` | Bearer | User | JSON: required `allergen` (2–120), `reaction` (2–120), `severity` (`Mild`, `Moderate`, `Severe`), `reportedOn` (`YYYY-MM-DD`); optional `notes`. | `201` with the created allergy. |
| `PUT` | `/health-records/allergies/:id` | Bearer | User | JSON: any subset of `allergen`, `reaction`, `severity`, `reportedOn`, `notes`. | `200` with the updated allergy. Another patient's or missing id is `404`. |
| `DELETE` | `/health-records/allergies/:id` | Bearer | User | None. | `200 { "deletedCount": 1 }`; the entry is soft-deleted. |

### 9.4 Read-only clinical records

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/health-records/prescriptions` | Bearer | User | None. | `200 [...]` with the patient's non-deleted prescriptions. There is no patient create/update/delete route. |
| `GET` | `/health-records/consultations` | Bearer | User | None. | `200 [...]` with the patient's non-deleted consultations. There is no patient create/update/delete route. |

### 9.5 Medical documents

Files are stored privately. The browser never receives a storage URL, signed URL, storage key, provider, or bucket.

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/health-records/documents` | Bearer | User | None. | `200 [...]` with metadata: `_id`, `title`, `category`, `fileName`, `mimeType`, `size`, `uploadedAt`. |
| `POST` | `/health-records/documents` | Bearer | User | `multipart/form-data`: one file field named `file`; text `title` (2–120), `category` (`Lab Report`, `Imaging`, `Prescription`, `Discharge Summary`, `Referral`, `Other`). | `201` with the document metadata. |
| `GET` | `/health-records/documents/:id/download` | Bearer | User | Path: document ObjectId. | `200` streams the file with `Content-Disposition: attachment`, `Cache-Control: no-store, private`, and `X-Content-Type-Options: nosniff`. Another patient's/missing id is `404`. |
| `DELETE` | `/health-records/documents/:id` | Bearer | User | Path: document ObjectId. | `200 { "deletedCount": 1 }`. Stored bytes are removed first; metadata is then soft-deleted. |

Allowed file types are PDF, JPEG, PNG, and WEBP, up to 10 MB. MIME type and file signature are both validated. A missing file or invalid category is `400`; an oversized file is `413`. Uploaded files are **not malware scanned** in this release.

## 10. Doctor access to patient records and consent

### 10.1 Patient-managed consent

These routes are Bearer + User only. A patient owns their grants and logs; no body/query can select another patient.

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/health-records/access/grants` | Bearer | User | None. | `200 [...]` with every grant the patient made, including expired/revoked grants, newest first. Each item contains `_id`, doctor identity/display fields, `recordScopes`, effective `status`, `grantedAt`, `expiresOn`, `revokedAt`. |
| `POST` | `/health-records/access/grant` | Bearer | User | JSON: required `doctorId` (doctor-profile ObjectId), `recordScopes` (non-empty array of the scopes below); optional `expiresOn` (`YYYY-MM-DD`, must be in the future). `doctorName` and `specialty` may be accepted by the allow-list but the backend resolves display data from the doctor profile. | `201` with the created grant. |
| `POST` | `/health-records/access/grants/:id/revoke` | Bearer | User | Path: grant ObjectId; empty body. | `200` with the revoked grant (`status: "Revoked"`, `revokedAt` set). Another patient's/missing grant is `404`; an already revoked grant is `400`. |
| `GET` | `/health-records/access/logs` | Bearer | User | None. | `200 [...]` with at most the 200 newest access logs for the patient: `_id`, `actor`, `actorRole`, `action`, `resource`, `occurredAt`. |

Supported scopes are exactly:

- `profile`
- `history`
- `allergies`
- `documents`
- `prescriptions`
- `consultations`

Grant behavior:

- `doctorId` in the grant request is a **catalogue profile id**. The backend resolves it to the linked `usersInfo` doctor-account id used in access checks.
- A grant can be created only for an approved profile linked to a real Doctor account. An unknown profile is `404`; an unapproved or unlinked doctor is `422`.
- A second active grant for the same patient/doctor pair is `409`.
- `expiresOn` is stored as the end of that UTC calendar day. The expiry instant must still be later than the current time when the grant is created; therefore today's date is accepted until that day's end-of-day instant. When the stored instant is reached, effective status becomes `Expired`.
- Revocation takes effect immediately on the next doctor request. Revocation does not erase the append-only access audit history.
- The access-log endpoint returns audit metadata only, not record contents.

### 10.2 Doctor-facing consented records

These routes require an approved, linked Doctor. An ordinary User or Admin is refused with `403 { "error": "Unauthorized: Doctor access required" }`.

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/health-records/doctor/patients` | Bearer | Doctor | None. | `200 [...]` with only patients having an active, unexpired grant to this doctor. Items contain patient id/display name, doctor display fields, `recordScopes`, effective status and grant dates. |
| `GET` | `/health-records/doctor/patients/:patientId/consent` | Bearer | Doctor | Path: patient `usersInfo` ObjectId. | `200` with that doctor/patient pair's latest grant and effective status. No grant for this exact pair is `403`. |
| `GET` | `/health-records/doctor/patients/:patientId/records` | Bearer | Doctor | Path: patient `usersInfo` ObjectId. Query: required `scope` from the six supported scopes. | `200 [...]` with records for exactly that scope; `profile` is represented as a zero/one-element array. |
| `GET` | `/health-records/doctor/patients/:patientId/documents/:documentId/download` | Bearer | Doctor | Path: patient `usersInfo` ObjectId and document ObjectId. | `200` streams the document with private/no-store download headers. |

Consent enforcement on every protected record/document read:

1. The caller must be an approved Doctor linked to the profile.
2. The target patient id must be valid.
3. An active grant must exist for exactly this doctor account and patient.
4. The grant must be unexpired and not revoked.
5. The requested scope must be in `grant.recordScopes`.

A missing, expired, revoked, or insufficient grant returns the same `403 { "error": "Access to these patient records has not been granted" }`. The response does not reveal whether the target patient exists. A `history` grant never authorizes `documents` or any other scope. The consent-inspection endpoint may return the latest expired or revoked grant so the doctor can see its status; that inspection response does not authorize any record read.

Document access additionally requires the `documents` scope and the document must belong to the patient in the path. A document belonging to another patient is `404`. Successful scoped reads and document downloads create append-only audit entries; denied reads create none.

Doctor record responses contain only the approved record fields. They do not include MongoDB bookkeeping, account email/role/Firebase uid, storage internals, or unrelated record categories.

## 11. MediBot access control

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `POST` | `/chat` | Bearer | User, Admin, or approved Doctor | JSON: required `message` (non-empty, maximum 2000 characters). | `200 { "reply": "<assistant response>" }`. |

MediBot uses a stricter gate than the ordinary patient routes:

- An authenticated `User` with **no linked doctor profile** is allowed.
- An authenticated `Admin` is always allowed.
- A `Doctor` is allowed only when linked to a currently `approved` doctor profile.
- A `User` with a linked doctor profile is allowed only when that profile is currently `approved`. This means a pending, under-review, requires-changes, rejected, or suspended doctor applicant is refused with `403`, even though the applicant retains ordinary patient permissions elsewhere.
- A Doctor without a linked profile is refused with `403 { "error": "Doctor account is not linked to a doctor profile" }`.
- A linked but unapproved profile is refused with `403 { "error": "Doctor account is not approved" }`.

Authorization always uses the current MongoDB role/profile. A role in the request body, JWT claim, or Firebase custom claim cannot bypass it. A missing/invalid token is `401`; an invalid/empty message is `400`; an unavailable assistant provider is `503`; provider rate limiting is `429`.

The provider failures are classified separately so that an operator can tell them apart from the server log, while the chatbot user only ever receives a safe message:

| Provider failure | Status | User-facing message |
|---|---|---|
| Missing `API_KEY` on the server | `503` | `Chat assistant is not configured on this server.` |
| Invalid / rejected API key | `503` | `Chat assistant is temporarily unavailable due to a server configuration issue. Please contact support.` |
| Retired or unsupported model id | `503` | `Chat assistant is temporarily unavailable. Please try again later.` |
| Model temporarily saturated (provider `503`) | `503` | `Chat assistant is temporarily unavailable. Please try again later.` |
| Provider quota exhausted | `429` | `Rate limit exceeded. Please try again later.` |
| Provider unreachable / outage | `503` | `Chat assistant is temporarily unavailable due to a provider outage. Please try again later.` |
| Anything else | `500` | `Error generating response. Please try again.` |

A provider-side key problem is deliberately **not** answered with `401`: on this endpoint `401` means "your session token is invalid", and the frontend reacts to it by starting a session renewal. No response body ever contains the provider URL, an SDK stack trace or the API key.

The implementation has focused authorization tests for MediBot, including pending applicants, rejected/suspended applicants, approved applicants, approved/unlinked Doctors, request-body role spoofing, and token-claim spoofing, plus focused tests for the Gemini model configuration and the provider error classification. This describes those tested cases; it is not a claim that every possible provider and configuration combination has comprehensive test coverage.

## 12. Admin endpoints and doctor verification

### 12.1 Doctor account creation and review

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `POST` | `/admin/doctors` | Bearer | Admin | JSON: required `doctorId` (doctor-profile ObjectId), `email`, `name`. | `201 { "insertedId": "<account id>", "doctorId": "<profile id>", "email": "…", "name": "…", "role": "Doctor", "verificationStatus": "pending" }`. |
| `GET` | `/admin/doctors` | Bearer | Admin | None. | `200 [...]` with profile/account linkage, approval state, self-registration flag, submission time, verification note, licence number, and credential count. Credential storage keys are never returned. |
| `PATCH` | `/admin/doctors/:id/verify` | Bearer | Admin | JSON: required `status` (one of `pending`, `under-review`, `requires-changes`, `approved`, `rejected`, `suspended`); optional `note` (maximum 500 characters). | `200 { "doctorId": "…", "verificationStatus": "…", "verifiedAt": <timestamp-or-null>, "accountRole": <"Doctor", "User", or null> }`. |
| `GET` | `/admin/doctors/:id/credentials/:fileIndex` | Bearer | Admin | Path: doctor-profile ObjectId and non-negative integer credential index. | `200` streams the private credential as an attachment with `Cache-Control: no-store, private`. |

Admin doctor rules:

- `POST /admin/doctors` creates or reuses an account, assigns role `Doctor`, links it to an unlinked catalogue profile, and resets that profile to `pending`. A linked profile is `409`; an Admin account email is `409`.
- The role assigned by this route does not by itself grant doctor functionality while the linked profile is `pending`; `requireDoctor` also requires an approved profile.
- Approval changes both the profile status and account role atomically. Other review transitions change only the profile status and leave an existing account role unchanged.
- A missing profile is `404`; an unknown verification status is `400`; transaction support failure is `503` with no changes.
- Credential downloads are audited before the file is streamed. If the audit write fails, the download is refused with `500`. An out-of-range index or missing credential is `404`; a non-numeric index is `400`.

### 12.2 Catalogue administration

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `POST` | `/medicine_info` | Bearer | Admin | JSON: required `medicine_name`, `price` (non-negative); optional `image_url`, `composition`, `uses`, `side_effects`, `manufacturer`, `category`, `excellent_review_percent`, `average_review_percent`, `poor_review_percent`. | `200 { "insertedId": "…" }`. The current medicine schema persists `excellent_review_percent`; the other two accepted review-percentage fields are not defined on that schema. |
| `PUT` | `/doctor_info/:id` | Bearer | Admin | JSON: any subset of `name`, `image`, `qualifications`, `specializations`, `availability`, `department`, `experience`, `contact`, `hospital`, `consultation_fee`, `location`, `rating`, `top_rated`. | `200` with the updated doctor document. |
| `PATCH` | `/medicine_info/:id/top-rated` | Bearer | Admin | Path: medicine ObjectId. | `200 { "top_rated": <boolean> }`. |
| `PATCH` | `/doctor_info/:id/top-rated` | Bearer | Admin | Path: doctor-profile ObjectId. | `200 { "top_rated": <boolean> }`. |
| `DELETE` | `/medicine_info/:id` | Bearer | Admin | Path: medicine ObjectId. | `200 { "deletedCount": 1 }`. |
| `DELETE` | `/doctor_info/:id` | Bearer | Admin | Path: doctor-profile ObjectId. | `200 { "deletedCount": 1 }`. |

A duplicate medicine name is `400`. Review percentages summing above 100 are `400`. Unknown doctor update fields are `400 { "error": "Invalid updates" }`. Missing catalogue records are `404`.

### 12.3 Inventory administration

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `PATCH` | `/medicine_info/:id/stock` | Bearer | Admin | Header: required `Idempotency-Key` (8–200 printable characters). JSON: required `operation` (`set` or `adjust`), `reason`; `set` requires `onHand` (non-negative integer) and rejects `delta`; `adjust` requires integer `delta` and rejects `onHand`. | `200 { "medicineId": "…", "operation": "set" or "adjust", "previousOnHand": <n-or-null>, "previousReserved": <n>, "newOnHand": <n>, "newReserved": <n> }`. |
| `GET` | `/admin/inventory/audit-history` | Bearer | Admin | Query: `page` (default `1`), `limit` (default `20`, maximum `100`), optional `medicineId`. | `200 { "auditLogs": [...], "total": <number>, "page": <number>, "pages": <number> }`. |

The key is scoped to the Admin, not to one medicine. Reusing it with the identical operation request returns the original result; reusing it with a different medicine or operation payload is `409` with `stock/idempotency-conflict`. For a `set` operation, unknown medicine is `404` with `stock/medicine-missing`; for an `adjust` operation, unknown/unverified stock is `409` with `stock/unknown`. Insufficient stock and a negative resulting stock are `409` with `stock/...` codes. `reservedStock` cannot be set by a client.

### 12.4 Commerce and appointment administration

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/orders` | Bearer | Admin | Query: `page`, `limit`. Defaults: page `1`, limit `10`. | `200 { "orders": [...], "total": <number>, "pages": <number> }`. |
| `PUT` | `/orders/:id` | Bearer | Admin | Fulfillment request described in [Read orders](#43-read-orders). | `200` with the updated fulfillment/payment summary. |
| `POST` | `/orders/:id/mark-cod-paid` | Bearer | Admin | Empty body. | `200` with the COD payment result. |
| `POST` | `/orders/:id/cleanup-recover` | Bearer | Admin | Empty body. | `200 { "orderId": "…", "deletedLineCount": <number>, "cleanupState": "completed" }`. A non-claimable/incomplete cleanup is `409`. |
| `POST` | `/admin/order-invoices/:orderId/retry` | Bearer | Admin | Path: order ObjectId; empty body. | `200` with the regenerated medicine order invoice (see [Medicine order invoices](#44-medicine-order-invoices)). It never reprocesses a payment and never changes the order's payment or fulfillment state. |
| `GET` | `/appointments` | Bearer | Admin | Query: `page`, `limit`. Defaults: page `1`, limit `10`. | `200 { "appointments": [...], "total": <number>, "pages": <number> }`. |
| `PUT` | `/users/admin` | Bearer | Admin | JSON: `email`. | `200 { "modifiedCount": 1 }`. |

### 12.5 Admin analytics

| Method | Endpoint | Authentication | Required Role | Success response |
|---|---|---|---|---|
| `GET` | `/stats/revenue` | Bearer | Admin | `200 { "revenue": <number>, "medicineRevenue": { "paidRevenue": <number>, "pendingCODCollection": <number> }, "appointmentRevenue": { "paidRevenue": <number> }, "totalRevenue": <number> }`. Amounts are USD dollars rounded to two decimal places. |
| `GET` | `/stats/total-sales` | Bearer | Admin | `200 { "totalSales": <number> }`, summed quantities from legacy-`Paid` orders. |
| `GET` | `/stats/top-products` | Bearer | Admin | `200 [...]` with up to five `{ "medicineName", "totalQuantity", "price" }` items from legacy-`Paid` orders. |
| `GET` | `/stats/total-users` | Bearer | Admin | `200 { "totalUsers": <number> }`. |

`medicineRevenue.paidRevenue` includes canonical medicine orders whose `paymentStatus` is `paid`, including Stripe payments and COD collections confirmed through `POST /orders/:id/mark-cod-paid`. `medicineRevenue.pendingCODCollection` includes non-cancelled COD orders whose `paymentStatus` is `pending`; this amount is not collected revenue. `appointmentRevenue.paidRevenue` includes only appointments whose `paymentStatus` is `paid`. Refunded and refund-pending records are excluded. `totalRevenue` is collected medicine revenue plus collected appointment revenue and never includes pending COD collection. The legacy `revenue` field remains as an alias of `totalRevenue` for existing dashboard consumers.

## 13. Articles, reviews, and other public features

### 13.1 Articles and categories

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `GET` | `/articles` | Public | — | Query: `page` (default `1`), `limit` (default `10`), optional `category`, `sortBy` (`publication_year_asc`; otherwise newest year first). | `200 { "articles": [...], "pages": <number>, "totalArticles": <number> }`. |
| `GET` | `/articles/search` | Public | — | Query: required `q` (case-insensitive title substring). | `200 [...]` with at most 10 matching articles; no pagination envelope. |
| `GET` | `/articles/:id` | Public | — | Path: article ObjectId. | `200` with the article. Invalid id is `400`; unknown id is `404`. |
| `GET` | `/categories` | Public | — | None. | `200 [...]` with distinct article category strings. |

An article contains `title`, `authors`, `publication_year`, `published_date`, `journal`, `category`, `abstract`, `doi`, `url`, and optional `image_url`.

`GET /articles/search` is registered before `GET /articles/:id`, so `search` is treated as the search route rather than an article id.

### 13.2 Reviews

| Method | Endpoint | Authentication | Required Role | Request | Success response |
|---|---|---|---|---|---|
| `POST` | `/reviews` | Public | — | JSON: required `name`, `email`, `feedback` (10–2000 characters), `rating` (integer 1–5). | `200 { "insertedId": "…" }`. |
| `GET` | `/reviews` | Public | — | None. | `200 [...]` with all reviews, newest first. |

Review submission is public and rate-limited; it does not require an account. A review contains `name`, `email`, `feedback`, `rating`, and `date`.

## 14. Legacy routes and compatibility notes

The following routes remain registered. They are documented for compatibility, but new frontend integrations should use the canonical routes identified here.

| Legacy/compatibility route | Canonical/preferred route | Important behavior |
|---|---|---|
| `GET /order/:id` | `GET /orders/:id` | Singular order alias. It applies strict ObjectId validation and returns the same legacy-shaped single-order response. |
| `GET /orders/:email` | `GET /orders/:id` for one order | Owner/Admin collection-by-email route registered after the id route. It relies on the id handler falling through for a non-ObjectId. |
| `DELETE /appointment/:id` | `DELETE /appointments/:id` | Singular appointment-delete alias. |
| `GET /appointments/:userEmail` | `GET /appointments/:id` for one appointment | Owner/Admin collection-by-email route registered after the id route; same fall-through behavior. |
| `GET /doctors/:doctorId/availability` | `GET /appointments/availability/:doctorId` | Older public availability response: `200 { "availability": [{ "date": "YYYY-MM-DD", "times": ["HH:mm"] }] }`. Query `startDate` is optional. It scans up to 30 days, skips weekends, and derives hourly times from `workingHours` (default `09:00`–`17:00`). Invalid id is `400`; unknown/unavailable doctor is `404`. It does not report capacity separately and applies the public catalogue filter rather than the canonical route's explicit approved-doctor rule. |
| `GET /doctor_info/:id/availability` | `GET /appointments/availability/:doctorId` | Convenience alias of the older catalogue availability route and has the same request/response/filter behavior. |
| `PUT /appointments/:id` | No canonical reschedule endpoint | Legacy direct reschedule; it does not use the canonical booking/capacity protocol. |
| `PUT /appointments/:id/pay` | `POST /appointments` + Stripe Checkout | Legacy mock payment. It is refused with `409` for canonical appointments and writes only legacy `status` for legacy rows. |
| `POST /payments` | `POST /orders` (COD product flow) or `POST /appointments` (Stripe flow) | Legacy validation-only payment attempt. It does not mutate canonical payment state. |
| `POST /vouchers/apply` | No canonical voucher checkout integration | Mock discount calculation; it does not apply or persist a discount. |
| Admin statistics endpoints | No canonical analytics equivalent | The four Admin statistics endpoints aggregate the legacy order `status: "Paid"`, not canonical `paymentStatus: "paid"`. |

### 14.1 Canonical route precedence and ambiguous paths

The application mounts routers in this order: authentication, catalogue, appointments, commerce, assistant, health records, then doctor routes. The Stripe webhook router is mounted earlier so it receives the raw body.

Two dynamic route pairs need special care:

1. **Orders:** `GET /orders/:id` is registered before `GET /orders/:email`. The id handler rejects a non-ObjectId by calling `next()`, allowing the email handler to run. The singular `GET /order/:id` is a different path and is a legacy alias.
2. **Appointments:** `GET /appointments/:id` is registered before `GET /appointments/:userEmail`, with the same non-ObjectId fall-through. `GET /appointments/availability/:doctorId` is a distinct static-prefix route and is the canonical availability endpoint.

Prefer ObjectId resource routes. Do not use a customer email in a resource-id position.

### 14.2 Legacy records versus canonical records

- A legacy medicine order has no canonical `paymentMethod`/`fulfillmentStatus` lifecycle and never reserved stock. It retains hard-delete/status compatibility behavior.
- A legacy appointment has no canonical `appointmentStatus`; legacy `status: "Paid"` is not proof of a verified Stripe payment. Legacy rows continue to occupy their slots and capacity until explicitly resolved.
- Use canonical fields (`paymentStatus`, `fulfillmentStatus`, `appointmentStatus`, `paymentVerifiedAt`) to drive new UI state. Do not infer a canonical transition from legacy `status`.

## 15. Common errors and frontend integration guidance

### 15.1 Error envelope

Most errors use JSON with at least an `error` string:

```json
{ "error": "Human-readable explanation" }
```

Domain errors may add a stable `code`:

```json
{
  "error": "Your cart is empty.",
  "code": "order/empty-cart"
}
```

Validation failures use:

```json
{
  "error": "<first validation message>",
  "errors": [
    { "field": "<field>", "message": "<message>" }
  ]
}
```

Strict allow-list endpoints return `400` with `Unexpected field(s): ...` and a corresponding `errors` array. Unknown routes return `404 { "error": "Endpoint not found: <METHOD> <path>" }`. Unhandled errors return `500 { "error": "Internal server error" }`.

The `code` field is additive. Clients should branch on known codes and otherwise display the `error` message.

### 15.2 Frontend checklist

1. **Obtain identity from Firebase.** Send a current Firebase ID token as a bearer token, or use the legacy JWT from `/login`. Renew on `TOKEN_EXPIRED`; do not retry an expired token unchanged.
2. **Read the role from `/users/me`.** Treat the server role as authoritative for UI affordances. A pending doctor applicant is still `User`; approval changes the role to `Doctor`.
3. **Keep patient, Doctor, and Admin APIs separate.** A Doctor/Admin gets `403` on User-only cart, order, booking, and patient-health endpoints. An Admin does not automatically have patient permissions.
4. **Medicine checkout is COD only.** Send `paymentMethod: "cod"` and do not render a Stripe medicine option. The backend's `stripe` acceptance is a technical capability, not an approved product path.
5. **Appointment checkout is Stripe only.** Use `POST /appointments`, redirect to `checkoutUrl`, and treat the appointment as `Reserved`/`pending` until a later API read reflects the verified webhook transition. Never mark it confirmed locally.
6. **Use stable idempotency keys.** Send one key per checkout/booking attempt and reuse it only for an identical retry. A reused key with different payload data is a `409` conflict. For browser order/appointment requests, put the key in the JSON body: the current CORS allow-list contains only `Content-Type` and `Authorization`. The Admin stock endpoint requires the `Idempotency-Key` header, so a cross-origin browser integration may require a same-origin/proxy path or a CORS configuration change.
7. **Do not trust client totals or status.** The backend recalculates medicine prices and consultation fees and owns payment/fulfillment/appointment state transitions.
8. **Use canonical availability.** Query `GET /appointments/availability/:doctorId` and distinguish `slots`/`slotCount` from `capacity`.
9. **Use ObjectId routes for one resource.** Prefer `/orders/:id` and `/appointments/:id`; email-position routes are compatibility fall-throughs.
10. **Treat consent as per-request authorization.** Do not cache doctor access based only on the patient list. Re-check on every record/document request and handle expiry/revocation immediately.
11. **Never expose storage internals.** Medical documents and doctor credentials are downloaded through authenticated backend routes; no public/signed URL, storage key, provider, bucket, secret, or token is returned.
12. **Handle role/status-specific `403` responses.** They can mean wrong role, missing linked doctor profile, current profile not approved, resource ownership failure, or missing consent. The error text identifies which.

### 15.3 Important endpoint selection summary

| Need | Prefer |
|---|---|
| List/search medicines | `GET /medicine_info`; `GET /medicine_info/search` for an unbounded name search |
| Read one medicine | `GET /medicine_info/:id` |
| Manage the signed-in patient's cart | `GET/POST/PUT/DELETE /cart` |
| Place a medicine order | `POST /orders` with `paymentMethod: "cod"` |
| Record COD collection (Admin) | `POST /orders/:id/mark-cod-paid` |
| Read one order | `GET /orders/:id` |
| Change order fulfillment (Admin) | `PUT /orders/:id` with `fulfillmentStatus` |
| List approved doctor availability | `GET /appointments/availability/:doctorId` |
| Book an appointment | `POST /appointments` (Stripe Checkout) |
| Cancel an appointment | `PUT /appointments/:id/cancel` for canonical unpaid reservation |
| Complete a consultation | `PUT /appointments/:id/complete` as the appointment's Doctor |
| Read one appointment | `GET /appointments/:id` |
| Doctor's own appointment list | `GET /doctor/appointments` |
| Patient health overview/profile | `GET /health-records/overview`, `GET/PUT /health-records/profile` |
| Share records with a doctor | `POST /health-records/access/grant` |
| Doctor's consented patient list | `GET /health-records/doctor/patients` |
| Doctor's scoped patient records | `GET /health-records/doctor/patients/:patientId/records?scope=...` |
| Submit/review doctor application | `POST /doctor/application`, `GET /doctor/application/status`, `PATCH /admin/doctors/:id/verify` |
| Chat with MediBot | `POST /chat` |
