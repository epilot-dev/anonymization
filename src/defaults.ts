import type { AnonymizationStrategy } from './types';

/**
 * Curated classification defaults.
 *
 * These are versioned, reviewable data — changes ship as minor releases so consumers can
 * audit exactly what is (and is not) masked. Organizations extend/override per attribute via
 * `data_classification` on the entity schema or the `overrides` option.
 */

/** Placeholder for redacted values */
export const REDACTED_PLACEHOLDER = '[REDACTED]';

/** Domain used for email-shaped pseudonyms. `.invalid` is reserved (RFC 2606): never routable. */
export const PSEUDONYM_EMAIL_DOMAIN = 'anonymized.invalid';

/**
 * Default strategies by attribute type (apply when no data_classification is set).
 * Types not listed default to 'keep'.
 */
export const STRATEGY_BY_ATTRIBUTE_TYPE: Record<string, AnonymizationStrategy> = {
  email: 'email',
  phone: 'phone',
  address: 'address',
  payment: 'payment',
  // user-relation attributes embed full epilot user objects (name, email, and often an auth
  // `token`) — never pass them through raw
  relation_user: 'user',
  // `internal_user` attributes (e.g. template `created_by`) embed the same user objects
  internal_user: 'user',
  // address relations (e.g. opportunity `delivery_address`) carry the referenced address
  // values alongside the `$relation_ref`
  relation_address: 'address',
  // consent attributes embed the contact identifier (email/phone) the consent is keyed on
  consent: 'consent',
};

/**
 * Curated built-in PII fields, keyed by `${schema}:${attribute}`.
 * The `*` schema wildcard matches the attribute name on any schema.
 *
 * These are well-known identifier / free-text fields that commonly contain personal data.
 * `data_classification: 'public'` on the schema attribute opts a field out.
 */
export const DEFAULT_PII_FIELDS: Record<string, AnonymizationStrategy> = {
  // person names & birthdates on any schema
  '*:first_name': 'person',
  '*:last_name': 'person',
  '*:middle_name': 'person',
  '*:full_name': 'person',
  '*:salutation': 'redact',
  '*:birthdate': 'date_year',
  '*:date_of_birth': 'date_year',
  // structured PII by field name — safety net when the schema is unavailable (e.g. entities nested
  // in a submission); type-based classification (`address`, `payment`) covers custom-named ones
  '*:address': 'address',
  '*:payment': 'payment',
  // journey-submitted contact fields on the submission entity itself
  'submission:contact_first_name': 'person',
  'submission:contact_last_name': 'person',
  // common identifier field names on any schema (also covers plain string-typed variants)
  '*:email': 'email',
  '*:phone': 'phone',
  '*:iban': 'iban',
  // IP addresses (consent events, audit logs, journey submissions); embedded ones are also caught
  // by the catch-all scrub, the field rule masks values it cannot parse as well
  '*:ip': 'ip',
  '*:ip_address': 'ip',
  '*:ipaddress': 'ip',
  '*:client_ip': 'ip',
  '*:remote_ip': 'ip',
  '*:remote_addr': 'ip',
  '*:remote_address': 'ip',
  '*:source_ip': 'ip',
  '*:sourceip': 'ip',
  '*:x-forwarded-for': 'ip',
  '*:x_forwarded_for': 'ip',
  // contacts & accounts
  'contact:_title': 'person',
  'account:_title': 'company',
  'account:name': 'company',
  'account:company_name': 'company',
  'account:registration_number': 'value',
  'account:tax_id': 'value',
  // known free-text fields likely to contain PII
  'opportunity:_title': 'text',
  'opportunity:description': 'redact',
  'note:content': 'redact',
  'comment:content': 'redact',
  'message:subject': 'redact',
  'message:text': 'redact',
  'message:html': 'redact',
  'thread:topic': 'redact',
  // computed titles of messages/threads are the subject/topic
  'message:_title': 'redact',
  'thread:_title': 'redact',
  // computed titles built from personal data (title templates in the entity blueprints)
  'billing_account:_title': 'text', // "{{billing_contact.0._title}} - …" = the contact's name
  'calendar_event:_title': 'text', // the event subject
  'contract:_title': 'text', // contract_name
  'lead:_title': 'text', // lead_title
  'request:_title': 'text', // request_title
  'ticket:_title': 'text', // ticket_title
  // uploaded file names regularly contain customer names (e.g. "Rechnung_Mustermann.pdf");
  // `_title` is the file name too, so both map to the same pseudonym
  'file:filename': 'value',
  'file:_title': 'value',
  // common user-relation attribute names — safety net for when the schema (and thus the
  // `relation_user` type) is unavailable; type-based classification covers custom-named ones
  '*:contact_owner': 'user',
  '*:owner': 'user',
  '*:assigned_to': 'user',
  '*:agent': 'user',
  // common consent attribute names — safety net when the schema is unavailable; type-based
  // classification (`consent`) covers custom-named ones
  '*:consent_email_marketing': 'consent',
  '*:consent_phone_marketing': 'consent',
};

/**
 * Per-key rules applied inside an embedded user object (the `user` strategy).
 * Keys not listed are kept (ids, status, language, notification settings, timestamps).
 * Matching is case-insensitive and also applies at any nesting depth.
 */
export const USER_FIELD_STRATEGY: Record<string, AnonymizationStrategy> = {
  email: 'email',
  name: 'person',
  display_name: 'person',
  full_name: 'person',
  first_name: 'person',
  last_name: 'person',
  given_name: 'person',
  family_name: 'person',
  phone: 'phone',
  ip: 'ip',
  ip_address: 'ip',
  sourceip: 'ip',
  // identity claims of the caller's auth token (activity `caller.EpilotAuth`)
  username: 'email',
  'cognito:username': 'email',
  preferred_username: 'email',
  // credentials that must never appear in an anonymized response
  token: 'redact',
  access_token: 'redact',
  refresh_token: 'redact',
  api_key: 'redact',
  apikey: 'redact',
  secret: 'redact',
  password: 'redact',
  authorization: 'redact',
};

/**
 * Additional field-name heuristics used ONLY by the non-schema-aware mode
 * (`anonymizeUnknown`) for arbitrary JSON such as audit logs or inbound integration events.
 */
export const UNKNOWN_FIELD_HEURISTICS: Record<string, AnonymizationStrategy> = {
  name: 'person',
  firstname: 'person',
  lastname: 'person',
  display_name: 'person',
  email_address: 'email',
  phone_number: 'phone',
  mobile: 'phone',
  telephone: 'phone',
  street: 'address',
  street_number: 'redact',
  account_holder: 'person',
  account_owner: 'person',
  account_number: 'value',
  credit_card: 'value',
  password: 'redact',
  secret: 'redact',
  token: 'redact',
  authorization: 'redact',
};

/** Keys always preserved on address items (quasi-identifiers useful for analysis) */
export const ADDRESS_KEEP_KEYS = ['_id', '_tags', 'postal_code', 'zip', 'city', 'country', 'countrycode'];

/** Keys on payment items whose values identify a person/account and must be pseudonymized */
export const PAYMENT_PSEUDONYMIZE_KEY_PATTERN = /iban|account|holder|owner|card|number/i;

/** Keys on payment items holding a person's name (`fullname`, `first_name`, …); `bank_name` is kept */
export const PAYMENT_PERSON_KEY_PATTERN = /(^|_)(full|first|last)_?name$/i;

/** Keys never anonymized on any object (system metadata, not PII) */
export const SYSTEM_KEEP_KEYS = [
  '_id',
  '_org',
  '_schema',
  '_created_at',
  '_updated_at',
  '_tags',
  '_acl',
  '_owners',
  '_purpose',
  '_manifest',
  '$relation',
  '$relation_ref',
];

/** Set views of the key lists above, for hot-path lookups */
export const SYSTEM_KEEP_KEY_SET: ReadonlySet<string> = new Set(SYSTEM_KEEP_KEYS);
export const ADDRESS_KEEP_KEY_SET: ReadonlySet<string> = new Set(ADDRESS_KEEP_KEYS);
