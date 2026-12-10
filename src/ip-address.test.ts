import { describe, expect, it } from 'vitest';

import { createAnonymizer } from './index';
import type { Schema } from './types';

const anonymizer = createAnonymizer({ orgId: '16581838', secret: 'test-secret' });
const otherOrg = createAnonymizer({ orgId: '42', secret: 'test-secret' });
const redactor = createAnonymizer({ orgId: '16581838' });

const scrubText = (value: string) => anonymizer.pseudonymizer.scrubText(value);

const IPV4_PSEUDONYM = /^240\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
const IPV6_PSEUDONYM = /^2001:db8::[0-9a-f]{4}:[0-9a-f]{4}$/;

describe('IP addresses in free text', () => {
  it('pseudonymizes an IPv4 address deterministically into 240.0.0.0/4', () => {
    const result = scrubText('Login from 203.0.113.7 failed');
    const [, pseudonym] = result.match(/^Login from (\S+) failed$/) ?? [];

    expect(pseudonym).toMatch(IPV4_PSEUDONYM);
    expect(scrubText('203.0.113.7')).toBe(pseudonym);
    expect(otherOrg.pseudonymizer.scrubText('203.0.113.7')).not.toBe(pseudonym);
  });

  it('pseudonymizes IPv6 addresses into 2001:db8::/32, incl. IPv4-mapped and zone ids', () => {
    expect(scrubText('3fff:4b40:1f00:9c3e:12ff:fe4a:7b21:1')).toMatch(IPV6_PSEUDONYM);
    expect(scrubText('client 3fff::1.')).toMatch(/^client 2001:db8::[0-9a-f]{4}:[0-9a-f]{4}\.$/);
    expect(scrubText('::ffff:203.0.113.7')).toMatch(IPV6_PSEUDONYM);
    expect(scrubText('fe80::1c2b:3aff:fe4d:5e6f%eth0')).toMatch(/^2001:db8::[0-9a-f]{4}:[0-9a-f]{4}%eth0$/);
  });

  it('keeps ports, prefix lengths and lists around the address', () => {
    expect(scrubText('10.1.2.3:8080')).toMatch(/^240\.\d+\.\d+\.\d+:8080$/);
    expect(scrubText('192.168.1.7/24')).toMatch(/^240\.\d+\.\d+\.\d+\/24$/);
    expect(scrubText('203.0.113.7, 10.0.0.2')).toMatch(/^240\.\d+\.\d+\.\d+, 240\.\d+\.\d+\.\d+$/);
  });

  it('keeps loopback, unspecified and pseudonym-range addresses (idempotent)', () => {
    for (const kept of ['127.0.0.1', '0.0.0.0', '::1', '::', '255.255.255.255']) {
      expect(scrubText(kept)).toBe(kept);
    }
    const once = scrubText('from 203.0.113.7 and 3fff::1');
    expect(scrubText(once)).toBe(once);
  });

  it('leaves look-alikes untouched', () => {
    for (const value of [
      '11:06:01',
      '2025-02-14T11:06:01.198Z',
      '14.02.2025',
      '1.000.000.000',
      'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
      'aa:bb:cc:dd:ee:ff',
      'std::vector',
      'v1.2.3.4',
      '1.2.3.4.5',
      '409cd08e-512e-4077-825e-001030608345',
      '+00 000 10871044',
    ]) {
      expect(scrubText(value)).toBe(value);
    }
  });

  it('pseudonymizes an IP host in a URL, but not version-like path segments', () => {
    expect(scrubText('http://203.0.113.7:8080/releases/1.2.3.4?from=10.0.0.1')).toMatch(
      /^http:\/\/240\.\d+\.\d+\.\d+:8080\/releases\/1\.2\.3\.4\?from=240\.\d+\.\d+\.\d+$/,
    );
    expect(scrubText('https://[3fff::1]/x')).toMatch(/^https:\/\/\[2001:db8::[0-9a-f]{4}:[0-9a-f]{4}\]\/x$/);
    expect(scrubText('http://localhost:3000/a')).toBe('http://localhost:3000/a');
  });

  it('redacts without a secret, and never leaves an IP host behind', () => {
    expect(redactor.pseudonymizer.scrubText('from 203.0.113.7')).toBe('from [REDACTED]');
    expect(redactor.pseudonymizer.scrubText('http://203.0.113.7/x')).toBe('http://redacted.invalid/x');
  });
});

describe('IP address fields', () => {
  it('applies the ip strategy by field name in arbitrary JSON', () => {
    const result = anonymizer.anonymizeUnknown({
      ip_address: '203.0.113.7',
      'x-forwarded-for': '203.0.113.7, 10.0.0.2',
      sourceIp: '3fff::1',
      client_ip: '203.0.113.007',
    }) as Record<string, string>;

    expect(result.ip_address).toMatch(IPV4_PSEUDONYM);
    expect(result['x-forwarded-for']).toBe(`${result.ip_address}, ${scrubText('10.0.0.2')}`);
    expect(result.sourceIp).toMatch(IPV6_PSEUDONYM);
    // not a parseable address (leading zero), masked as a whole
    expect(result.client_ip).toMatch(/^value_[0-9a-f]{8}$/);
  });

  it('pseudonymizes an IP inside an embedded user object', () => {
    const schema: Schema = { slug: 'contact', attributes: [{ name: 'contact_owner', type: 'relation_user' }] };
    const entity = { _id: 'c1', _schema: 'contact', contact_owner: [{ id: '1', email: 'a@b.de', ip_address: '203.0.113.7' }] };
    const result = anonymizer.anonymizeEntity({ entity, schema }) as any;

    expect(result.contact_owner[0].ip_address).toMatch(IPV4_PSEUDONYM);
  });

  it('pseudonymizes the IP in consent event metadata (opt-in recorded via the portal)', () => {
    const entity = {
      _id: 'c1',
      _schema: 'contact',
      consent_email_marketing: {
        status: 'active',
        identifiers: [
          {
            identifier: 'max@example.com',
            status: 'active',
            events: [
              {
                type: 'OPT_IN',
                identifier: 'max@example.com',
                topic: 'EMAIL_MARKETING',
                meta: { ip_address: '203.0.113.7', user_agent: 'Mozilla/5.0 Chrome/120.0.0.0' },
                created_at: '2025-02-14T11:06:01.198Z',
              },
            ],
          },
        ],
      },
    };
    const result = anonymizer.anonymizeEntity({ entity }) as any;
    const event = result.consent_email_marketing.identifiers[0].events[0];

    expect(JSON.stringify(result)).not.toContain('203.0.113.7');
    expect(event.meta.ip_address).toMatch(IPV4_PSEUDONYM);
    expect(event.created_at).toBe('2025-02-14T11:06:01.198Z');
  });
});
