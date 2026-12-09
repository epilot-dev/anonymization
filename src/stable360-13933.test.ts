import { describe, expect, it } from 'vitest';

import { createAnonymizer } from './index';
import type { Schema, SchemaResolver } from './types';

// STABLE360-13933: `journey_data` (free-form journey answers) came back unmasked inside the
// entity snapshots of `EntityAttributesSynced` activities (`payload.entity`, `operations[].payload`)
const anonymizer = createAnonymizer({ orgId: '123', secret: 'test-secret' });

const schemas: Record<string, Schema> = {
  opportunity: { slug: 'opportunity', attributes: [{ name: 'status', type: 'select' }] },
};
const schemaResolver: SchemaResolver = async ({ slug }) => schemas[slug] ?? null;

const NEEDLES = ['Max', 'Mustermann', 'SEE912345678901', 'A-2026-00123', 'ruft zurück'];

const leaks = (value: unknown) => {
  const json = JSON.stringify(value);

  return NEEDLES.filter((needle) => json.includes(needle));
};

const journeyDataVariants: Record<string, unknown> = {
  'free text string': 'Anlage Max Mustermann, MaStR SEE912345678901, Antrag A-2026-00123',
  'object with arbitrary keys': {
    Vorname: 'Max',
    Nachname: 'Mustermann',
    Hinweis: 'Anlage von Max Mustermann',
    MaStR: 'SEE912345678901',
    Antragsnummer: 'A-2026-00123',
    notes: ['Herr Mustermann ruft zurück'],
  },
  'list of label/value answers': [{ label: 'Name', value: 'Max Mustermann' }, { label: 'Antrag', value: 'A-2026-00123' }],
};

const entityWith = (journeyData: unknown) => ({
  _id: 'o1',
  _org: '123',
  _schema: 'opportunity',
  status: 'open',
  journey_data: journeyData,
});

describe('STABLE360-13933', () => {
  it.each(Object.entries(journeyDataVariants))(
    'redacts journey_data (%s) in activity payload.entity, operations[].payload and diff',
    async (_name, journeyData) => {
      const body = {
        results: [
          {
            _id: 'a1',
            type: 'EntityAttributesSynced',
            title: 'Updated by workflow',
            message: 'The workflow {{payload.flow_name}} updated this entity.',
            payload: { entity: entityWith(journeyData), attributes: ['journey_data'] },
            operations: [
              {
                activity_id: 'a1',
                operation: 'updateEntity',
                params: { id: 'o1', slug: 'opportunity' },
                payload: entityWith(journeyData),
                diff: { updated: { journey_data: journeyData } },
              },
            ],
          },
        ],
      };

      const result = (await anonymizer.anonymizeResponse(body, { schemaResolver })) as any;

      expect(leaks(result)).toEqual([]);
      expect(JSON.stringify(result.results[0].payload.entity.journey_data)).toContain('[REDACTED]');
      expect(JSON.stringify(result.results[0].operations[0].payload.journey_data)).toContain('[REDACTED]');
      expect(JSON.stringify(result.results[0].operations[0].diff.updated.journey_data)).toContain('[REDACTED]');
      // unrelated structured values and system keys stay intact
      expect(result.results[0].payload.entity.status).toBe('open');
      expect(result.results[0].payload.entity._id).toBe('o1');
    },
  );

  it('redacts journey_data on a plain entity response and without a resolvable schema', async () => {
    const entity = entityWith(journeyDataVariants['object with arbitrary keys']);

    const withSchema = (await anonymizer.anonymizeResponse({ entity }, { schemaResolver })) as any;
    const withoutSchema = (await anonymizer.anonymizeResponse({ entity }, { schemaResolver: async () => null })) as any;

    expect(leaks(withSchema)).toEqual([]);
    expect(leaks(withoutSchema)).toEqual([]);
    expect(withSchema.entity.journey_data.Vorname).toBe('[REDACTED]');
  });

  it('keeps journey_data when the org explicitly opted the attribute out (data_classification public)', async () => {
    const optedOut: SchemaResolver = async () => ({
      slug: 'opportunity',
      attributes: [{ name: 'journey_data', type: 'string', data_classification: 'public' }],
    });

    const result = (await anonymizer.anonymizeResponse(
      { entity: entityWith('plain text') },
      { schemaResolver: optedOut },
    )) as any;

    expect(result.entity.journey_data).toBe('plain text');
  });
});
