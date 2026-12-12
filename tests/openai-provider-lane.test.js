'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  createOpenAIAdapter,
  PARTICIPANT_ID,
  PROVIDER_ID,
  CONNECTOR_ID,
  ENDPOINT
} = require('../integration/sovereignty-pipes/providers/openai/adapter');

function fixture() {
  const events = [];
  return {
    events,
    adapter: createOpenAIAdapter({ appendEvidence: (event) => { events.push(event); return { sequence: events.length }; } })
  };
}

test('declares an isolated OpenAI Responses API identity', () => {
  assert.equal(PARTICIPANT_ID, 'openai-api');
  assert.equal(PROVIDER_ID, 'openai');
  assert.equal(CONNECTOR_ID, 'openai-responses');
  assert.equal(ENDPOINT, 'https://api.openai.com/v1/responses');
});

test('builds a frozen Responses API envelope with no authority or fallback', () => {
  const { adapter, events } = fixture();
  const envelope = adapter.buildRequest({
    model: 'gpt-6',
    request_id: '00000000-0000-4000-8000-000000000001',
    messages: [{ role: 'user', content: 'Explain the trust boundary.' }]
  });
  assert.equal(envelope.body.store, false);
  assert.equal(envelope.body.stream, false);
  assert.equal(envelope.execution_authority, false);
  assert.equal(envelope.automatic_fallback, false);
  assert.equal(envelope.classification, 'UNTRUSTED_PROPOSAL');
  assert.equal(Object.isFrozen(envelope.body.input[0]), true);
  assert.equal(events[0].event_type, 'PROVIDER_REQUEST_BUILT');
});

test('accepts long prompts without confusing their length with a secret', () => {
  const { adapter } = fixture();
  const content = 'A'.repeat(12000);
  const envelope = adapter.buildRequest({ model: 'gpt-6', messages: [{ role: 'user', content }] });
  assert.equal(envelope.body.input[0].content.length, 12000);
});

test('rejects credential-like strings in prompt content', () => {
  const { adapter } = fixture();
  const credentialFragment = ['sk', 'proj', 'fixture'].join('-') + '-' + '0123456789abcdef0123456789abcdef';
  assert.throws(() => adapter.buildRequest({
    model: 'gpt-6',
    messages: [{ role: 'user', content: 'OPENAI_API_KEY=' + credentialFragment }]
  }), /Credential-like/);
});

test('normalizes only completed responses and retains untrusted classification', () => {
  const { adapter, events } = fixture();
  const request = adapter.buildRequest({ model: 'gpt-6', messages: [{ role: 'user', content: 'Hello' }] });
  const normalized = adapter.normalizeResponse({
    id: 'resp_abc123',
    status: 'completed',
    output_text: 'Hello from the API'
  }, request);
  assert.equal(normalized.output_text, 'Hello from the API');
  assert.equal(normalized.execution_status, 'COMPLETED_UNTRUSTED');
  assert.equal(normalized.execution_authority, false);
  assert.equal(events[1].event_type, 'PROVIDER_RESPONSE_NORMALIZED');
});

test('rejects incomplete responses and identity spoofing', () => {
  const { adapter } = fixture();
  const request = adapter.buildRequest({ model: 'gpt-6', messages: [{ role: 'user', content: 'Hello' }] });
  assert.throws(() => adapter.normalizeResponse({ id: 'resp_1', status: 'in_progress', output_text: 'wait' }, request), /not completed/);
  assert.throws(() => adapter.normalizeResponse(
    { id: 'resp_1', status: 'completed', output_text: 'ok' },
    { ...request, provider_id: 'xai' }
  ), /identity or authority boundary/);
});

test('fails closed when durable evidence append fails', () => {
  const adapter = createOpenAIAdapter({ appendEvidence: () => false });
  assert.throws(() => adapter.buildRequest({
    model: 'gpt-6',
    messages: [{ role: 'user', content: 'This must not be released.' }]
  }), /Evidence append rejected/);
});

test('live execution remains explicitly blocked and records the denial', () => {
  const { adapter, events } = fixture();
  assert.throws(() => adapter.executeLive(), /not enabled/);
  assert.equal(events[0].event_type, 'LIVE_CALL_BLOCKED');
  assert.equal(events[0].result, 'DENY');
});
