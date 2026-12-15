const test = require('node:test');
const assert = require('node:assert/strict');
const { getRootDomain, isRealEnvLeak } = require('./index.js');

test('getRootDomain resolves apex domains and multi-part TLDs correctly', () => {
  assert.equal(getRootDomain('ag.tavardt.com'), 'tavardt.com');
  assert.equal(getRootDomain('tools.tavardt.com'), 'tavardt.com');
  assert.equal(getRootDomain('tavardt.com'), 'tavardt.com');
  assert.equal(getRootDomain('sub.example.co.uk'), 'example.co.uk');
  assert.equal(getRootDomain('app.empresa.com.br'), 'empresa.com.br');
});

test('isRealEnvLeak ignores HTML SPA 200 responses and flags real .env secrets', () => {
  assert.equal(isRealEnvLeak('text/html; charset=utf-8', '<!DOCTYPE html><html><body>DB_PASSWORD=fake</body></html>'), false);
  assert.equal(isRealEnvLeak('text/plain', '<html><body>Not Found</body></html>'), false);
  assert.equal(isRealEnvLeak('text/plain', 'APP_NAME=Tavardt\nDB_PASSWORD=supersecret\n'), true);
  assert.equal(isRealEnvLeak('', 'DATABASE_URL=postgres://user:pass@host/db'), true);
});
