import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeInput, SAMPLE_INPUTS } from '../src/engine/analyzer.js';

test('returns 0 score for empty input', () => {
  const res = analyzeInput('   ');
  assert.equal(res.score, 0);
  assert.equal(res.riskLevel, 'Low');
  assert.equal(res.findings.length, 0);
});

test('flags phishing SMS with deceptive URL as High or Critical', () => {
  const sample = SAMPLE_INPUTS.find((s) => s.id === 'phishing');
  const res = analyzeInput(sample.text);
  assert.ok(res.score >= 50, `Expected score >= 50, got ${res.score}`);
  assert.ok(['High', 'Critical'].includes(res.riskLevel));
  assert.equal(res.primaryThreat, 'Phishing');
  assert.ok(res.breakdown.phishing > 0);
  assert.ok(res.breakdown.deceptiveUrls > 0);
});

test('flags Digital Arrest scam script as Critical', () => {
  const sample = SAMPLE_INPUTS.find((s) => s.id === 'digital-arrest');
  const res = analyzeInput(sample.text);
  assert.ok(res.score >= 75, `Expected score >= 75, got ${res.score}`);
  assert.equal(res.riskLevel, 'Critical');
  assert.equal(res.primaryThreat, 'Digital Arrest Scam');
  assert.ok(res.breakdown.digitalArrest > 50);
});

test('flags Malicious APK + remote-access app prompt', () => {
  const sample = SAMPLE_INPUTS.find((s) => s.id === 'malicious-app');
  const res = analyzeInput(sample.text);
  assert.ok(res.score >= 70, `Expected score >= 70, got ${res.score}`);
  assert.equal(res.primaryThreat, 'Malicious Application');
  assert.ok(res.breakdown.maliciousApps > 50);
});

test('treats benign message with official gov.in link as Low Risk', () => {
  const sample = SAMPLE_INPUTS.find((s) => s.id === 'safe');
  const res = analyzeInput(sample.text);
  assert.ok(res.score < 22, `Expected score < 22, got ${res.score}`);
  assert.equal(res.riskLevel, 'Low');
});

test('detects raw IP and punycode URLs', () => {
  const res = analyzeInput('Login now at http://192.168.10.5/bank-verify and https://xn--pypal-4ve.com/signin');
  assert.ok(res.urls.length === 2);
  assert.ok(res.breakdown.deceptiveUrls > 50);
});

test('flags UPI PIN / electricity disconnection scam as High or Critical', () => {
  const sample = SAMPLE_INPUTS.find((s) => s.id === 'upi-trap');
  const res = analyzeInput(sample.text);
  assert.ok(res.score >= 50, `Expected score >= 50, got ${res.score}`);
  assert.equal(res.primaryThreat, 'Phishing');
});

test('includes parsed URL metadata (isHttps, isAllowlisted)', () => {
  const res = analyzeInput('Check https://cybercrime.gov.in and http://sbi-kyc-update.xyz/login');
  assert.equal(res.urls.length, 2);
  const official = res.urls.find((u) => u.domain === 'cybercrime.gov.in');
  const spoof = res.urls.find((u) => u.domain === 'sbi-kyc-update.xyz');
  assert.equal(official.isHttps, true);
  assert.equal(official.isAllowlisted, true);
  assert.equal(spoof.isHttps, false);
  assert.equal(spoof.isAllowlisted, false);
});
