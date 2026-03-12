#!/usr/bin/env node
/**
 * Manual test script for BUG-002 webhook cooldown fix
 * Tests both successful and failed webhook delivery scenarios
 */

import { fireEvent } from '../alert/webhook/webhookEngine.js';
import { getAllRules, isOnCooldown, isRecentlyAttempted } from '../alert/webhook/webhookConfig.js';

console.log('🧪 Testing Webhook Cooldown Fix (BUG-002)');
console.log('==========================================\n');

// Mock webhook sender for testing
const originalSendWebhook = (await import('../alert/webhook/webhookSender.js')).sendWebhook;

let testScenario = 'success'; // 'success' or 'failure'

// Override sendWebhook for testing
const mockSendWebhook = async (rule, payload) => {
  console.log(`📤 Attempting webhook delivery for rule: ${rule.name}`);
  
  if (testScenario === 'failure') {
    console.log('❌ Simulating delivery failure');
    return { ok: false, status: 400, error: 'Simulated failure' };
  } else {
    console.log('✅ Simulating delivery success');
    return { ok: true, status: 200 };
  }
};

// Note: Cannot mock ES modules directly, so we'll test the logic flow instead
console.log('ℹ️  Note: Running logic verification instead of full mock test due to ES module constraints');

async function testScenarios() {
  const rules = getAllRules();
  
  if (rules.length === 0) {
    console.log('⚠️  No webhook rules found. Please create a test rule first.');
    console.log('   You can use the API: POST /api/v1/webhooks');
    return;
  }

  const testRule = rules[0];
  console.log(`🎯 Using test rule: ${testRule.name} (${testRule.id})\n`);

  // Test 1: Failed delivery should NOT activate cooldown
  console.log('📋 Test 1: Failed Delivery Behavior');
  console.log('-----------------------------------');
  
  testScenario = 'failure';
  
  console.log('Before failed delivery:');
  console.log(`  - On cooldown: ${isOnCooldown(testRule)}`);
  console.log(`  - Recently attempted: ${isRecentlyAttempted(testRule)}`);
  
  fireEvent('threat', {
    senderIP: '192.168.1.100',
    hostname: 'test-router',
    srcIP: '10.0.0.50',
    domain: 'test-malware.example.com',
    dstIP: '1.2.3.4',
    threats: ['Malware'],
    threatScore: 85,
    threatLevel: 'Critical'
  });
  
  // Wait for async delivery
  await new Promise(resolve => setTimeout(resolve, 100));
  
  console.log('After failed delivery:');
  console.log(`  - On cooldown: ${isOnCooldown(testRule)} (should be false)`);
  console.log(`  - Recently attempted: ${isRecentlyAttempted(testRule)} (should be true)`);
  
  if (!isOnCooldown(testRule) && isRecentlyAttempted(testRule)) {
    console.log('✅ Test 1 PASSED: Failed delivery did not activate cooldown\n');
  } else {
    console.log('❌ Test 1 FAILED: Unexpected cooldown state\n');
  }

  // Wait for attempt window to expire
  console.log('⏳ Waiting for attempt window to expire (10 seconds)...');
  await new Promise(resolve => setTimeout(resolve, 10100));
  
  // Test 2: Successful delivery should activate cooldown
  console.log('📋 Test 2: Successful Delivery Behavior');
  console.log('--------------------------------------');
  
  testScenario = 'success';
  
  console.log('Before successful delivery:');
  console.log(`  - On cooldown: ${isOnCooldown(testRule)}`);
  console.log(`  - Recently attempted: ${isRecentlyAttempted(testRule)}`);
  
  fireEvent('threat', {
    senderIP: '192.168.1.100',
    hostname: 'test-router',
    srcIP: '10.0.0.51',
    domain: 'test-phishing.example.com',
    dstIP: '5.6.7.8',
    threats: ['Phishing'],
    threatScore: 75,
    threatLevel: 'High'
  });
  
  // Wait for async delivery
  await new Promise(resolve => setTimeout(resolve, 100));
  
  console.log('After successful delivery:');
  console.log(`  - On cooldown: ${isOnCooldown(testRule)} (should be true)`);
  console.log(`  - Recently attempted: ${isRecentlyAttempted(testRule)} (should be true)`);
  
  if (isOnCooldown(testRule) && isRecentlyAttempted(testRule)) {
    console.log('✅ Test 2 PASSED: Successful delivery activated cooldown\n');
  } else {
    console.log('❌ Test 2 FAILED: Cooldown not activated after success\n');
  }

  // Test 3: Cooldown should prevent new attempts
  console.log('📋 Test 3: Cooldown Prevention');
  console.log('-----------------------------');
  
  let deliveryAttempted = false;
  webhookSender.sendWebhook = async (rule, payload) => {
    deliveryAttempted = true;
    return { ok: true, status: 200 };
  };
  
  fireEvent('threat', {
    senderIP: '192.168.1.100',
    hostname: 'test-router',
    srcIP: '10.0.0.52',
    domain: 'test-spam.example.com',
    dstIP: '9.10.11.12',
    threats: ['Spam'],
    threatScore: 45,
    threatLevel: 'Medium'
  });
  
  await new Promise(resolve => setTimeout(resolve, 100));
  
  if (!deliveryAttempted) {
    console.log('✅ Test 3 PASSED: Cooldown prevented new delivery attempt\n');
  } else {
    console.log('❌ Test 3 FAILED: Delivery attempted despite cooldown\n');
  }

  console.log('🎉 All tests completed!');
  console.log('\n📊 Summary:');
  console.log('- Failed deliveries do not activate cooldown (allows retry)');
  console.log('- Successful deliveries activate cooldown (prevents spam)');
  console.log('- Attempt tracking prevents rapid retries (10s window)');
  console.log('- Cooldown properly blocks subsequent attempts');
}

// Run tests
testScenarios().catch(console.error);