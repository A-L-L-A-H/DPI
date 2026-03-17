#!/usr/bin/env node

/**
 * Test script untuk memverifikasi memory leak fix
 * Usage: node test-memory-fix.js
 */

import dgram from 'dgram';

const API_BASE = process.env.API_BASE || 'http://localhost:3000';
const UDP_HOST = process.env.UDP_HOST || '127.0.0.1';
const UDP_PORT = Number(process.env.UDP_PORT || 514);

console.log('🧪 Testing Memory Leak Fix');
console.log(`API: ${API_BASE}`);
console.log(`UDP: ${UDP_HOST}:${UDP_PORT}`);
console.log('');

// Test 1: Health Check
async function testHealthCheck() {
  console.log('1️⃣ Testing Health Check...');
  try {
    const response = await fetch(`${API_BASE}/health`);
    const data = await response.json();
    
    console.log(`   Status: ${data.status}`);
    console.log(`   Memory: ${data.memory?.heapUsedPercent || 'N/A'}`);
    console.log(`   Pending Queries: ${data.pendingQueries?.size || 'N/A'}`);
    console.log(`   Rate Limit IPs: ${data.udpRateLimit?.activeIPs || 'N/A'}`);
    console.log('   ✅ Health check OK');
  } catch (error) {
    console.log(`   ❌ Health check failed: ${error.message}`);
  }
  console.log('');
}

// Test 2: UDP Rate Limiting
async function testUDPRateLimit() {
  console.log('2️⃣ Testing UDP Rate Limiting...');
  
  const socket = dgram.createSocket('udp4');
  const testIP = '192.168.1.100';
  let sent = 0;
  
  try {
    // Send 50 messages rapidly
    for (let i = 0; i < 50; i++) {
      const message = `<30>1 2024-01-01T12:00:00Z router named[1234]: query from ${testIP}: #${i} test-domain-${i}.com. A`;
      const buffer = Buffer.from(message);
      
      await new Promise((resolve, reject) => {
        socket.send(buffer, UDP_PORT, UDP_HOST, (err) => {
          if (err) reject(err);
          else {
            sent++;
            resolve();
          }
        });
      });
      
      // Small delay to avoid overwhelming
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    
    socket.close();
    console.log(`   Sent ${sent} UDP messages`);
    console.log('   ✅ UDP rate limiting test completed');
  } catch (error) {
    socket.close();
    console.log(`   ❌ UDP test failed: ${error.message}`);
  }
  console.log('');
}

// Test 3: Emergency Cleanup
async function testEmergencyCleanup() {
  console.log('3️⃣ Testing Emergency Cleanup...');
  try {
    const response = await fetch(`${API_BASE}/api/v1/system/emergency-cleanup`, {
      method: 'POST'
    });
    const data = await response.json();
    
    if (data.ok) {
      console.log('   Before cleanup:');
      console.log(`     Heap: ${data.before?.heapUsed || 'N/A'}`);
      console.log(`     Pending: ${data.before?.pendingQueries || 'N/A'}`);
      console.log('   After cleanup:');
      console.log(`     Heap: ${data.after?.heapUsed || 'N/A'}`);
      console.log(`     Pending: ${data.after?.pendingQueries || 'N/A'}`);
      console.log('   ✅ Emergency cleanup OK');
    } else {
      console.log(`   ❌ Emergency cleanup failed: ${data.error}`);
    }
  } catch (error) {
    console.log(`   ❌ Emergency cleanup failed: ${error.message}`);
  }
  console.log('');
}

// Test 4: Memory Monitoring
async function testMemoryMonitoring() {
  console.log('4️⃣ Testing Memory Monitoring...');
  
  try {
    // Check health multiple times to see memory changes
    for (let i = 0; i < 3; i++) {
      const response = await fetch(`${API_BASE}/health`);
      const data = await response.json();
      
      console.log(`   Check ${i + 1}:`);
      console.log(`     Heap: ${data.memory?.heapUsedPercent || 'N/A'}`);
      console.log(`     Pressure: ${data.memory?.pressure || false}`);
      console.log(`     Pending: ${data.pendingQueries?.size || 'N/A'}`);
      
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
    
    console.log('   ✅ Memory monitoring OK');
  } catch (error) {
    console.log(`   ❌ Memory monitoring failed: ${error.message}`);
  }
  console.log('');
}

// Run all tests
async function runTests() {
  console.log('🚀 Starting Memory Leak Fix Tests\n');
  
  await testHealthCheck();
  await testUDPRateLimit();
  await testEmergencyCleanup();
  await testMemoryMonitoring();
  
  console.log('✨ All tests completed!');
  console.log('');
  console.log('💡 Tips:');
  console.log('   - Monitor /health endpoint regularly');
  console.log('   - Use emergency cleanup if memory usage high');
  console.log('   - Check logs for cleanup activities');
}

// Handle errors
process.on('unhandledRejection', (error) => {
  console.error('❌ Unhandled error:', error.message);
  process.exit(1);
});

// Run tests
runTests().catch(console.error);