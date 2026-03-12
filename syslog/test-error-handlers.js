#!/usr/bin/env node

/**
 * Test script untuk memverifikasi global error handlers
 * Usage: node test-error-handlers.js [uncaught|unhandled]
 */

const testType = process.argv[2] || 'uncaught';

console.log(`Testing ${testType} error handler...`);

// Import error handlers dari server.js
import('./server.js').then(() => {
  console.log('Server loaded, triggering test error in 2 seconds...');
  
  setTimeout(() => {
    if (testType === 'uncaught') {
      // Test uncaught exception
      throw new Error('Test uncaught exception');
    } else if (testType === 'unhandled') {
      // Test unhandled promise rejection
      Promise.reject(new Error('Test unhandled rejection'));
    }
  }, 2000);
}).catch(err => {
  console.error('Failed to load server:', err);
  process.exit(1);
});