/**
 * Unit tests for webhook cooldown and retry logic
 * Tests the fix for BUG-002-REVISED: Webhook Delivery Failure Reset Cooldown
 */

import { jest } from '@jest/globals';
import { fireEvent } from '../alert/webhook/webhookEngine.js';
import * as webhookConfig from '../alert/webhook/webhookConfig.js';
import * as webhookSender from '../alert/webhook/webhookSender.js';

// Mock dependencies
jest.mock('../alert/webhook/webhookConfig.js');
jest.mock('../alert/webhook/webhookSender.js');

describe('Webhook Cooldown and Retry Logic', () => {
  let mockRule;
  
  beforeEach(() => {
    jest.clearAllMocks();
    
    mockRule = {
      id: 'test-rule-1',
      name: 'Test Rule',
      enabled: true,
      type: 'telegram',
      triggers: { onThreat: true },
      cooldownMs: 60000,
      _lastFiredAt: 0,
      _lastAttemptAt: 0
    };
    
    webhookConfig.getAllRules.mockReturnValue([mockRule]);
    webhookConfig.isOnCooldown.mockReturnValue(false);
    webhookConfig.isRecentlyAttempted.mockReturnValue(false);
  });

  test('should mark fired only after successful delivery', async () => {
    // Mock successful delivery
    webhookSender.sendWebhook.mockResolvedValue({ ok: true, status: 200 });
    
    fireEvent('threat', {
      senderIP: '192.168.1.1',
      domain: 'malware.example.com',
      threats: ['Malware']
    });
    
    // Wait for async delivery
    await new Promise(resolve => setTimeout(resolve, 10));
    
    expect(webhookConfig.markAttempted).toHaveBeenCalledWith('test-rule-1');
    expect(webhookConfig.markFired).toHaveBeenCalledWith('test-rule-1');
  });

  test('should NOT mark fired after failed delivery', async () => {
    // Mock failed delivery
    webhookSender.sendWebhook.mockResolvedValue({ 
      ok: false, 
      status: 400, 
      error: 'Invalid bot token' 
    });
    
    fireEvent('threat', {
      senderIP: '192.168.1.1',
      domain: 'malware.example.com',
      threats: ['Malware']
    });
    
    // Wait for async delivery
    await new Promise(resolve => setTimeout(resolve, 10));
    
    expect(webhookConfig.markAttempted).toHaveBeenCalledWith('test-rule-1');
    expect(webhookConfig.markFired).not.toHaveBeenCalled();
  });

  test('should prevent spam attempts with recent attempt tracking', () => {
    webhookConfig.isRecentlyAttempted.mockReturnValue(true);
    
    fireEvent('threat', {
      senderIP: '192.168.1.1',
      domain: 'malware.example.com',
      threats: ['Malware']
    });
    
    expect(webhookSender.sendWebhook).not.toHaveBeenCalled();
    expect(webhookConfig.markAttempted).not.toHaveBeenCalled();
  });

  test('should respect cooldown after successful delivery', () => {
    webhookConfig.isOnCooldown.mockReturnValue(true);
    
    fireEvent('threat', {
      senderIP: '192.168.1.1',
      domain: 'malware.example.com',
      threats: ['Malware']
    });
    
    expect(webhookSender.sendWebhook).not.toHaveBeenCalled();
  });

  test('should handle webhook sender exceptions gracefully', async () => {
    // Mock exception during delivery
    webhookSender.sendWebhook.mockRejectedValue(new Error('Network timeout'));
    
    fireEvent('threat', {
      senderIP: '192.168.1.1',
      domain: 'malware.example.com',
      threats: ['Malware']
    });
    
    // Wait for async delivery
    await new Promise(resolve => setTimeout(resolve, 10));
    
    expect(webhookConfig.markAttempted).toHaveBeenCalledWith('test-rule-1');
    expect(webhookConfig.markFired).not.toHaveBeenCalled();
  });
});