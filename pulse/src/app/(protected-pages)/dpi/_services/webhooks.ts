'use server'

import axios from 'axios'
import { DpiResponse } from './index'
import { DPI_API_URL } from '../config'

export type WebhookRule = {
    id: string
    name: string
    type: 'telegram' | 'url'
    enabled: boolean
    cooldownMs: number
    lastFiredAt: string | null
    triggers?: {
        qpmThreshold?: number
        minThreatCount?: number
        threatCategories?: string[]
        senderFilter?: string[]
    }
    telegram?: {
        botToken: string
        chatId: string | number
        parseMode?: 'HTML' | 'Markdown'
    }
    url?: {
        endpoint: string
        method?: string
        headers?: Record<string, string>
    }
}

export type WebhookTestResult = {
    ok: boolean
    message: string
    status?: number
    responseBody?: any
    error?: string
}

export const getWebhooks = async (): Promise<DpiResponse<{ webhooks: WebhookRule[] }>> => {
    try {
        const response = await axios.get<{ webhooks: WebhookRule[] }>(`${DPI_API_URL}/webhooks`)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.error || error.message || 'Failed to fetch webhooks',
        }
    }
}

export const createWebhook = async (data: Partial<WebhookRule>): Promise<DpiResponse<{ webhook: WebhookRule }>> => {
    try {
        const response = await axios.post<{ webhook: WebhookRule }>(`${DPI_API_URL}/webhooks`, data)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.error || error.message || 'Failed to create webhook',
        }
    }
}

export const updateWebhook = async (id: string, data: Partial<WebhookRule>): Promise<DpiResponse<{ webhook: WebhookRule }>> => {
    try {
        const response = await axios.put<{ webhook: WebhookRule }>(`${DPI_API_URL}/webhooks/${id}`, data)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.error || error.message || 'Failed to update webhook',
        }
    }
}

export const deleteWebhook = async (id: string): Promise<DpiResponse<any>> => {
    try {
        const response = await axios.delete(`${DPI_API_URL}/webhooks/${id}`)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.error || error.message || 'Failed to delete webhook',
        }
    }
}

export const toggleWebhook = async (id: string, enabled: boolean): Promise<DpiResponse<{ webhook: WebhookRule }>> => {
    try {
        const response = await axios.patch<{ webhook: WebhookRule }>(`${DPI_API_URL}/webhooks/${id}/toggle`, { enabled })
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.error || error.message || 'Failed to toggle webhook',
        }
    }
}

export const testWebhook = async (id: string, event: string = 'threat'): Promise<DpiResponse<WebhookTestResult>> => {
    try {
        const response = await axios.post<WebhookTestResult>(`${DPI_API_URL}/webhooks/${id}/test`, { event })
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.error || error.message || 'Failed to test webhook',
        }
    }
}