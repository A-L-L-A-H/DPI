'use server'

import axios from 'axios'
import { DPI_API_URL } from '../config'
import type { DpiResponse } from './index'

export type SenderHost = {
    senderIP: string
    hostname: string
    description: string | null
    location: string | null
    permit: boolean
    isAutoCreated: boolean
    totalQueries: number
    firstSeen: string
    lastSeen: string
    isOnline: boolean
}

export type SendersResponse = {
    total: number
    senders: SenderHost[]
}

export type IgnoredDomainsResponse = {
    ignoredDomains: string[]
}

export const getSenderHosts = async (): Promise<DpiResponse<SendersResponse>> => {
    try {
        const response = await axios.get<SendersResponse>(`${DPI_API_URL}/senders/hosts`)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to fetch sender hosts',
        }
    }
}

export const updateSenderHost = async (data: {
    senderIP: string
    hostname: string
    description?: string
    location?: string
    permit?: boolean
}): Promise<DpiResponse<any>> => {
    try {
        const response = await axios.post(`${DPI_API_URL}/senders/hosts`, data)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to update sender host',
        }
    }
}

export const toggleSenderPermit = async (senderIP: string, permit: boolean): Promise<DpiResponse<any>> => {
    try {
        const response = await axios.patch(`${DPI_API_URL}/senders/hosts/${senderIP}/permit`, { permit })
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to update sender permit',
        }
    }
}

export const deleteSenderHost = async (senderIP: string): Promise<DpiResponse<any>> => {
    try {
        const response = await axios.delete(`${DPI_API_URL}/senders/hosts/${senderIP}`)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to delete sender host',
        }
    }
}

export const getIgnoredDomains = async (): Promise<DpiResponse<IgnoredDomainsResponse>> => {
    try {
        const response = await axios.get<IgnoredDomainsResponse>(`${DPI_API_URL}/ignored-domains`)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to fetch ignored domains',
        }
    }
}

export const updateIgnoredDomains = async (domains: string[]): Promise<DpiResponse<any>> => {
    try {
        const response = await axios.post(`${DPI_API_URL}/ignored-domains`, { domains })
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to update ignored domains',
        }
    }
}
