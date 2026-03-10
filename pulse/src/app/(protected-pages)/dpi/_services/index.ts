'use server'

import axios from 'axios'
import { DPI_API_URL } from '../config'

// Types based on server.js analysis
export type DpiStats = {
    overview: {
        startedAt: string
        serverTime: string
        uptime: {
            seconds: number
            formatted: string
        }
        totalSenders: number
        activeSenders: number
        inactiveSenders: number
        totalQuerySources: number
        totalQueries: number
        totalThreats: number
        totalThreatenedQueries: number
        totalThreatsAllTime?: number
        totalThreatenedQueriesAllTime?: number
        threatRate: number
        avgQueriesPerSender: number
    }
    senders: {
        total: number
        active: number
        inactive: number
        list: Array<{
            senderIP: string
            hostname: string
            description: string | null
            location: string | null
            permit: boolean
            isAutoCreated: boolean
            totalQueries: number
            firstSeen: string
            lastSeen: string
            rateQpm: number
            uniqueDomains: number
            uniqueDstIPs: number
            uniqueSrcIPs: number
            uniqueCountries: number
            threatCount: number
            topApp: string | null
            topCategory: string | null
            isActive: boolean
        }>
    }
}

export type DpiResponse<T> = {
    status: 'success' | 'failed'
    data?: T
    message?: string
}

export const getDpiStats = async (): Promise<DpiResponse<DpiStats>> => {
    try {
        const response = await axios.get<DpiStats>(`${DPI_API_URL}/stats`)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        console.error('Error fetching DPI stats:', error)
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to fetch DPI stats',
        }
    }
}
