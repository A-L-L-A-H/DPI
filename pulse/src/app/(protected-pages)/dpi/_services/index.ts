'use server'

import axios from 'axios'
import { DPI_API_URL } from '../config'

// Remove the direct export of the string constant from a 'use server' file
// export { DPI_API_URL }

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
    // Optional per-sender summary map keyed by sender IP
    summaryMap?: Record<
        string,
        {
            appCounts?: Record<string, number>
            categoryCounts?: Record<string, number>
        }
    >
    // Time-series data from backend
    queryTimeSeries?: {
        queries: number[]
        timestamps: number[]
    }
    threatTimeSeries?: {
        threats: number[]
        timestamps: number[]
    }
    categoryTimeSeries?: {
        timestamps: number[]
        series: Array<{
            name: string
            data: number[]
        }>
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

export const getDpiStats = async (senderIP?: string): Promise<DpiResponse<DpiStats>> => {
    try {
        const url = senderIP 
            ? `${DPI_API_URL}/stats/${senderIP}`
            : `${DPI_API_URL}/stats`
            
        const response = await axios.get<DpiStats>(url)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.error || error.message || 'Failed to fetch stats',
        }
    }
}
