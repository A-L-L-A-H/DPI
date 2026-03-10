'use server'

import axios from 'axios'
import { DPI_API_URL } from '../config'

// Types based on server.js analysis
export type DpiStats = {
    globalCounters: {
        totalQueriesAllTime: number
        totalThreatsAllTime: number
        totalThreatenedQueriesAllTime: number
    }
    summaryMap: Record<string, any>
    overview: {
        totalSenders: number
        activeSenders: number
        totalQueries: number
    }
    // Add more specific types as needed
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
