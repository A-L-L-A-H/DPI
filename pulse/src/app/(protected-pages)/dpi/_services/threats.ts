'use server'

import axios from 'axios'
import { DPI_API_URL } from '../config'
import type { DpiResponse } from './index'

export type BlacklistItem = {
    indicator: string
    indicatorType: 'ip' | 'cidr' | 'domain'
    category: string
    sourceType: string
    sourceUrls: string[]
    lastUpdated: string | null
}

export type BlacklistResponse = {
    pagination: {
        page: number
        limit: number
        total: number
        totalPages: number
    }
    data: BlacklistItem[]
}

export type BlacklistParams = {
    page?: number
    limit?: number
    type?: string
    search?: string
}

export const getBlacklist = async (params: BlacklistParams = {}): Promise<DpiResponse<BlacklistResponse>> => {
    try {
        const response = await axios.get<BlacklistResponse>(`${DPI_API_URL}/blacklist`, {
            params: {
                page: params.page || 1,
                limit: params.limit || 10,
                type: params.type,
                // Note: The API might support search/filter in 'type' or other params based on server.js analysis
            }
        })
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        console.error('Error fetching blacklist:', error)
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to fetch blacklist',
        }
    }
}
