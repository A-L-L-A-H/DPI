'use server'

import axios from 'axios'
import { DPI_API_URL } from '../config'
import { DpiResponse } from './index'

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

export type DomainThreatSummary = {
    _meta: {
        lastReloadAt: string | null
    }
    [category: string]: {
        domains: number
        url: string | null
    } | any
}

export type BlocklistSummary = {
    [category: string]: {
        ips: string[]
        cidrs: string[]
        sources: string[]
        lastUpdated: string
    }
}

export const getBlocklistSources = async (): Promise<DpiResponse<{ summary: BlocklistSummary }>> => {
    try {
        const response = await axios.get<{ summary: BlocklistSummary }>(`${DPI_API_URL}/blocklists`)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to fetch blocklist sources',
        }
    }
}

export const getBlacklist = async (params: BlacklistParams = {}): Promise<DpiResponse<BlacklistResponse>> => {
    try {
        const response = await axios.get<BlacklistResponse>(`${DPI_API_URL}/blacklist`, {
            params: {
                page: params.page || 1,
                limit: params.limit || 10,
                type: params.type,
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

export const getDomainThreats = async (): Promise<DpiResponse<{ summary: DomainThreatSummary }>> => {
    try {
        const response = await axios.get<{ summary: DomainThreatSummary }>(`${DPI_API_URL}/domain-threats`)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        console.error('Error fetching domain threats:', error)
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to fetch domain threats',
        }
    }
}
