'use server'

import axios from 'axios'
import { DpiResponse } from './index'
import { DPI_API_URL } from '../config'

export type DatasetParams = {
    page?: number
    limit?: number
    type?: string // 'malicious' | 'clean' | 'src' | 'dst' | category substring
    date?: string // YYYY-MM-DD
    format?: 'json' | 'txt'
    all?: boolean
}

export type IpDatasetRow = {
    ip: string
    roles: string[]
    totalQueries: number
    totalResolutions: number
    threatCount: number
    threatCategories: string[]
    isMalicious: boolean
    firstSeen: string | null
    lastSeen: string | null
}

export type DomainDatasetRow = {
    domain: string
    totalQueries: number
    app: string | null
    category: string | null
    threatCategories: string[]
    isMalicious: boolean
    isValidated: boolean
    firstSeen: string | null
    lastSeen: string | null
}

export type DatasetResponse<T> = {
    ok: boolean
    endpoint: string
    filters: any
    pagination: {
        page: number
        limit: number
        total: number
        totalPages: number
    }
    data: T[]
}

export const getIpDataset = async (params: DatasetParams = {}): Promise<DpiResponse<DatasetResponse<IpDatasetRow>>> => {
    try {
        const response = await axios.get<DatasetResponse<IpDatasetRow>>(`${DPI_API_URL}/dataset/ip`, { params })
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.error || error.message || 'Failed to fetch IP dataset',
        }
    }
}

export const getDomainDataset = async (params: DatasetParams = {}): Promise<DpiResponse<DatasetResponse<DomainDatasetRow>>> => {
    try {
        const response = await axios.get<DatasetResponse<DomainDatasetRow>>(`${DPI_API_URL}/dataset/domain`, { params })
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.error || error.message || 'Failed to fetch domain dataset',
        }
    }
}