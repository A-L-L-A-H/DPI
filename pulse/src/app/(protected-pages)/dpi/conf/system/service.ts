'use server'

import axios from 'axios'
import { DpiResponse } from '../../_services/index'
import { DPI_API_URL } from '../../config'

export const clearRedis = async (): Promise<DpiResponse<any>> => {
    try {
        const response = await axios.post(`${DPI_API_URL}/redis/clear`)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.error || error.message || 'Failed to clear redis',
        }
    }
}

export const reloadBlocklists = async (): Promise<DpiResponse<any>> => {
    try {
        const response = await axios.post(`${DPI_API_URL}/blocklists/reload`)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.error || error.message || 'Failed to reload blocklists',
        }
    }
}

export const reloadDomainThreats = async (): Promise<DpiResponse<any>> => {
    try {
        const response = await axios.post(`${DPI_API_URL}/domain-threats/reload`)
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        return {
            status: 'failed',
            message: error.response?.data?.error || error.message || 'Failed to reload domain threats',
        }
    }
}
