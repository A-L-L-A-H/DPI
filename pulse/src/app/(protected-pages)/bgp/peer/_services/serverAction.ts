'use server'

import axios from 'axios'
import type { BgpPeer } from '../_types'

const API_URL = 'https://rtbh.apps.avatar.net.id/api/peers'

export type BgpPeerResponse = {
    status: 'success' | 'failed'
    data?: BgpPeer[]
    message?: string
}

export const getBgpPeersServerAction = async (): Promise<BgpPeerResponse> => {
    try {
        const response = await axios.get<BgpPeer[]>(API_URL, {
            auth: {
                username: 'admin',
                password: 'admin',
            },
        })
        return {
            status: 'success',
            data: response.data,
        }
    } catch (error: any) {
        console.error('Error fetching BGP peers (server):', error)
        return {
            status: 'failed',
            message: error.response?.data?.message || error.message || 'Failed to fetch BGP peers',
        }
    }
}
