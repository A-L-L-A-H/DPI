import axios from 'axios'
import type { BgpPeer } from '../_types'

const API_URL = 'https://rtbh.apps.avatar.net.id/api/peers'

export const getBgpPeers = async (): Promise<BgpPeer[]> => {
    try {
        const response = await axios.get<BgpPeer[]>(API_URL)
        return response.data
    } catch (error) {
        console.error('Error fetching BGP peers:', error)
        return []
    }
}
