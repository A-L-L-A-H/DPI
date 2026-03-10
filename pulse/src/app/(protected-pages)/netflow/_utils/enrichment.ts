// Mock GeoIP and ASN database for demonstration
// In production, this would connect to a local MaxMind DB or an external API

interface GeoInfo {
    country: string
    countryCode: string
    city: string
    asn: string
    org: string
}

// Random geo generator for demo purposes (since we don't have a real DB connected yet)
// This ensures consistent results for the same IP in a session
const ipCache = new Map<string, GeoInfo>()

const countries = [
    { name: 'United States', code: 'US' },
    { name: 'China', code: 'CN' },
    { name: 'Russia', code: 'RU' },
    { name: 'Germany', code: 'DE' },
    { name: 'Indonesia', code: 'ID' },
    { name: 'Brazil', code: 'BR' },
    { name: 'Netherlands', code: 'DE' },
]

const asns = [
    { asn: 'AS15169', org: 'Google LLC' },
    { asn: 'AS13335', org: 'Cloudflare, Inc.' },
    { asn: 'AS16509', org: 'Amazon.com' },
    { asn: 'AS45102', org: 'Alibaba Cloud' },
    { asn: 'AS17974', org: 'Telkom Indonesia' },
    { asn: 'AS4761', org: 'Indosat Ooredoo' },
]

export const getIpGeoInfo = async (ip: string): Promise<GeoInfo> => {
    if (ipCache.has(ip)) {
        return ipCache.get(ip)!
    }
    
    if (!ip) {
        return {
            country: 'Unknown',
            countryCode: 'XX',
            city: 'Unknown',
            asn: 'N/A',
            org: 'N/A'
        }
    }

    // Simple hash function to pick a consistent random country/asn for an IP
    const hash = ip.split('').reduce((acc, char) => acc + char.charCodeAt(0), 0)
    
    const country = countries[hash % countries.length] || countries[0]
    const asn = asns[hash % asns.length] || asns[0]

    const info = {
        country: country.name,
        countryCode: country.code,
        city: 'Unknown',
        asn: asn.asn,
        org: asn.org
    }

    ipCache.set(ip, info)
    return info
}

// Format bytes to human readable string
export const formatBytes = (bytes: number, decimals = 2) => {
    if (!+bytes) return '0 B'

    const k = 1024
    const dm = decimals < 0 ? 0 : decimals
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB', 'ZB', 'YB']

    const i = Math.floor(Math.log(bytes) / Math.log(k))

    return `${parseFloat((bytes / Math.pow(k, i)).toFixed(dm))} ${sizes[i]}`
}

// Convert CSV data to blob and trigger download
export const downloadCSV = (data: any[], filename: string) => {
    if (!data || !data.length) return

    const headers = Object.keys(data[0])
    const csvContent = [
        headers.join(','),
        ...data.map(row => headers.map(fieldName => {
            const val = row[fieldName]
            return typeof val === 'string' ? `"${val}"` : val
        }).join(','))
    ].join('\n')

    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' })
    const link = document.createElement('a')
    if (link.download !== undefined) {
        const url = URL.createObjectURL(blob)
        link.setAttribute('href', url)
        link.setAttribute('download', filename)
        link.style.visibility = 'hidden'
        document.body.appendChild(link)
        link.click()
        document.body.removeChild(link)
    }
}
